// Servidor de apresentação (signaling) do FeralBots — Cloudflare Workers
// + Durable Objects. NÃO publicado: ver README.md antes de qualquer deploy.
//
// Fluxo: host cria sala (código + senha) -> copia código/senha pros amigos ->
// todos conectam no WebSocket da sala, autenticam com a senha e trocam
// SDP/ICE (WebRTC P2P), endpoint direto, ou payload via relay (fallback).
// Sala comporta até 4 PCs (host + 3) com slot estável 0..3 por jogador.
// O servidor nunca vê a senha em claro guardada: só salt + hash PBKDF2.
//
// Protocolo v3 + compatibilidade (detalhe em logic.js): cliente antigo
// 1x1 (sem protocolVersion) entra em sala 1x1 como sempre; em sala
// multi é recusado com CLIENT_TOO_OLD + mensagem em português.

import {
  DEFAULTS,
  JoinGuard,
  PROTOCOL_VERSION,
  RateLimiter,
  RoomState,
  clampTtlMinutes,
  errorMessagePt,
  formatRoomCode,
  generateRoomCode,
  hashPassword,
  isMultiRoom,
  normalizeRoomCode,
  parseProtocolVersion,
  randomSaltHex,
  sanitizeRoomOptions,
  validateAuthMessage,
  validateClientMessage,
  validatePassword,
  verifyPassword,
} from "./logic.js";

const ICE_SERVERS = [{ urls: "stun:stun.cloudflare.com:3478" }];

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...corsHeaders() },
  });
}

function corsHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
  };
}

function errorJson(code, message, status) {
  return json({ error: { code, message: message || errorMessagePt(code) } }, status);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders() });

    if (url.pathname === "/" || url.pathname === "/health") {
      return json({
        ok: true,
        service: "feralbot-signaling",
        version: 2,
        protocolVersion: PROTOCOL_VERSION,
        maxPeersCap: DEFAULTS.maxPeersCap,
        modes: ["1x1", "ffa", "2x2"],
      });
    }

    // Auto-patch: manifest versionado + arquivos de dados (personagens
    // novos/corrigidos) guardados no KV PATCH_KV (chaves "manifest" e
    // "file:<path>"). Sem KV ligado ou sem manifest publicado, responde
    // versao 0 vazia: o jogo abre na versao atual, nunca trava.
    if (url.pathname === "/patch/manifest.json" && request.method === "GET") {
      const raw = env.PATCH_KV ? await env.PATCH_KV.get("manifest") : null;
      if (!raw) return json({ version: 0, notes: "", files: [] });
      return new Response(raw, {
        headers: { "content-type": "application/json; charset=utf-8", ...corsHeaders() },
      });
    }
    if (url.pathname.startsWith("/patch/files/") && request.method === "GET") {
      const path = decodeURIComponent(url.pathname.slice("/patch/files/".length));
      if (!path || path.includes("..") || path.includes("\\")) {
        return errorJson("BAD_PATH", "caminho invalido", 400);
      }
      const data = env.PATCH_KV
        ? await env.PATCH_KV.get("file:" + path, { type: "arrayBuffer" })
        : null;
      if (!data) return errorJson("NOT_FOUND", "arquivo de patch nao encontrado", 404);
      return new Response(data, {
        headers: { "content-type": "application/octet-stream", ...corsHeaders() },
      });
    }

    // Criar sala: POST /rooms {password, maxPeers?, ttlMinutes?,
    // protocolVersion?, mode?, fillAi?, maxSlots?}
    // Cliente antigo manda só {password, maxPeers:2} -> sala 1x1.
    if (url.pathname === "/rooms" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return errorJson("BAD_JSON", "corpo deve ser JSON", 400);
      }
      const pwError = validatePassword(body?.password);
      if (pwError) return errorJson("BAD_PASSWORD", pwError, 400);

      const protocolVersion = parseProtocolVersion(body?.protocolVersion);
      if (protocolVersion !== null && protocolVersion > PROTOCOL_VERSION) {
        return errorJson("PROTOCOL_TOO_NEW", null, 400);
      }
      const sanitized = sanitizeRoomOptions(body || {});
      if (!sanitized.ok) return errorJson(sanitized.error, null, 400);
      const options = sanitized.options;
      // Sala multi exige cliente novo já na criação: nada de criar
      // sala de 4 com cliente que só entende 1x1 e quebrar depois.
      if (isMultiRoom(options) && (protocolVersion === null || protocolVersion < PROTOCOL_VERSION)) {
        return errorJson("CLIENT_TOO_OLD", null, 400);
      }
      const ttlMinutes = clampTtlMinutes(body?.ttlMinutes, {
        ...DEFAULTS,
        ttlMinutes: Number(env.ROOM_TTL_MINUTES) || DEFAULTS.ttlMinutes,
      });

      // Código aleatório; em colisão (sala viva com mesmo código), tenta outro.
      for (let attempt = 0; attempt < 5; attempt++) {
        const code = generateRoomCode();
        const stub = env.ROOMS.get(env.ROOMS.idFromName(code));
        const res = await stub.fetch("https://room/init", {
          method: "POST",
          body: JSON.stringify({
            code,
            password: body.password,
            maxPeers: options.maxPeers,
            options,
            ttlMinutes,
          }),
        });
        if (res.status === 201) {
          const data = await res.json();
          return json(
            {
              code: formatRoomCode(code),
              expiresAt: data.expiresAt,
              maxPeers: options.maxPeers,
              options,
              protocolVersion: PROTOCOL_VERSION,
              wsPath: `/rooms/${formatRoomCode(code)}/ws`,
              iceServers: ICE_SERVERS,
            },
            201,
          );
        }
        if (res.status !== 409) return res;
      }
      return errorJson("CODE_COLLISION", "não consegui gerar código livre, tenta de novo", 503);
    }

    // Sala: GET /rooms/:code (info mínima) e WS /rooms/:code/ws
    const match = url.pathname.match(/^\/rooms\/([^/]+)(\/ws)?$/);
    if (match) {
      const code = normalizeRoomCode(decodeURIComponent(match[1]));
      if (!code) return errorJson("BAD_CODE", "código de sala inválido", 400);
      const stub = env.ROOMS.get(env.ROOMS.idFromName(code));
      if (match[2] === "/ws") {
        if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
          return errorJson("UPGRADE_REQUIRED", "esperava upgrade para WebSocket", 426);
        }
        return stub.fetch("https://room/ws", request);
      }
      if (request.method === "GET") return stub.fetch("https://room/info");
    }

    return errorJson("NOT_FOUND", "rota não encontrada", 404);
  },
};

// Um Durable Object por sala (idFromName(código)). Usa WebSocket
// Hibernation API: sala ociosa não consome duração enquanto espera.
export class RoomDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.meta = null; // {code, salt, hash, iterations, maxPeers, options, createdAt, expiresAt, guard}
    this.rate = new RateLimiter();
    this.relayRate = new RateLimiter(DEFAULTS.relayRateLimitPerMinute);
  }

  async loadMeta() {
    if (!this.meta) this.meta = (await this.state.storage.get("meta")) || null;
    return this.meta;
  }

  async saveMeta() {
    await this.state.storage.put("meta", this.meta);
  }

  /** Opções da sala; meta antigo (pré-v3, sem options) vira 1x1. */
  roomOptions() {
    if (this.meta?.options) return this.meta.options;
    return sanitizeRoomOptions({ maxPeers: this.meta?.maxPeers }).options;
  }

  /** Reconstrói o estado puro a partir dos sockets vivos (pós-hibernação). */
  roomState() {
    const room = new RoomState({
      code: this.meta.code,
      maxPeers: this.meta.maxPeers,
      options: this.roomOptions(),
      createdAt: this.meta.createdAt,
      expiresAt: this.meta.expiresAt,
    });
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a?.authed) {
        room.restorePeer({
          id: a.peerId,
          name: a.name,
          role: a.role,
          slot: a.slot,
          ready: a.ready,
          joinedAt: a.joinedAt,
        });
      }
    }
    return room;
  }

  socketByPeerId(peerId) {
    for (const ws of this.state.getWebSockets()) {
      if (ws.deserializeAttachment()?.peerId === peerId) return ws;
    }
    return null;
  }

  send(ws, obj) {
    try {
      ws.send(JSON.stringify(obj));
    } catch {
      /* socket já fechado */
    }
  }

  /** Erro sempre com código estável + mensagem em português. */
  sendError(ws, code, extra = {}) {
    this.send(ws, { type: "error", code, message: errorMessagePt(code), ...extra });
  }

  broadcast(obj, exceptPeerId = null) {
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a?.authed && a.peerId !== exceptPeerId) this.send(ws, obj);
    }
  }

  async scheduleAlarm() {
    if (!this.meta) return;
    let when = this.meta.expiresAt;
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && !a.authed && a.deadline) when = Math.min(when, a.deadline);
    }
    await this.state.storage.setAlarm(when);
  }

  async fetch(request) {
    const url = new URL(request.url);
    const now = Date.now();
    await this.loadMeta();

    if (url.pathname === "/init" && request.method === "POST") {
      if (this.meta && now < this.meta.expiresAt) {
        return errorJson("ROOM_EXISTS", "código já em uso", 409);
      }
      const body = await request.json();
      const salt = randomSaltHex();
      const options = sanitizeRoomOptions(body.options || { maxPeers: body.maxPeers }).options;
      this.meta = {
        code: body.code,
        salt,
        hash: await hashPassword(body.password, salt, DEFAULTS.pbkdf2Iterations),
        iterations: DEFAULTS.pbkdf2Iterations,
        maxPeers: options.maxPeers,
        options,
        createdAt: now,
        expiresAt: now + body.ttlMinutes * 60_000,
        guard: { failures: 0, lockedUntil: 0 },
      };
      await this.saveMeta();
      await this.scheduleAlarm();
      return json({ expiresAt: this.meta.expiresAt }, 201);
    }

    if (!this.meta || now >= this.meta.expiresAt) {
      return errorJson("ROOM_NOT_FOUND", "sala não existe ou já expirou", 404);
    }

    if (url.pathname === "/info") {
      const room = this.roomState();
      const options = this.roomOptions();
      return json({
        code: formatRoomCode(this.meta.code),
        expiresAt: this.meta.expiresAt,
        maxPeers: options.maxPeers,
        options,
        protocolVersion: PROTOCOL_VERSION,
        peers: room.peers.size,
        full: room.peers.size >= options.maxPeers,
      });
    }

    if (url.pathname === "/ws") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      server.serializeAttachment({ authed: false, deadline: now + DEFAULTS.authTimeoutMs });
      await this.scheduleAlarm();
      return new Response(null, { status: 101, webSocket: client });
    }

    return errorJson("NOT_FOUND", "rota não encontrada", 404);
  }

  async webSocketMessage(ws, raw) {
    const now = Date.now();
    await this.loadMeta();
    if (!this.meta || now >= this.meta.expiresAt) {
      this.sendError(ws, "ROOM_EXPIRED");
      ws.close(4001, "sala expirada");
      return;
    }
    const attachment = ws.deserializeAttachment() || {};

    if (!attachment.authed) return this.handleAuth(ws, raw, now);

    const parsed = validateClientMessage(typeof raw === "string" ? raw : "");
    if (!parsed.ok) {
      this.sendError(ws, parsed.error);
      return;
    }
    const msg = parsed.msg;
    const limiter = msg.type === "relay" ? this.relayRate : this.rate;
    if (!limiter.allow(attachment.peerId, now)) {
      this.sendError(ws, "RATE_LIMITED");
      return;
    }
    const room = this.roomState();

    if (msg.type === "ping") return this.send(ws, { type: "pong", at: now, t: msg.t });

    if (msg.type === "ready") {
      ws.serializeAttachment({ ...attachment, ready: msg.ready });
      this.broadcast({
        type: "peer_ready",
        peerId: attachment.peerId,
        slot: attachment.slot ?? null,
        ready: msg.ready,
      });
      return;
    }

    // signal / endpoint / relay: com `to` vai só pro destinatário;
    // sem `to`, broadcast pros outros peers (nunca de volta pro autor).
    const targets = room.recipients(attachment.peerId, msg.to);
    if (!targets) {
      this.sendError(ws, "PEER_NOT_FOUND");
      return;
    }
    const { to, ...rest } = msg;
    for (const targetId of targets) {
      const target = this.socketByPeerId(targetId);
      if (target) {
        this.send(target, { ...rest, from: attachment.peerId, fromSlot: attachment.slot ?? null });
      }
    }
  }

  async handleAuth(ws, raw, now) {
    const parsed = validateAuthMessage(typeof raw === "string" ? raw : "");
    if (!parsed.ok) {
      this.sendError(ws, parsed.error);
      ws.close(4002, "autenticação requerida");
      return;
    }
    // Versão do protocolo: cliente novo demais é recusado claro;
    // cliente antigo só é recusado em sala multi (abaixo, após senha
    // conferir pra não vazar info da sala pra quem não tem a senha).
    if (parsed.protocolVersion !== null && parsed.protocolVersion > PROTOCOL_VERSION) {
      this.sendError(ws, "PROTOCOL_TOO_NEW");
      ws.close(4007, "protocolo novo demais");
      return;
    }
    const guard = JoinGuard.fromJSON(this.meta.guard);
    if (guard.isLocked(now)) {
      this.sendError(ws, "JOIN_LOCKED", { retryAfterMs: guard.lockedUntil - now });
      ws.close(4003, "muitas tentativas");
      return;
    }
    const ok = await verifyPassword(parsed.password, this.meta.salt, this.meta.hash, this.meta.iterations);
    if (!ok) {
      guard.recordFailure(now);
      this.meta.guard = guard.toJSON();
      await this.saveMeta();
      this.sendError(ws, "BAD_PASSWORD");
      ws.close(4004, "senha errada");
      return;
    }
    guard.recordSuccess();
    this.meta.guard = guard.toJSON();
    await this.saveMeta();

    // Mistura antigo/novo: recusa clara em português nos dois
    // sentidos. O Smash novo (slots/room_state) não fala o
    // protocolo do .exe antigo, nem no 1x1.
    let options = this.roomOptions();
    const room = this.roomState();
    if (isMultiRoom(options) && (parsed.protocolVersion === null || parsed.protocolVersion < PROTOCOL_VERSION)) {
      this.sendError(ws, "CLIENT_TOO_OLD");
      ws.close(4007, "jogo antigo pra sala nova");
      return;
    }
    if (parsed.protocolVersion >= PROTOCOL_VERSION && !isMultiRoom(options) && room.publicPeers().length > 0) {
      this.sendError(ws, "HOST_TOO_OLD");
      ws.close(4007, "host com jogo antigo");
      return;
    }
    if (parsed.protocolVersion >= PROTOCOL_VERSION && room.publicPeers().length === 0 && Number(options.protocolVersion || 0) < PROTOCOL_VERSION) {
      // Sala ainda vazia e quem entra primeiro é o cliente novo:
      // a sala vira v3 e o próximo antigo é recusado.
      options = { ...options, protocolVersion: PROTOCOL_VERSION };
      this.meta.options = options;
      await this.saveMeta();
    }

    const peerId = crypto.randomUUID();
    const joined = room.addPeer({ id: peerId, name: parsed.name }, now);
    if (!joined.ok) {
      // ROOM_FULL / ROOM_CLOSED / ROOM_EXPIRED, com mensagem PT.
      this.sendError(ws, joined.error);
      ws.close(4005, joined.error);
      return;
    }
    const { peer } = joined;
    ws.serializeAttachment({
      authed: true,
      peerId,
      name: peer.name,
      role: peer.role,
      slot: peer.slot,
      ready: false,
      joinedAt: now,
    });
    this.send(ws, {
      type: "welcome",
      peerId,
      role: peer.role,
      slot: peer.slot,
      code: formatRoomCode(this.meta.code),
      expiresAt: this.meta.expiresAt,
      maxPeers: options.maxPeers,
      options,
      protocolVersion: PROTOCOL_VERSION,
      peers: room.publicPeers(),
      iceServers: ICE_SERVERS,
    });
    this.broadcast(
      {
        type: "peer_joined",
        peer: { id: peer.id, name: peer.name, role: peer.role, slot: peer.slot, ready: false },
      },
      peerId,
    );
  }

  async webSocketClose(ws) {
    await this.handleLeave(ws);
  }

  async webSocketError(ws) {
    await this.handleLeave(ws);
  }

  async handleLeave(ws) {
    await this.loadMeta();
    const attachment = ws.deserializeAttachment();
    if (!attachment?.authed || !this.meta) return;
    this.rate.forget(attachment.peerId);
    this.relayRate.forget(attachment.peerId);
    this.broadcast(
      {
        type: "peer_left",
        peerId: attachment.peerId,
        role: attachment.role,
        slot: attachment.slot ?? null,
        peer: {
          id: attachment.peerId,
          name: attachment.name || "Jogador",
          role: attachment.role,
          slot: attachment.slot ?? null,
          ready: Boolean(attachment.ready),
        },
      },
      attachment.peerId,
    );
    if (attachment.role === "host") {
      // Sem migração de host: host saiu, sala fecha pra todo mundo
      // (guest saindo só libera o slot dele; a sala segue aberta).
      this.broadcast({ type: "room_closed", reason: "host_left" }, attachment.peerId);
      for (const other of this.state.getWebSockets()) {
        if (other !== ws) {
          try {
            other.close(4006, "host saiu");
          } catch { /* já fechado */ }
        }
      }
      this.meta = null;
      await this.state.storage.deleteAll();
    }
  }

  async alarm() {
    const now = Date.now();
    await this.loadMeta();
    if (!this.meta) return;
    if (now >= this.meta.expiresAt) {
      this.broadcast({ type: "room_closed", reason: "expired" });
      for (const ws of this.state.getWebSockets()) {
        try {
          ws.close(4001, "sala expirada");
        } catch { /* já fechado */ }
      }
      this.meta = null;
      await this.state.storage.deleteAll();
      return;
    }
    // Só venceu o prazo de autenticação de algum socket pendente.
    for (const ws of this.state.getWebSockets()) {
      const a = ws.deserializeAttachment();
      if (a && !a.authed && a.deadline && now >= a.deadline) {
        try {
          ws.close(4002, "autenticação demorou demais");
        } catch { /* já fechado */ }
      }
    }
    await this.scheduleAlarm();
  }
}
