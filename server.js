import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WebSocketServer, WebSocket } from "ws";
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
} from "./src/logic.js";

const PORT = Number(process.env.PORT) || 8787;
const ICE_SERVERS = [{ urls: "stun:stun.cloudflare.com:3478" }];
const PATCH_DIR = path.resolve("./patch");

const rooms = new Map();

function corsHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
  };
}

function sendJson(res, body, status = 200) {
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    ...corsHeaders(),
  });
  res.end(JSON.stringify(body));
}

function sendErrorJson(res, code, message, status) {
  sendJson(res, { error: { code, message: message || errorMessagePt(code) } }, status);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("BAD_JSON"));
      }
    });
    req.on("error", reject);
  });
}

class NodeRoom {
  constructor({ code, salt, hash, iterations, options, createdAt, expiresAt }) {
    this.code = code;
    this.salt = salt;
    this.hash = hash;
    this.iterations = iterations;
    this.options = options;
    this.maxPeers = options.maxPeers;
    this.createdAt = createdAt;
    this.expiresAt = expiresAt;
    this.guard = new JoinGuard();
    this.rate = new RateLimiter();
    this.relayRate = new RateLimiter(DEFAULTS.relayRateLimitPerMinute);
    this.state = new RoomState({
      code,
      maxPeers: options.maxPeers,
      options,
      createdAt,
      expiresAt,
    });
    this.sockets = new Map();
    this.pendingSockets = new Set();
  }

  sendWs(ws, obj) {
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(JSON.stringify(obj));
      } catch {}
    }
  }

  sendWsError(ws, code, extra = {}) {
    this.sendWs(ws, { type: "error", code, message: errorMessagePt(code), ...extra });
  }

  broadcast(obj, exceptPeerId = null) {
    for (const [peerId, ws] of this.sockets.entries()) {
      if (peerId !== exceptPeerId) this.sendWs(ws, obj);
    }
  }

  handleConnection(ws) {
    const now = Date.now();
    if (now >= this.expiresAt || this.state.closed) {
      this.sendWsError(ws, "ROOM_EXPIRED");
      ws.close(4001, "sala expirada");
      return;
    }

    const attachment = { authed: false, peerId: null, slot: null, role: null, name: null, ready: false };
    this.pendingSockets.add(ws);

    const authTimer = setTimeout(() => {
      if (!attachment.authed) {
        this.pendingSockets.delete(ws);
        try {
          ws.close(4002, "autenticação demorou demais");
        } catch {}
      }
    }, DEFAULTS.authTimeoutMs);

    ws.on("message", async (data, isBinary) => {
      const msgNow = Date.now();
      if (msgNow >= this.expiresAt || this.state.closed) {
        this.sendWsError(ws, "ROOM_EXPIRED");
        ws.close(4001, "sala expirada");
        return;
      }

      const raw = isBinary ? "" : data.toString("utf8");

      if (!attachment.authed) {
        await this.handleAuth(ws, attachment, authTimer, raw, msgNow);
        return;
      }

      const parsed = validateClientMessage(raw);
      if (!parsed.ok) {
        this.sendWsError(ws, parsed.error);
        return;
      }

      const msg = parsed.msg;
      const limiter = msg.type === "relay" ? this.relayRate : this.rate;
      if (!limiter.allow(attachment.peerId, msgNow)) {
        this.sendWsError(ws, "RATE_LIMITED");
        return;
      }

      if (msg.type === "ping") {
        this.sendWs(ws, { type: "pong", at: msgNow, t: msg.t });
        return;
      }

      if (msg.type === "ready") {
        attachment.ready = msg.ready;
        this.state.setReady(attachment.peerId, msg.ready);
        this.broadcast({
          type: "peer_ready",
          peerId: attachment.peerId,
          slot: attachment.slot,
          ready: msg.ready,
        });
        return;
      }

      const targets = this.state.recipients(attachment.peerId, msg.to);
      if (!targets) {
        this.sendWsError(ws, "PEER_NOT_FOUND");
        return;
      }

      const { to, ...rest } = msg;
      for (const targetId of targets) {
        const targetWs = this.sockets.get(targetId);
        if (targetWs) {
          this.sendWs(targetWs, { ...rest, from: attachment.peerId, fromSlot: attachment.slot });
        }
      }
    });

    const onDisconnect = () => {
      clearTimeout(authTimer);
      this.pendingSockets.delete(ws);
      if (!attachment.authed) return;

      this.sockets.delete(attachment.peerId);
      this.rate.forget(attachment.peerId);
      this.relayRate.forget(attachment.peerId);

      const { removed, roomClosed } = this.state.removePeer(attachment.peerId);
      if (!removed) return;

      this.broadcast(
        {
          type: "peer_left",
          peerId: attachment.peerId,
          role: attachment.role,
          slot: attachment.slot,
          peer: {
            id: attachment.peerId,
            name: attachment.name || "Jogador",
            role: attachment.role,
            slot: attachment.slot,
            ready: Boolean(attachment.ready),
          },
        },
        attachment.peerId
      );

      if (roomClosed || attachment.role === "host") {
        this.broadcast({ type: "room_closed", reason: "host_left" }, attachment.peerId);
        for (const otherWs of this.sockets.values()) {
          try {
            otherWs.close(4006, "host saiu");
          } catch {}
        }
        this.sockets.clear();
        rooms.delete(this.code);
      }
    };

    ws.on("close", onDisconnect);
    ws.on("error", onDisconnect);
  }

  async handleAuth(ws, attachment, authTimer, raw, now) {
    const parsed = validateAuthMessage(raw);
    if (!parsed.ok) {
      this.sendWsError(ws, parsed.error);
      ws.close(4002, "autenticação requerida");
      return;
    }

    if (parsed.protocolVersion !== null && parsed.protocolVersion > PROTOCOL_VERSION) {
      this.sendWsError(ws, "PROTOCOL_TOO_NEW");
      ws.close(4007, "protocolo novo demais");
      return;
    }

    if (this.guard.isLocked(now)) {
      this.sendWsError(ws, "JOIN_LOCKED", { retryAfterMs: this.guard.lockedUntil - now });
      ws.close(4003, "muitas tentativas");
      return;
    }

    const ok = await verifyPassword(parsed.password, this.salt, this.hash, this.iterations);
    if (!ok) {
      this.guard.recordFailure(now);
      this.sendWsError(ws, "BAD_PASSWORD");
      ws.close(4004, "senha errada");
      return;
    }

    this.guard.recordSuccess();

    if (isMultiRoom(this.options) && (parsed.protocolVersion === null || parsed.protocolVersion < PROTOCOL_VERSION)) {
      this.sendWsError(ws, "CLIENT_TOO_OLD");
      ws.close(4007, "jogo antigo pra sala nova");
      return;
    }

    if (parsed.protocolVersion >= PROTOCOL_VERSION && !isMultiRoom(this.options) && this.state.publicPeers().length > 0) {
      this.sendWsError(ws, "HOST_TOO_OLD");
      ws.close(4007, "host com jogo antigo");
      return;
    }

    if (parsed.protocolVersion >= PROTOCOL_VERSION && this.state.publicPeers().length === 0 && Number(this.options.protocolVersion || 0) < PROTOCOL_VERSION) {
      this.options = { ...this.options, protocolVersion: PROTOCOL_VERSION };
      this.state.options = this.options;
    }

    const peerId = crypto.randomUUID();
    const joined = this.state.addPeer({ id: peerId, name: parsed.name }, now);
    if (!joined.ok) {
      this.sendWsError(ws, joined.error);
      ws.close(4005, joined.error);
      return;
    }

    clearTimeout(authTimer);
    this.pendingSockets.delete(ws);

    const { peer } = joined;
    attachment.authed = true;
    attachment.peerId = peerId;
    attachment.name = peer.name;
    attachment.role = peer.role;
    attachment.slot = peer.slot;
    attachment.ready = false;

    this.sockets.set(peerId, ws);

    this.sendWs(ws, {
      type: "welcome",
      peerId,
      role: peer.role,
      slot: peer.slot,
      code: formatRoomCode(this.code),
      expiresAt: this.expiresAt,
      maxPeers: this.options.maxPeers,
      options: this.options,
      protocolVersion: PROTOCOL_VERSION,
      peers: this.state.publicPeers(),
      iceServers: ICE_SERVERS,
    });

    this.broadcast(
      {
        type: "peer_joined",
        peer: { id: peer.id, name: peer.name, role: peer.role, slot: peer.slot, ready: false },
      },
      peerId
    );
  }

  closeExpired() {
    this.broadcast({ type: "room_closed", reason: "expired" });
    for (const ws of this.sockets.values()) {
      try {
        ws.close(4001, "sala expirada");
      } catch {}
    }
    for (const ws of this.pendingSockets) {
      try {
        ws.close(4001, "sala expirada");
      } catch {}
    }
    this.sockets.clear();
    this.pendingSockets.clear();
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [code, room] of rooms.entries()) {
    if (now >= room.expiresAt) {
      room.closeExpired();
      rooms.delete(code);
    }
  }
}, 30_000);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "OPTIONS") {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }

  if (url.pathname === "/" || url.pathname === "/health") {
    sendJson(res, {
      ok: true,
      service: "feralbot-signaling",
      version: 2,
      protocolVersion: PROTOCOL_VERSION,
      maxPeersCap: DEFAULTS.maxPeersCap,
      modes: ["1x1", "ffa", "2x2"],
      activeRooms: rooms.size,
    });
    return;
  }

  if (url.pathname === "/patch/manifest.json" && req.method === "GET") {
    const manifestPath = path.join(PATCH_DIR, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      sendJson(res, { version: 0, notes: "", files: [] });
      return;
    }
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", ...corsHeaders() });
    fs.createReadStream(manifestPath).pipe(res);
    return;
  }

  if (url.pathname.startsWith("/patch/files/") && req.method === "GET") {
    const relPath = decodeURIComponent(url.pathname.slice("/patch/files/".length));
    if (!relPath || relPath.includes("..") || relPath.includes("\\")) {
      sendErrorJson(res, "BAD_PATH", "caminho invalido", 400);
      return;
    }
    const fullPath = path.join(PATCH_DIR, relPath);
    if (!fullPath.startsWith(PATCH_DIR) || !fs.existsSync(fullPath)) {
      sendErrorJson(res, "NOT_FOUND", "arquivo de patch nao encontrado", 404);
      return;
    }
    res.writeHead(200, { "content-type": "application/octet-stream", ...corsHeaders() });
    fs.createReadStream(fullPath).pipe(res);
    return;
  }

  if (url.pathname === "/rooms" && req.method === "POST") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      sendErrorJson(res, "BAD_JSON", "corpo deve ser JSON", 400);
      return;
    }

    const pwError = validatePassword(body?.password);
    if (pwError) {
      sendErrorJson(res, "BAD_PASSWORD", pwError, 400);
      return;
    }

    const protocolVersion = parseProtocolVersion(body?.protocolVersion);
    if (protocolVersion !== null && protocolVersion > PROTOCOL_VERSION) {
      sendErrorJson(res, "PROTOCOL_TOO_NEW", null, 400);
      return;
    }

    const sanitized = sanitizeRoomOptions(body || {});
    if (!sanitized.ok) {
      sendErrorJson(res, sanitized.error, null, 400);
      return;
    }
    const options = sanitized.options;

    if (isMultiRoom(options) && (protocolVersion === null || protocolVersion < PROTOCOL_VERSION)) {
      sendErrorJson(res, "CLIENT_TOO_OLD", null, 400);
      return;
    }

    const ttlMinutes = clampTtlMinutes(body?.ttlMinutes, {
      ...DEFAULTS,
      ttlMinutes: Number(process.env.ROOM_TTL_MINUTES) || DEFAULTS.ttlMinutes,
    });

    const now = Date.now();
    for (let attempt = 0; attempt < 5; attempt++) {
      const code = generateRoomCode();
      const existing = rooms.get(code);
      if (existing && now < existing.expiresAt) continue;

      const salt = randomSaltHex();
      const hash = await hashPassword(body.password, salt, DEFAULTS.pbkdf2Iterations);
      const expiresAt = now + ttlMinutes * 60_000;

      const room = new NodeRoom({
        code,
        salt,
        hash,
        iterations: DEFAULTS.pbkdf2Iterations,
        options,
        createdAt: now,
        expiresAt,
      });
      rooms.set(code, room);

      sendJson(
        res,
        {
          code: formatRoomCode(code),
          expiresAt,
          maxPeers: options.maxPeers,
          options,
          protocolVersion: PROTOCOL_VERSION,
          wsPath: `/rooms/${formatRoomCode(code)}/ws`,
          iceServers: ICE_SERVERS,
        },
        201
      );
      return;
    }

    sendErrorJson(res, "CODE_COLLISION", "não consegui gerar código livre, tenta de novo", 503);
    return;
  }

  const match = url.pathname.match(/^\/rooms\/([^/]+)$/);
  if (match && req.method === "GET") {
    const code = normalizeRoomCode(decodeURIComponent(match[1]));
    if (!code) {
      sendErrorJson(res, "BAD_CODE", "código de sala inválido", 400);
      return;
    }
    const room = rooms.get(code);
    if (!room || Date.now() >= room.expiresAt) {
      sendErrorJson(res, "ROOM_NOT_FOUND", "sala não existe ou já expirou", 404);
      return;
    }
    sendJson(res, {
      code: formatRoomCode(code),
      expiresAt: room.expiresAt,
      maxPeers: room.options.maxPeers,
      options: room.options,
      protocolVersion: PROTOCOL_VERSION,
      peers: room.state.peers.size,
      full: room.state.peers.size >= room.options.maxPeers,
    });
    return;
  }

  sendErrorJson(res, "NOT_FOUND", "rota não encontrada", 404);
});

const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const match = url.pathname.match(/^\/rooms\/([^/]+)\/ws$/);
  if (!match) {
    socket.destroy();
    return;
  }

  const code = normalizeRoomCode(decodeURIComponent(match[1]));
  if (!code) {
    socket.destroy();
    return;
  }

  const room = rooms.get(code);
  if (!room || Date.now() >= room.expiresAt) {
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    room.handleConnection(ws);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`FeralBots signaling rodando na porta ${PORT}`);
});
