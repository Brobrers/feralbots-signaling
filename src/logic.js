// Lógica pura do servidor de apresentação (signaling) do FeralBots.
// Sem dependências de Cloudflare: roda igual no Worker, no Durable Object
// e nos testes locais com Node (`npm test`).
//
// Protocolo v3 (expansão até 4 PCs / 4 slots):
// - Sala tem opções {mode, fillAi, maxSlots, maxPeers}: mode "1x1" |
//   "ffa" | "2x2"; maxPeers = PCs na sala (2..4, host + até 3);
//   maxSlots = vagas de lutador (2..4; pode ser maior que maxPeers
//   quando fillAi completa com IA no cliente).
// - Cada peer ganha um `slot` estável (0..maxPeers-1, menor livre;
//   host = slot 0) que não muda enquanto conectado. O `peerId`
//   (UUID) também é estável durante a conexão; reconectar gera
//   peerId novo e pega o menor slot livre (pode ser o mesmo).
// - Relay: sem `to` = broadcast pros outros peers; com `to`
//   (peerId) = só pra ele. Quem recebe vê `from` (peerId) e
//   `fromSlot`.
// - Compatibilidade: cliente antigo (1x1, sem protocolVersion no
//   auth/POST) continua jogando com outro cliente antigo em sala
//   1x1 sem IA. Sala criada pelo cliente novo (protocolVersion 3,
//   qualquer modo, inclusive 1x1 com fillAi) RECUSA cliente antigo
//   com CLIENT_TOO_OLD; cliente novo entrando em sala de host
//   antigo é recusado com HOST_TOO_OLD. Mistura antigo/novo nunca
//   entra e quebra em silêncio: o Smash novo exige .exe novo.
export const PROTOCOL_VERSION = 3;
export const ROOM_MODES = new Set(["1x1", "ffa", "2x2"]);

// Alfabeto sem caracteres confundíveis (sem 0/O, 1/I/L) para o código
// ser fácil de ditar/copiar: ex. "K7QX-3MNP".
export const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
export const CODE_LENGTH = 8;

export const DEFAULTS = {
  ttlMinutes: 120, // sala expira 2h após criada
  minTtlMinutes: 5,
  maxTtlMinutes: 24 * 60,
  maxPeers: 2, // 1x1 por padrão
  maxPeersCap: 4, // teto duro: host + 3 PCs (FFA/2x2)
  maxSlotsCap: 4, // teto de vagas de lutador
  maxMessageBytes: 64 * 1024, // SDP cabe folgado; barra abuso
  authTimeoutMs: 10_000,
  joinMaxFailures: 5,
  joinLockMs: 60_000,
  pbkdf2Iterations: 10_000,
  rateLimitPerMinute: 600, // por peer; sinalização usa dezenas/min
  relayRateLimitPerMinute: 7200, // relay de input a 60Hz = 3600/min por peer
};

const encoder = new TextEncoder();

export function byteLength(str) {
  return encoder.encode(str).length;
}

/** Gera código de sala. `randomBytes(n)` injetável para teste. */
export function generateRoomCode(randomBytes) {
  const bytes = randomBytes
    ? randomBytes(CODE_LENGTH)
    : crypto.getRandomValues(new Uint8Array(CODE_LENGTH));
  let code = "";
  for (let i = 0; i < CODE_LENGTH; i++) {
    code += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return code;
}

/** "k7qx-3mnp" / " K7QX 3MNP " -> "K7QX3MNP"; inválido -> null. */
export function normalizeRoomCode(raw) {
  if (typeof raw !== "string") return null;
  const clean = raw.toUpperCase().replace(/[\s-]/g, "");
  if (clean.length !== CODE_LENGTH) return null;
  for (const ch of clean) if (!CODE_ALPHABET.includes(ch)) return null;
  return clean;
}

/** "K7QX3MNP" -> "K7QX-3MNP" (forma de mostrar/copiar). */
export function formatRoomCode(code) {
  const clean = normalizeRoomCode(code);
  return clean ? `${clean.slice(0, 4)}-${clean.slice(4)}` : null;
}

export function validatePassword(password) {
  if (typeof password !== "string") return "senha deve ser texto";
  if (password.length < 4) return "senha precisa de ao menos 4 caracteres";
  if (password.length > 64) return "senha longa demais (máx. 64)";
  return null;
}

export function sanitizeName(raw) {
  if (typeof raw !== "string") return "Jogador";
  const clean = raw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 24);
  return clean || "Jogador";
}

export function clampTtlMinutes(raw, defaults = DEFAULTS) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return defaults.ttlMinutes;
  return Math.min(defaults.maxTtlMinutes, Math.max(defaults.minTtlMinutes, Math.round(n)));
}

export function clampMaxPeers(raw, defaults = DEFAULTS) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return defaults.maxPeers;
  return Math.min(defaults.maxPeersCap, Math.max(2, Math.round(n)));
}

// ---------- erros em português (código estável + mensagem pro jogador) ----------

export const ERROR_MESSAGES_PT = {
  BAD_JSON: "Mensagem inválida (não é JSON).",
  BAD_MESSAGE: "Mensagem inválida.",
  BAD_AUTH: "Autenticação inválida: mande código e senha da sala.",
  AUTH_REQUIRED: "Autenticação requerida: primeira mensagem deve ser a senha da sala.",
  BAD_PASSWORD: "Senha errada pra esta sala. Confira a senha do convite.",
  JOIN_LOCKED: "Muitas senhas erradas: sala travada por 1 minuto. Aguarde e tente de novo.",
  ROOM_FULL: "Sala cheia: todas as vagas de jogadores já estão ocupadas.",
  ROOM_CLOSED: "Sala encerrada.",
  ROOM_EXPIRED: "Sala expirou. Peça um convite novo.",
  ROOM_NOT_FOUND: "Sala não existe ou já expirou. Peça um convite novo.",
  ROOM_EXISTS: "Código de sala já em uso.",
  PEER_EXISTS: "Este jogador já está na sala.",
  PEER_NOT_FOUND: "Jogador de destino não está mais na sala.",
  RATE_LIMITED: "Muitas mensagens: o servidor pediu pra maneirar.",
  MESSAGE_TOO_LARGE: "Mensagem grande demais.",
  RELAY_TOO_LARGE: "Mensagem de jogo grande demais pro relay.",
  CLIENT_TOO_OLD:
    "Seu jogo é antigo pra esta sala. Atualize o FeralBots (precisa do .exe novo) ou peça uma sala do jogo antigo.",
  HOST_TOO_OLD:
    "O host está com o jogo antigo pra esta sala. Peça pra ele atualizar o FeralBots e criar a sala de novo.",
  PROTOCOL_TOO_NEW:
    "Seu jogo usa um protocolo mais novo que o servidor de salas. Avise o host pra atualizar o servidor.",
  BAD_MODE: "Modo de sala inválido: use 1x1, ffa ou 2x2.",
  BAD_CODE: "Código de sala inválido.",
  UNKNOWN_TYPE: "Tipo de mensagem desconhecido.",
};

export function errorMessagePt(code) {
  return ERROR_MESSAGES_PT[code] || `Erro do servidor de salas (${code}).`;
}

/** protocolVersion do cliente: inteiro ou null (cliente antigo não manda). */
export function parseProtocolVersion(raw) {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : null;
}

const MODE_ALIASES = { "1v1": "1x1", "2v2": "2x2", tag: "2x2", free_for_all: "ffa", ffa4: "ffa" };

/**
 * Normaliza as opções da sala vindas do POST /rooms (aceita camelCase
 * e snake_case). Retorna {ok:true, options:{mode, fillAi, maxSlots,
 * maxPeers}} ou {ok:false, error:"BAD_MODE"}.
 * Regras: modo é inicial; cliente v3 pode criar 1x1 com 4 PCs/4 slots
 * (2 jogam, demais espectam). Cliente antigo sem v3/capacidade explícita
 * continua 2/2. Sem mode: maxPeers>2 infere
 * ffa; senão 1x1 (cliente antigo só manda maxPeers:2 ou nada).
 */
export function sanitizeRoomOptions(raw = {}) {
  const src = raw && typeof raw === "object" ? raw : {};
  let mode = typeof src.mode === "string" ? src.mode.trim().toLowerCase() : "";
  mode = MODE_ALIASES[mode] || mode;
  const rawMaxPeers = src.maxPeers ?? src.max_peers ?? src.maxPcs ?? src.max_pcs;
  if (!mode) mode = clampMaxPeers(rawMaxPeers) > 2 ? "ffa" : "1x1";
  if (!ROOM_MODES.has(mode)) return { ok: false, error: "BAD_MODE" };

  const protocolVersion = parseProtocolVersion(src.protocolVersion ?? src.protocol_version);
  const explicitCapacity = Number(src.maxSlots ?? src.max_slots ?? 0) > 2 || Number(rawMaxPeers ?? 0) > 2;
  if (mode === "1x1" && (protocolVersion || 0) < 3 && !explicitCapacity) {
    return {
      ok: true,
      options: { mode, fillAi: Boolean(src.fillAi ?? src.fill_ai ?? false), maxSlots: 2, maxPeers: 2, protocolVersion },
    };
  }
  const rawSlots = Number(src.maxSlots ?? src.max_slots);
  const maxSlots = Number.isFinite(rawSlots)
    ? Math.min(DEFAULTS.maxSlotsCap, Math.max(2, Math.round(rawSlots)))
    : DEFAULTS.maxSlotsCap;
  const maxPeers = Math.min(
    maxSlots,
    rawMaxPeers === undefined || rawMaxPeers === null ? maxSlots : clampMaxPeers(rawMaxPeers),
  );
  const fillAi = Boolean(src.fillAi ?? src.fill_ai ?? false);
  return { ok: true, options: { mode, fillAi, maxSlots, maxPeers, protocolVersion } };
}

/** Sala que exige cliente novo (protocolo >= 3) pra não quebrar o antigo. */
export function isMultiRoom(options) {
  if (!options) return false;
  return (
    options.mode !== "1x1" ||
    options.maxPeers > 2 ||
    options.maxSlots > 2 ||
    Boolean(options.fillAi) ||
    Number(options.protocolVersion || 0) >= PROTOCOL_VERSION
  );
}

// ---------- senha: PBKDF2-HMAC-SHA256 com salt (WebCrypto: Worker + Node) ----------

export function randomSaltHex(bytes = 16) {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return [...buf].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export async function hashPassword(password, saltHex, iterations = DEFAULTS.pbkdf2Iterations) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations },
    key,
    256,
  );
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function verifyPassword(password, saltHex, expectedHashHex, iterations) {
  const actual = await hashPassword(password, saltHex, iterations);
  return timingSafeEqualHex(actual, expectedHashHex);
}

// ---------- estado da sala (puro; sockets ficam no Durable Object) ----------

export class RoomState {
  constructor({ code, maxPeers, createdAt, expiresAt, options = null }) {
    this.code = code;
    this.options = options || sanitizeRoomOptions({ maxPeers }).options;
    this.maxPeers = this.options.maxPeers;
    this.createdAt = createdAt;
    this.expiresAt = expiresAt;
    this.peers = new Map(); // id -> {id, name, role, slot, ready, joinedAt}
    this.closed = false;
  }

  isExpired(now) {
    return now >= this.expiresAt;
  }

  /** Menor slot livre (0..maxPeers-1); -1 se lotada. Slot é o ID
   * estável do jogador na sala: não muda enquanto conectado e o
   * slot de quem saiu pode ser reusado por quem entrar depois. */
  freeSlot() {
    const used = new Set([...this.peers.values()].map((p) => p.slot));
    for (let slot = 0; slot < this.maxPeers; slot++) if (!used.has(slot)) return slot;
    return -1;
  }

  /** Primeiro a entrar é o host (slot 0); os demais, guests. */
  addPeer({ id, name }, now) {
    if (this.closed) return { ok: false, error: "ROOM_CLOSED" };
    if (this.isExpired(now)) return { ok: false, error: "ROOM_EXPIRED" };
    if (this.peers.has(id)) return { ok: false, error: "PEER_EXISTS" };
    if (this.peers.size >= this.maxPeers) return { ok: false, error: "ROOM_FULL" };
    const slot = this.freeSlot();
    if (slot < 0) return { ok: false, error: "ROOM_FULL" };
    const peer = {
      id,
      name: sanitizeName(name),
      role: this.peers.size === 0 ? "host" : "guest",
      slot,
      ready: false,
      joinedAt: now,
    };
    this.peers.set(id, peer);
    return { ok: true, peer };
  }

  /** Recoloca um peer já conectado (reconstrução pós-hibernação do
   * Durable Object), preservando slot/role originais. */
  restorePeer({ id, name, role, slot, ready, joinedAt }) {
    const peer = {
      id,
      name: sanitizeName(name),
      role: role === "host" ? "host" : "guest",
      slot: Number.isInteger(slot) && slot >= 0 && slot < this.maxPeers ? slot : this.freeSlot(),
      ready: Boolean(ready),
      joinedAt: joinedAt || 0,
    };
    this.peers.set(id, peer);
    return peer;
  }

  peerBySlot(slot) {
    for (const peer of this.peers.values()) if (peer.slot === slot) return peer;
    return null;
  }

  /** Host saindo fecha a sala (sem migração de host na v1). */
  removePeer(id) {
    const peer = this.peers.get(id);
    if (!peer) return { removed: null, roomClosed: this.closed };
    this.peers.delete(id);
    if (peer.role === "host") this.closed = true;
    return { removed: peer, roomClosed: this.closed };
  }

  setReady(id, ready) {
    const peer = this.peers.get(id);
    if (!peer) return false;
    peer.ready = Boolean(ready);
    return true;
  }

  /**
   * Quem recebe uma mensagem de `fromId`: `toId` específico ou todos os
   * outros. Retorna null se o destinatário não existe.
   */
  recipients(fromId, toId) {
    if (!this.peers.has(fromId)) return null;
    if (toId) {
      if (toId === fromId || !this.peers.has(toId)) return null;
      return [toId];
    }
    return [...this.peers.keys()].filter((id) => id !== fromId);
  }

  /** Lista pública ordenada por slot (host primeiro). */
  publicPeers() {
    return [...this.peers.values()]
      .sort((a, b) => a.slot - b.slot)
      .map(({ id, name, role, slot, ready }) => ({ id, name, role, slot, ready }));
  }
}

// ---------- validação de mensagens do cliente ----------

const SIGNAL_KINDS = new Set(["offer", "answer", "ice"]);
const ENDPOINT_TRANSPORTS = new Set(["webrtc", "enet", "websocket"]);

/**
 * Valida uma mensagem crua (string JSON) do cliente já autenticado.
 * Tipos: signal (SDP offer/answer + ICE), endpoint (endereço direto),
 * relay (payload opaco do jogo via servidor — fallback), ready, ping.
 */
export function validateClientMessage(raw, maxBytes = DEFAULTS.maxMessageBytes) {
  if (typeof raw !== "string") return { ok: false, error: "BAD_MESSAGE" };
  if (byteLength(raw) > maxBytes) return { ok: false, error: "MESSAGE_TOO_LARGE" };
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return { ok: false, error: "BAD_JSON" };
  }
  if (!msg || typeof msg !== "object" || typeof msg.type !== "string") {
    return { ok: false, error: "BAD_MESSAGE" };
  }
  const to = typeof msg.to === "string" && msg.to.length <= 64 ? msg.to : undefined;

  switch (msg.type) {
    case "ping":
      // `t` opcional do cliente volta no pong pra medir RTT.
      return { ok: true, msg: { type: "ping", t: Number.isFinite(msg.t) ? msg.t : null } };
    case "ready":
      return { ok: true, msg: { type: "ready", ready: Boolean(msg.ready) } };
    case "signal": {
      if (!SIGNAL_KINDS.has(msg.kind)) return { ok: false, error: "BAD_SIGNAL_KIND" };
      if (msg.kind === "ice") {
        const c = msg.candidate;
        if (!c || typeof c !== "object" || typeof c.candidate !== "string" || c.candidate.length > 2048) {
          return { ok: false, error: "BAD_ICE_CANDIDATE" };
        }
        return {
          ok: true,
          msg: {
            type: "signal",
            kind: "ice",
            to,
            candidate: {
              candidate: c.candidate,
              sdpMid: typeof c.sdpMid === "string" ? c.sdpMid.slice(0, 64) : null,
              sdpMLineIndex: Number.isInteger(c.sdpMLineIndex) ? c.sdpMLineIndex : null,
            },
          },
        };
      }
      if (typeof msg.sdp !== "string" || msg.sdp.length < 10 || msg.sdp.length > 32768) {
        return { ok: false, error: "BAD_SDP" };
      }
      return { ok: true, msg: { type: "signal", kind: msg.kind, to, sdp: msg.sdp } };
    }
    case "endpoint": {
      // Endereço direto (ex.: host ENet/WebSocket com porta aberta).
      // Atenção: isto expõe o IP do host para quem tem código+senha.
      if (!ENDPOINT_TRANSPORTS.has(msg.transport)) return { ok: false, error: "BAD_TRANSPORT" };
      const address = typeof msg.address === "string" ? msg.address.trim() : "";
      const port = Number(msg.port);
      if (!address || address.length > 255 || /[\s/\\]/.test(address)) {
        return { ok: false, error: "BAD_ENDPOINT" };
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, error: "BAD_ENDPOINT" };
      }
      return { ok: true, msg: { type: "endpoint", to, transport: msg.transport, address, port } };
    }
    case "relay": {
      // Payload opaco do jogo repassado pelo servidor (fallback sem P2P).
      if (typeof msg.channel !== "string" || !msg.channel || msg.channel.length > 32) {
        return { ok: false, error: "BAD_CHANNEL" };
      }
      if (!("data" in msg)) return { ok: false, error: "BAD_RELAY_DATA" };
      // Relay é pra input/snapshot pequeno, não pra arquivo.
      if (byteLength(JSON.stringify(msg.data)) > 4096) return { ok: false, error: "RELAY_TOO_LARGE" };
      return { ok: true, msg: { type: "relay", to, channel: msg.channel, data: msg.data } };
    }
    default:
      return { ok: false, error: "UNKNOWN_TYPE" };
  }
}

/**
 * Primeira mensagem após conectar:
 * {type:"auth", password, name, protocolVersion?}.
 * Cliente antigo (1x1) não manda protocolVersion -> null; o Worker
 * usa isso pra recusar cliente antigo em sala multi (CLIENT_TOO_OLD)
 * em vez de deixar ele entrar e quebrar em silêncio.
 */
export function validateAuthMessage(raw, maxBytes = 4096) {
  if (typeof raw !== "string" || byteLength(raw) > maxBytes) return { ok: false, error: "BAD_AUTH" };
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return { ok: false, error: "BAD_JSON" };
  }
  if (!msg || msg.type !== "auth" || typeof msg.password !== "string") {
    return { ok: false, error: "AUTH_REQUIRED" };
  }
  return {
    ok: true,
    password: msg.password,
    name: sanitizeName(msg.name),
    protocolVersion: parseProtocolVersion(msg.protocolVersion),
  };
}

// ---------- proteções simples ----------

/** Trava tentativas de senha errada por sala. */
export class JoinGuard {
  constructor({ maxFailures = DEFAULTS.joinMaxFailures, lockMs = DEFAULTS.joinLockMs } = {}) {
    this.maxFailures = maxFailures;
    this.lockMs = lockMs;
    this.failures = 0;
    this.lockedUntil = 0;
  }
  isLocked(now) {
    return now < this.lockedUntil;
  }
  recordFailure(now) {
    this.failures += 1;
    if (this.failures >= this.maxFailures) {
      this.lockedUntil = now + this.lockMs;
      this.failures = 0;
      return true;
    }
    return false;
  }
  recordSuccess() {
    this.failures = 0;
    this.lockedUntil = 0;
  }
  toJSON() {
    return { failures: this.failures, lockedUntil: this.lockedUntil };
  }
  static fromJSON(data, opts) {
    const g = new JoinGuard(opts);
    if (data) {
      g.failures = Number(data.failures) || 0;
      g.lockedUntil = Number(data.lockedUntil) || 0;
    }
    return g;
  }
}

/** Janela fixa por chave (peer): no máximo `limit` mensagens por minuto. */
export class RateLimiter {
  constructor(limitPerMinute = DEFAULTS.rateLimitPerMinute) {
    this.limit = limitPerMinute;
    this.windows = new Map(); // key -> {start, count}
  }
  allow(key, now) {
    const w = this.windows.get(key);
    if (!w || now - w.start >= 60_000) {
      this.windows.set(key, { start: now, count: 1 });
      return true;
    }
    w.count += 1;
    return w.count <= this.limit;
  }
  forget(key) {
    this.windows.delete(key);
  }
}
