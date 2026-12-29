import crypto from 'crypto';
import http from 'http';
import { WebSocketServer, WebSocket } from 'ws';

const PORT = Number(process.env.PORT || 3000);
const MAX_PACKET_BYTES = 1048576;
const MAX_ROOMS = 256;
const MAX_PEERS_PER_ROOM = 17;
const MAX_CONNS_PER_IP = 128;
const IDLE_TIMEOUT_MS = 120000;
const HOST_GRACE_MS = 180000;
const RATE_LIMIT_PER_SEC = 600;
const ROOM_HASH_RE = /^[0-9a-f]{24}$/;
const BANNED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const conns = new Map();
const rooms = new Map();
const ipCounts = new Map();
let nextConnId = 1;

function safeConstEq(a, b) {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length || ab.length === 0) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function cleanObj(v, d = 0) {
  if (d > 8 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => cleanObj(x, d + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) {
    if (!BANNED_KEYS.has(k)) out[k] = cleanObj(val, d + 1);
  }
  return out;
}

function send(cid, payload) {
  const rec = conns.get(cid);
  if (!rec || rec.ws.readyState !== WebSocket.OPEN) return;
  const txt = JSON.stringify(payload);
  if (Buffer.byteLength(txt, 'utf8') <= MAX_PACKET_BYTES) rec.ws.send(txt);
}

function checkRate(rec, now) {
  if (now - rec.rateStart >= 1000) {
    rec.rateStart = now;
    rec.rateCount = 1;
    return true;
  }
  rec.rateCount += 1;
  return rec.rateCount <= RATE_LIMIT_PER_SEC;
}

function destroyRoom(roomHash, reason) {
  const rm = rooms.get(roomHash);
  if (!rm) return;
  rooms.delete(roomHash);
  for (const cid of Array.from(rm.peers.values())) {
    const rec = conns.get(cid);
    if (rec) {
      rec.room = '';
      send(cid, { t: 'error', reason });
      closeConn(cid);
    }
  }
}

function closeConn(cid) {
  const rec = conns.get(cid);
  if (!rec) return;
  conns.delete(cid);
  const n = (ipCounts.get(rec.ip) || 1) - 1;
  if (n <= 0) ipCounts.delete(rec.ip);
  else ipCounts.set(rec.ip, n);
  try {
    if (rec.ws.readyState === WebSocket.OPEN || rec.ws.readyState === WebSocket.CONNECTING) rec.ws.close();
  } catch {}
  if (!rec.room) return;
  const rm = rooms.get(rec.room);
  if (!rm) return;
  if (rec.isHost) {
    if (rm.hostToken) {
      if (rm.hostCid === cid) {
        rm.hostCid = 0;
        rm.hostOfflineSince = Date.now();
        rm.peers.delete(1);
        for (const gcid of rm.peers.values()) send(gcid, { t: 'host_away' });
      }
      return;
    }
    destroyRoom(rec.room, 'closed');
  } else {
    if (rm.peers.get(rec.peerId) === cid) rm.peers.delete(rec.peerId);
    if (rm.hostCid > 0 && conns.has(rm.hostCid)) send(rm.hostCid, { t: 'peer_left', id: rec.peerId });
  }
}

function handleMsg(cid, pkt) {
  const rec = conns.get(cid);
  if (!rec) return;
  const t = typeof pkt.t === 'string' ? pkt.t : '';
  if (t === 'ping') return send(cid, { t: 'pong' });
  if (t === 'probe') {
    const h = typeof pkt.room === 'string' ? pkt.room : '';
    if (!ROOM_HASH_RE.test(h)) return send(cid, { t: 'probe_result', found: false, reason: 'invalid_room' });
    const rm = rooms.get(h);
    if (!rm) return send(cid, { t: 'probe_result', found: false, reason: 'not_found' });
    const up = rm.hostCid > 0 && conns.has(rm.hostCid);
    return send(cid, { t: 'probe_result', found: true, host_away: !up, peer_count: rm.peers.size });
  }
  if (t === 'register') {
    if (rec.room) return;
    const h = typeof pkt.room === 'string' ? pkt.room : '';
    if (!ROOM_HASH_RE.test(h)) return send(cid, { t: 'error', reason: 'invalid_room' });
    let tok = typeof pkt.host_token === 'string' ? pkt.host_token.trim() : '';
    if (tok.length > 128) tok = tok.slice(0, 128);
    const ex = rooms.get(h);
    if (ex) {
      if (!ex.hostToken || !tok || !safeConstEq(ex.hostToken, tok)) return send(cid, { t: 'error', reason: 'room_exists' });
      const old = ex.hostCid;
      if (old > 0 && old !== cid && conns.has(old)) {
        const orec = conns.get(old);
        if (orec) { orec.room = ''; orec.isHost = false; orec.peerId = 0; }
        closeConn(old);
      }
      ex.hostCid = cid;
      ex.hostOfflineSince = 0;
      ex.peers.set(1, cid);
      rec.room = h;
      rec.peerId = 1;
      rec.isHost = true;
      const gids = [];
      for (const [gid, gcid] of ex.peers.entries()) {
        if (gid > 1 && conns.has(gcid)) gids.push(gid);
      }
      send(cid, { t: 'registered', reclaimed: true, peers: gids });
      for (const gid of gids) send(ex.peers.get(gid), { t: 'host_back' });
      return;
    }
    if (rooms.size >= MAX_ROOMS) return send(cid, { t: 'error', reason: 'full' });
    rooms.set(h, { hostCid: cid, hostToken: tok, hostOfflineSince: 0, peers: new Map([[1, cid]]), nextId: 2 });
    rec.room = h;
    rec.peerId = 1;
    rec.isHost = true;
    return send(cid, { t: 'registered', reclaimed: false });
  }
  if (t === 'join') {
    if (rec.room) return;
    const h = typeof pkt.room === 'string' ? pkt.room : '';
    if (!ROOM_HASH_RE.test(h)) return send(cid, { t: 'error', reason: 'invalid_room' });
    const rm = rooms.get(h);
    if (!rm) return send(cid, { t: 'error', reason: 'not_found' });
    if (rm.peers.size >= MAX_PEERS_PER_ROOM) return send(cid, { t: 'error', reason: 'full' });
    const pid = rm.nextId++;
    rm.peers.set(pid, cid);
    rec.room = h;
    rec.peerId = pid;
    rec.isHost = false;
    const away = rm.hostCid <= 0 || !conns.has(rm.hostCid);
    send(cid, { t: 'joined', id: pid, host_away: away });
    if (!away) send(rm.hostCid, { t: 'peer_joined', id: pid });
    return;
  }
  if (!rec.room) return;
  const rm = rooms.get(rec.room);
  if (!rm) return;
  if (t === 'close_room') {
    if (rec.isHost) destroyRoom(rec.room, 'closed');
    return;
  }
  if (t === 'kick') {
    if (!rec.isHost) return;
    const kid = typeof pkt.id === 'number' ? Math.trunc(pkt.id) : 0;
    if (kid > 1 && rm.peers.has(kid)) closeConn(rm.peers.get(kid));
    return;
  }
  if (t === 'msg') {
    const to = typeof pkt.to === 'number' ? Math.trunc(pkt.to) : 0;
    if (!rec.isHost && to !== 1) return;
    const tcid = rm.peers.get(to);
    if (tcid === undefined || !conns.has(tcid)) return;
    const out = { ...pkt, t: 'msg', from: rec.peerId };
    delete out.to;
    send(tcid, out);
  }
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: true, rooms: rooms.size }));
});

const wss = new WebSocketServer({ server, maxPayload: MAX_PACKET_BYTES });

wss.on('connection', (ws, req) => {
  const fwd = req.headers['x-forwarded-for'];
  const ip = typeof fwd === 'string' && fwd.length > 0 ? fwd.split(',')[0].trim().slice(0, 64) : (req.socket.remoteAddress || 'unknown');
  const cnt = ipCounts.get(ip) || 0;
  if (cnt >= MAX_CONNS_PER_IP) return ws.close();
  const cid = nextConnId++;
  ipCounts.set(ip, cnt + 1);
  const now = Date.now();
  conns.set(cid, { id: cid, ws, ip, room: '', peerId: 0, isHost: false, lastSeen: now, rateStart: now, rateCount: 0 });
  ws.on('pong', () => { const r = conns.get(cid); if (r) r.lastSeen = Date.now(); });
  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    const r = conns.get(cid);
    if (!r) return;
    const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data);
    if (buf.length === 0 || buf.length > MAX_PACKET_BYTES) return closeConn(cid);
    const ms = Date.now();
    r.lastSeen = ms;
    if (!checkRate(r, ms)) return;
    let parsed;
    try { parsed = JSON.parse(buf.toString('utf8')); } catch { return; }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
    handleMsg(cid, cleanObj(parsed));
  });
  ws.on('close', () => closeConn(cid));
  ws.on('error', () => closeConn(cid));
});

const sweep = setInterval(() => {
  const now = Date.now();
  for (const [cid, r] of conns.entries()) {
    if (now - r.lastSeen > IDLE_TIMEOUT_MS) { closeConn(cid); continue; }
    if (r.ws.readyState === WebSocket.OPEN) { try { r.ws.ping(); } catch { closeConn(cid); } }
  }
  for (const [h, rm] of rooms.entries()) {
    if (rm.hostCid === 0 && now - rm.hostOfflineSince > HOST_GRACE_MS) destroyRoom(h, 'expired');
  }
}, 20000);
sweep.unref();

server.listen(PORT, '0.0.0.0', () => console.log(`relay on ${PORT}`));