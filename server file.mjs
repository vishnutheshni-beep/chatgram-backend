// Chatgram backend — zero-dependency Node.js REST API.
// Real multi-user: register/login, follow, posts, likes, comments, chat, notifications.
// Storage: JSON file DB (DB_PATH). See README for free-host persistence caveat + Postgres path.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'chatgram-db.json');
const SECRET = process.env.TOKEN_SECRET || process.env.JWT_SECRET || '';
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const MAX_BODY = 1024 * 1024; // 1 MB JSON (allows one compressed photo as base64)
const MAX_IMAGE_CHARS = 700000;

if (!SECRET) {
  console.warn('[chatgram] WARNING: TOKEN_SECRET/JWT_SECRET not set — using an ephemeral secret. ' +
    'Logins will reset on every restart. Set TOKEN_SECRET in production (Render can generate one).');
}
const SIGNING_SECRET = SECRET || crypto.randomBytes(32).toString('hex');

// ---------------- DB ----------------
function emptyDb() {
  return { users: [], posts: [], comments: [], likes: [], follows: [], messages: [], notifications: [] };
}
function loadDb() {
  try {
    const raw = fs.readFileSync(DB_PATH, 'utf8');
    const db = JSON.parse(raw);
    for (const k of Object.keys(emptyDb())) if (!Array.isArray(db[k])) db[k] = [];
    return db;
  } catch { return emptyDb(); }
}
let db = loadDb();
function saveDb() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const tmp = DB_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_PATH); // atomic-ish replace
}
const now = () => new Date().toISOString();
const uid = () => crypto.randomUUID();

// Seed ONLY the official account + welcome post. No fake/sample profiles.
function seed() {
  if (db.users.some(u => u.username === 'chatgram.in')) return;
  const official = {
    id: uid(), username: 'chatgram.in', displayName: 'Chatgram Official',
    bio: 'Connect. Share. Chat. 🌈 Official Chatgram account.',
    // Random unusable password: nobody can log in as the official account.
    passwordHash: hashPassword(crypto.randomBytes(32).toString('hex')),
    verified: true, official: true, createdAt: now(),
  };
  db.users.push(official);
  db.posts.push({
    id: uid(), authorId: official.id, caption: 'Connect. Share. Chat. 🌈 Welcome to Chatgram!',
    gradient: 0, image: null, createdAt: now(),
  });
  saveDb();
}

// ---------------- auth helpers ----------------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  try {
    const [scheme, salt, hash] = String(stored).split(':');
    if (scheme !== 'scrypt' || !salt || !hash) return false;
    const candidate = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(hash, 'hex');
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  } catch { return false; }
}
const b64url = (buf) => Buffer.from(buf).toString('base64url');
function signToken(user) {
  const payload = b64url(JSON.stringify({ sub: user.id, username: user.username, exp: Date.now() + TOKEN_TTL_MS }));
  const sig = crypto.createHmac('sha256', SIGNING_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
function verifyToken(token) {
  try {
    const [payload, sig] = String(token || '').split('.');
    if (!payload || !sig) return null;
    const expected = crypto.createHmac('sha256', SIGNING_SECRET).update(payload).digest('base64url');
    const a = Buffer.from(sig), b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.sub || !data.exp || data.exp < Date.now()) return null;
    return db.users.find(u => u.id === data.sub) || null;
  } catch { return null; }
}

// ---------------- view models ----------------
const userById = (id) => db.users.find(u => u.id === id);
const userByName = (name) => db.users.find(u => u.username === String(name || '').toLowerCase());
const isFollowing = (followerId, followingId) =>
  db.follows.some(f => f.followerId === followerId && f.followingId === followingId);

function publicUser(u, viewer) {
  return {
    id: u.id, username: u.username, displayName: u.displayName, bio: u.bio || '',
    verified: !!u.verified, official: !!u.official, createdAt: u.createdAt,
    followersCount: db.follows.filter(f => f.followingId === u.id).length,
    followingCount: db.follows.filter(f => f.followerId === u.id).length,
    postsCount: db.posts.filter(p => p.authorId === u.id).length,
    isFollowing: viewer ? isFollowing(viewer.id, u.id) : false,
    isMe: viewer ? viewer.id === u.id : false,
  };
}
function publicPost(p, viewer) {
  const author = userById(p.authorId);
  return {
    id: p.id,
    author: author ? publicUser(author, viewer) : { username: 'unknown', displayName: 'Unknown' },
    caption: p.caption, gradient: p.gradient ?? 0, image: p.image || null,
    createdAt: p.createdAt,
    likesCount: db.likes.filter(l => l.postId === p.id).length,
    commentsCount: db.comments.filter(c => c.postId === p.id).length,
    likedByMe: viewer ? db.likes.some(l => l.postId === p.id && l.userId === viewer.id) : false,
  };
}
function notify(userId, actor, type, text, postId = null) {
  if (userId === actor.id) return;
  db.notifications.push({
    id: uid(), userId, actorId: actor.id, type, text, postId, read: false, createdAt: now(),
  });
}

// ---------------- validation ----------------
const USERNAME_RE = /^[a-z0-9._]{3,30}$/;
function cleanStr(v, max) {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m) => { throw new HttpError(400, m); };

// ---------------- rate limiting (in-memory, per IP) ----------------
const hits = new Map();
function rateLimit(req, bucket, limit, windowMs) {
  const key = `${bucket}:${req.socket.remoteAddress || 'unknown'}`;
  const t = Date.now();
  const arr = (hits.get(key) || []).filter(x => t - x < windowMs);
  arr.push(t);
  hits.set(key, arr);
  if (arr.length > limit) throw new HttpError(429, 'Too many requests. Konjam wait pannitu try pannunga.');
}

// ---------------- HTTP plumbing ----------------
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new HttpError(413, 'Request too large. Photo romba perusu, chinna photo try pannunga.')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new HttpError(400, 'Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}
function requireAuth(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const user = verifyToken(token);
  if (!user) throw new HttpError(401, 'Login expired / invalid. Marupadiyum login pannunga.');
  return user;
}

// ---------------- routes ----------------
async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const method = req.method;
  if (method === 'OPTIONS') return send(res, 204, {});
  rateLimit(req, 'general', 600, 60 * 1000);

  // GET /  and  GET /health
  if (method === 'GET' && (parts.length === 0 || (parts.length === 1 && parts[0] === 'health'))) {
    return send(res, 200, { ok: true, service: 'chatgram-backend', time: now(),
      users: db.users.length, posts: db.posts.length });
  }
  if (parts[0] !== 'api') throw new HttpError(404, 'Not found');

  // ---- auth ----
  if (method === 'POST' && parts[1] === 'auth' && parts[2] === 'register') {
    rateLimit(req, 'auth', 30, 15 * 60 * 1000);
    const body = await readBody(req);
    const username = cleanStr(body.username, 30).toLowerCase().replace(/^@/, '');
    const displayName = cleanStr(body.displayName, 60) || username;
    const password = typeof body.password === 'string' ? body.password : '';
    if (!USERNAME_RE.test(username)) bad('Username 3-30 characters: small letters, numbers, dot, underscore mattum.');
    if (password.length < 6) bad('Password minimum 6 characters venum.');
    if (userByName(username)) throw new HttpError(409, 'Indha username already irukku. Vera username try pannunga.');
    const user = {
      id: uid(), username, displayName, bio: cleanStr(body.bio, 300),
      passwordHash: hashPassword(password), verified: false, official: false, createdAt: now(),
    };
    db.users.push(user); saveDb();
    return send(res, 201, { token: signToken(user), user: publicUser(user, user) });
  }
  if (method === 'POST' && parts[1] === 'auth' && parts[2] === 'login') {
    rateLimit(req, 'auth', 30, 15 * 60 * 1000);
    const body = await readBody(req);
    const username = cleanStr(body.username, 30).toLowerCase().replace(/^@/, '');
    const password = typeof body.password === 'string' ? body.password : '';
    const user = userByName(username);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      throw new HttpError(401, 'Username or password wrong. Check pannitu try pannunga.');
    }
    return send(res, 200, { token: signToken(user), user: publicUser(user, user) });
  }

  // Everything below needs login.
  const me = requireAuth(req);

  if (method === 'GET' && parts[1] === 'me' && parts.length === 2) {
    const posts = db.posts.filter(p => p.authorId === me.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(p => publicPost(p, me));
    return send(res, 200, { user: publicUser(me, me), posts });
  }
  if (method === 'PATCH' && parts[1] === 'me' && parts.length === 2) {
    const body = await readBody(req);
    if (body.displayName !== undefined) {
      const dn = cleanStr(body.displayName, 60);
      if (!dn) bad('Display name empty irukka koodadhu.');
      me.displayName = dn;
    }
    if (body.bio !== undefined) me.bio = cleanStr(body.bio, 300);
    saveDb();
    return send(res, 200, { user: publicUser(me, me) });
  }

  // ---- users ----
  if (method === 'GET' && parts[1] === 'users' && parts.length === 2) {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const users = db.users
      .filter(u => !q || u.username.includes(q) || u.displayName.toLowerCase().includes(q))
      .sort((a, b) => (b.official - a.official) || a.username.localeCompare(b.username))
      .slice(0, 100)
      .map(u => publicUser(u, me));
    return send(res, 200, { users });
  }
  if (parts[1] === 'users' && parts[2]) {
    const target = userByName(parts[2]);
    if (!target) throw new HttpError(404, 'User kedakkala.');
    if (method === 'GET' && parts.length === 3) {
      const posts = db.posts.filter(p => p.authorId === target.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(p => publicPost(p, me));
      return send(res, 200, { user: publicUser(target, me), posts });
    }
    if (method === 'GET' && parts[3] === 'followers') {
      const users = db.follows.filter(f => f.followingId === target.id)
        .map(f => userById(f.followerId)).filter(Boolean).map(u => publicUser(u, me));
      return send(res, 200, { users });
    }
    if (method === 'GET' && parts[3] === 'following') {
      const users = db.follows.filter(f => f.followerId === target.id)
        .map(f => userById(f.followingId)).filter(Boolean).map(u => publicUser(u, me));
      return send(res, 200, { users });
    }
    if (method === 'POST' && parts[3] === 'follow') {
      if (target.id === me.id) bad('Ungalaye follow panna mudiyaadhu.');
      if (!isFollowing(me.id, target.id)) {
        db.follows.push({ followerId: me.id, followingId: target.id, createdAt: now() });
        notify(target.id, me, 'follow', `@${me.username} started following you`);
        saveDb();
      }
      return send(res, 200, { user: publicUser(target, me) });
    }
    if ((method === 'DELETE' && parts[3] === 'follow') ||
        (method === 'POST' && parts[3] === 'unfollow')) {
      db.follows = db.follows.filter(f => !(f.followerId === me.id && f.followingId === target.id));
      saveDb();
      return send(res, 200, { user: publicUser(target, me) });
    }
  }

  // ---- posts / feed ----
  if (method === 'GET' && parts[1] === 'feed' && parts.length === 2) {
    // Simple chronological feed of all real posts (small community). Official welcome included.
    const posts = [...db.posts]
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, 100).map(p => publicPost(p, me));
    return send(res, 200, { posts });
  }
  if (method === 'POST' && parts[1] === 'posts' && parts.length === 2) {
    const body = await readBody(req);
    const caption = cleanStr(body.caption, 1000);
    let image = null;
    if (body.image !== undefined && body.image !== null && body.image !== '') {
      if (typeof body.image !== 'string' || body.image.length > MAX_IMAGE_CHARS ||
          !/^[A-Za-z0-9+/=]+$/.test(body.image)) {
        bad('Photo too large / invalid. Chinna photo try pannunga.');
      }
      image = body.image;
    }
    if (!caption && !image) bad('Caption or photo, edhavadhu onnu venum.');
    const gradient = Number.isInteger(body.gradient) ? Math.abs(body.gradient) % 8 : 0;
    const post = { id: uid(), authorId: me.id, caption, gradient, image, createdAt: now() };
    db.posts.push(post); saveDb();
    return send(res, 201, { post: publicPost(post, me) });
  }
  if (parts[1] === 'posts' && parts[2]) {
    const post = db.posts.find(p => p.id === parts[2]);
    if (!post) throw new HttpError(404, 'Post kedakkala.');
    if (method === 'GET' && parts.length === 3) {
      return send(res, 200, { post: publicPost(post, me) });
    }
    if (method === 'POST' && parts[3] === 'like') {
      const existing = db.likes.find(l => l.postId === post.id && l.userId === me.id);
      if (existing) {
        db.likes = db.likes.filter(l => l !== existing);
      } else {
        db.likes.push({ postId: post.id, userId: me.id, createdAt: now() });
        notify(post.authorId, me, 'like', `@${me.username} liked your post`, post.id);
      }
      saveDb();
      return send(res, 200, { post: publicPost(post, me) });
    }
    if (method === 'DELETE' && parts[3] === 'like') {
      db.likes = db.likes.filter(l => !(l.postId === post.id && l.userId === me.id));
      saveDb();
      return send(res, 200, { post: publicPost(post, me) });
    }
    if (method === 'GET' && parts[3] === 'comments') {
      const comments = db.comments.filter(c => c.postId === post.id)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
        .map(c => {
          const author = userById(c.authorId);
          return { id: c.id, text: c.text, createdAt: c.createdAt,
            author: author ? publicUser(author, me) : { username: 'unknown', displayName: 'Unknown' } };
        });
      return send(res, 200, { comments });
    }
    if (method === 'POST' && parts[3] === 'comments') {
      const body = await readBody(req);
      const text = cleanStr(body.text, 500);
      if (!text) bad('Comment empty irukka koodadhu.');
      const comment = { id: uid(), postId: post.id, authorId: me.id, text, createdAt: now() };
      db.comments.push(comment);
      notify(post.authorId, me, 'comment', `@${me.username} commented: ${text.slice(0, 80)}`, post.id);
      saveDb();
      return send(res, 201, { comment: { id: comment.id, text, createdAt: comment.createdAt,
        author: publicUser(me, me) }, post: publicPost(post, me) });
    }
    if (method === 'DELETE' && parts.length === 3) {
      if (post.authorId !== me.id) throw new HttpError(403, 'Unga post mattum delete panna mudiyum.');
      db.posts = db.posts.filter(p => p.id !== post.id);
      db.likes = db.likes.filter(l => l.postId !== post.id);
      db.comments = db.comments.filter(c => c.postId !== post.id);
      saveDb();
      return send(res, 200, { ok: true });
    }
  }

  // ---- messages ----
  if (method === 'GET' && parts[1] === 'conversations' && parts.length === 2) {
    const byOther = new Map();
    for (const m of db.messages) {
      if (m.fromId !== me.id && m.toId !== me.id) continue;
      const otherId = m.fromId === me.id ? m.toId : m.fromId;
      const cur = byOther.get(otherId);
      if (!cur || m.createdAt > cur.last.createdAt) {
        byOther.set(otherId, { otherId, last: m,
          unread: db.messages.filter(x => x.fromId === otherId && x.toId === me.id && !x.read).length });
      }
    }
    const conversations = [...byOther.values()]
      .sort((a, b) => b.last.createdAt.localeCompare(a.last.createdAt))
      .map(c => {
        const other = userById(c.otherId);
        return { user: other ? publicUser(other, me) : { username: 'unknown', displayName: 'Unknown' },
          lastMessage: c.last.text, lastAt: c.last.createdAt, mine: c.last.fromId === me.id,
          unreadCount: c.unread };
      });
    return send(res, 200, { conversations });
  }
  if (parts[1] === 'conversations' && parts[2]) {
    const target = userByName(parts[2]);
    if (!target) throw new HttpError(404, 'User kedakkala.');
    if (method === 'GET' && parts.length === 3) {
      let changed = false;
      const messages = db.messages
        .filter(m => (m.fromId === me.id && m.toId === target.id) ||
                     (m.fromId === target.id && m.toId === me.id))
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
        .map(m => {
          if (m.toId === me.id && !m.read) { m.read = true; changed = true; }
          return { id: m.id, text: m.text, createdAt: m.createdAt, mine: m.fromId === me.id,
            from: m.fromId === me.id ? me.username : target.username };
        });
      if (changed) saveDb();
      return send(res, 200, { user: publicUser(target, me), messages });
    }
    if (method === 'POST' && parts[3] === 'messages') {
      if (target.id === me.id) bad('Ungalukke message anuppa mudiyaadhu.');
      const body = await readBody(req);
      const text = cleanStr(body.text, 1000);
      if (!text) bad('Message empty irukka koodadhu.');
      const message = { id: uid(), fromId: me.id, toId: target.id, text, read: false, createdAt: now() };
      db.messages.push(message);
      notify(target.id, me, 'message', `@${me.username}: ${text.slice(0, 80)}`);
      saveDb();
      return send(res, 201, { message: { id: message.id, text, createdAt: message.createdAt,
        mine: true, from: me.username } });
    }
  }

  // ---- notifications ----
  if (method === 'GET' && parts[1] === 'notifications' && parts.length === 2) {
    const notifications = db.notifications.filter(n => n.userId === me.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 100)
      .map(n => {
        const actor = userById(n.actorId);
        return { id: n.id, type: n.type, text: n.text, postId: n.postId,
          read: n.read, createdAt: n.createdAt,
          actor: actor ? publicUser(actor, me) : { username: 'unknown', displayName: 'Unknown' } };
      });
    return send(res, 200, { notifications,
      unreadCount: notifications.filter(n => !n.read).length });
  }
  if (method === 'POST' && parts[1] === 'notifications' && parts[2] === 'read') {
    for (const n of db.notifications) if (n.userId === me.id) n.read = true;
    saveDb();
    return send(res, 200, { ok: true });
  }

  throw new HttpError(404, 'Not found');
}

seed();
const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    const status = err instanceof HttpError ? err.status : 500;
    if (status >= 500) console.error('[chatgram] error:', err);
    if (!res.headersSent) send(res, status, { error: err.message || 'Server error' });
  });
});
server.listen(PORT, () => {
  console.log(`[chatgram] backend listening on port ${PORT}, db=${DB_PATH}`);
});
