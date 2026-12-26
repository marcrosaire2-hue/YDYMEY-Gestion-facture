import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const SESSION_DAYS = 30;
export const COOKIE = 'fb_session';

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  const [alg, saltB64, keyB64] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const expected = Buffer.from(keyB64, 'base64');
  const key = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length);
  return crypto.timingSafeEqual(key, expected);
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Sessions are stored in MongoDB; a TTL index on expires_at removes expired ones.
export async function createSession(db, userId, { remember = true } = {}) {
  const token = crypto.randomBytes(32).toString('base64url');
  // Without "Rester connecté": browser-session cookie, and at most 12 hours server-side.
  const ttl = remember ? SESSION_DAYS * 86400000 : 12 * 3600000;
  await db.collection('sessions').insertOne({ _id: sha256(token), user_id: userId, expires_at: new Date(Date.now() + ttl) });
  return { token, maxAge: remember ? ttl : undefined };
}

export async function destroySession(db, token) {
  if (token) await db.collection('sessions').deleteOne({ _id: sha256(token) });
}

export async function userFromToken(db, token) {
  if (!token) return null;
  const s = await db.collection('sessions').findOne({ _id: sha256(token), expires_at: { $gt: new Date() } });
  if (!s) return null;
  const u = await db.collection('users').findOne({ _id: s.user_id }, { projection: { email: 1, name: 1, demo_data: 1 } });
  return u ? { id: u._id, email: u.email, name: u.name, demo_data: u.demo_data || 0 } : null;
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** Very small in-memory limiter for login attempts (per IP + email). */
const attempts = new Map();
export function tooManyAttempts(key) {
  const now = Date.now();
  const rec = attempts.get(key);
  if (!rec || now - rec.start > 15 * 60000) return false;
  return rec.count >= 10;
}
export function recordFailure(key) {
  const now = Date.now();
  const rec = attempts.get(key);
  if (!rec || now - rec.start > 15 * 60000) attempts.set(key, { start: now, count: 1 });
  else rec.count++;
}
export function clearFailures(key) { attempts.delete(key); }
