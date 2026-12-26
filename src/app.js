import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nextId, withTx, nowStamp } from './db.js';
import { seedDemoData } from './demo.js';
import {
  COOKIE, hashPassword, verifyPassword, createSession, destroySession, userFromToken,
  parseCookies, tooManyAttempts, recordFailure, clearFailures,
} from './auth.js';
import {
  todayISO, addMonths, periodEnd, computeInvoice, paymentStatus, mpDeadline, daysBetween, REGIMES,
  buildDeadlines, formatNumber, parseRemindDays,
} from './calc.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export const DEFAULT_SETTINGS = {
  company: {
    name: '', legal_form: 'Entreprise individuelle', ifu: '', rccm: '', address: '',
    city: 'Cotonou', phone: '', email: '', activities: ['BTP', 'Restauration', 'Fourniture de bureau'], logo: '',
  },
  invoicing: { prefix: 'FAC', default_tva: 18, default_aib: 0, payment_days: 15, footer: '', default_regime: 'B' },
  reminders: { time: '09:00' },
};

const DEFAULT_OBLIGATIONS = [
  { name: 'Déclaration TVA', day: 10, remind_days: '3,1,0', uses_invoices: 1 },
  { name: 'AIB à reverser', day: 15, remind_days: '3,1,0', uses_invoices: 1 },
];

// ---------- validation helpers ----------
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (msg) => new HttpError(400, msg);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const PERIOD_RE = /^\d{4}-\d{2}$/;

function str(v, max = 200) {
  if (v === undefined || v === null) return '';
  return String(v).trim().slice(0, max);
}
function date(v, field, { optional = false } = {}) {
  if (!v && optional) return null;
  if (typeof v !== 'string' || !DATE_RE.test(v) || Number.isNaN(Date.parse(v))) throw bad(`Date invalide : ${field}`);
  return v;
}
function num(v, field, { min = -Infinity, max = Infinity, int = false } = {}) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max || (int && !Number.isInteger(n))) throw bad(`Valeur invalide : ${field}`);
  return n;
}
function id(v) {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw new HttpError(404, 'Introuvable');
  return n;
}
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Mongo document → API object: `_id` becomes `id`, owner field dropped. */
function out(doc) {
  if (!doc) return doc;
  const { _id, user_id: _u, ...rest } = doc;
  return { id: _id, ...rest };
}

/**
 * @param {{ client: import('mongodb').MongoClient, db: import('mongodb').Db }} store
 */
export function createApp(store, { allowSignup = true, secureCookies = false, demoOnSignup = false, trustProxy = 'loopback' } = {}) {
  const { client, db } = store;
  const C = {
    users: db.collection('users'),
    clients: db.collection('clients'),
    invoices: db.collection('invoices'),
    obligations: db.collection('obligations'),
    declarations: db.collection('declarations'),
    numbering: db.collection('numbering'),
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxy);

  app.use((req, res, next) => {
    res.set({
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
      'X-Frame-Options': 'DENY',
    });
    next();
  });

  app.use(express.json({ limit: '1mb' }));

  // Auth: attach user from session cookie.
  app.use(async (req, _res, next) => {
    try {
      req.token = parseCookies(req.headers.cookie)[COOKIE];
      req.user = await userFromToken(db, req.token);
      next();
    } catch (e) { next(e); }
  });

  // CSRF: every state-changing API call must carry a custom header, which a
  // cross-site form or image cannot send.
  app.use('/api', (req, _res, next) => {
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.get('X-Requested-With') !== 'fetch') {
      return next(new HttpError(403, 'Requête refusée'));
    }
    next();
  });

  const setCookie = (res, token, maxAge) => res.cookie(COOKIE, token, {
    httpOnly: true, sameSite: 'lax', secure: secureCookies, path: '/', ...(maxAge ? { maxAge } : {}),
  });

  // ---------- settings helpers ----------
  async function getSettings(userId, session) {
    const u = await C.users.findOne({ _id: userId }, { projection: { settings: 1 }, session });
    const s = (u && u.settings) || {};
    return {
      company: { ...DEFAULT_SETTINGS.company, ...s.company },
      invoicing: { ...DEFAULT_SETTINGS.invoicing, ...s.invoicing },
      reminders: { ...DEFAULT_SETTINGS.reminders, ...s.reminders },
    };
  }

  // ---------- auth routes ----------
  app.get('/api/auth/config', (_req, res) => res.json({ allowSignup }));
  app.get('/healthz', async (_req, res) => {
    await db.command({ ping: 1 });
    res.json({ ok: true, database: 'mongodb' });
  });

  app.post('/api/auth/register', async (req, res) => {
    if (!allowSignup) throw new HttpError(403, 'Les inscriptions sont fermées.');
    const email = str(req.body.email, 200).toLowerCase();
    const name = str(req.body.name, 100);
    const company = str(req.body.company, 150);
    const password = String(req.body.password || '');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad('Adresse e-mail invalide.');
    if (!name) throw bad('Merci d’indiquer votre nom.');
    if (password.length < 8) throw bad('Le mot de passe doit faire au moins 8 caractères.');
    if (await C.users.findOne({ email }, { projection: { _id: 1 } })) throw new HttpError(409, 'Un compte existe déjà avec cet e-mail.');
    const hash = await hashPassword(password);
    let userId;
    try {
      userId = await withTx(client, async (session) => {
        const uid = await nextId(db, 'users', session);
        const settings = structuredClone(DEFAULT_SETTINGS);
        settings.company.name = company || name;
        settings.company.email = email;
        await C.users.insertOne({ _id: uid, email, name, password_hash: hash, demo_data: 0, created_at: nowStamp(), settings }, { session });
        for (const o of DEFAULT_OBLIGATIONS) {
          await C.obligations.insertOne({ _id: await nextId(db, 'obligations', session), user_id: uid, ...o, active: 1 }, { session });
        }
        return uid;
      });
    } catch (e) {
      if (e.code === 11000) throw new HttpError(409, 'Un compte existe déjà avec cet e-mail.');
      throw e;
    }
    const s = await createSession(db, userId);
    let demo = 0;
    if (demoOnSignup) {
      // Mode présentation : remplir le nouveau compte via l'API, en son nom.
      const base = `http://127.0.0.1:${req.socket.localPort}`;
      const call = async (method, url, body) => {
        const r = await fetch(base + url, {
          method,
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch', Cookie: `${COOKIE}=${s.token}` },
          body: body ? JSON.stringify(body) : undefined,
        });
        const data = await r.json().catch(() => null);
        if (!r.ok) throw new Error(`${method} ${url}: ${data && data.error}`);
        return data;
      };
      try {
        await seedDemoData(call);
        await C.users.updateOne({ _id: userId }, { $set: { demo_data: 1 } });
        demo = 1;
      } catch (e) {
        console.error('Données de démonstration non créées :', e.message);
      }
    }
    setCookie(res, s.token, s.maxAge);
    res.status(201).json({ user: { id: userId, email, name, demo_data: demo } });
  });

  app.post('/api/auth/login', async (req, res) => {
    const email = str(req.body.email, 200).toLowerCase();
    const key = `${req.ip}|${email}`;
    if (tooManyAttempts(key)) throw new HttpError(429, 'Trop de tentatives. Réessayez dans 15 minutes.');
    const row = await C.users.findOne({ email }, { projection: { email: 1, name: 1, password_hash: 1, demo_data: 1 } });
    const ok = row && await verifyPassword(String(req.body.password || ''), row.password_hash);
    if (!ok) { recordFailure(key); throw new HttpError(401, 'E-mail ou mot de passe incorrect.'); }
    clearFailures(key);
    const s = await createSession(db, row._id, { remember: req.body.remember !== false });
    setCookie(res, s.token, s.maxAge);
    res.json({ user: { id: row._id, email: row.email, name: row.name, demo_data: row.demo_data || 0 } });
  });

  app.post('/api/auth/logout', async (req, res) => {
    await destroySession(db, req.token);
    res.clearCookie(COOKIE, { path: '/' });
    res.json({ ok: true });
  });

  app.get('/api/auth/me', (req, res) => res.json({ user: req.user }));

  // Everything below requires a signed-in user.
  app.use('/api', (req, _res, next) => (req.user ? next() : next(new HttpError(401, 'Connexion requise'))));

  app.put('/api/account/password', async (req, res) => {
    const row = await C.users.findOne({ _id: req.user.id }, { projection: { password_hash: 1 } });
    if (!(await verifyPassword(String(req.body.current || ''), row.password_hash))) throw bad('Mot de passe actuel incorrect.');
    const next = String(req.body.next || '');
    if (next.length < 8) throw bad('Le nouveau mot de passe doit faire au moins 8 caractères.');
    await C.users.updateOne({ _id: req.user.id }, { $set: { password_hash: await hashPassword(next) } });
    res.json({ ok: true });
  });

  // Passage aux vraies données : efface factures, paiements, clients et
  // déclarations du compte (paramètres et obligations conservés). Irréversible.
  app.post('/api/account/clear-data', async (req, res) => {
    if (req.body.confirm !== 'EFFACER') throw bad('Confirmation manquante.');
    const uid = req.user.id;
    await withTx(client, async (session) => {
      await C.invoices.deleteMany({ user_id: uid }, { session });
      await C.declarations.deleteMany({ user_id: uid }, { session });
      await C.clients.deleteMany({ user_id: uid }, { session });
      await C.numbering.deleteMany({ _id: { $regex: `^${uid}:` } }, { session });
      await C.users.updateOne({ _id: uid }, { $set: { demo_data: 0 } }, { session });
    });
    res.json({ ok: true });
  });

  // ---------- settings ----------
  app.get('/api/settings', async (req, res) => res.json(await getSettings(req.user.id)));

  app.put('/api/settings', async (req, res) => {
    const cur = await getSettings(req.user.id);
    const c = req.body.company || {}, i = req.body.invoicing || {}, r = req.body.reminders || {};
    const logo = c.logo === undefined ? cur.company.logo : str(c.logo, 700000);
    if (logo && !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(logo)) throw bad('Logo invalide (PNG, JPEG ou WebP).');
    const activities = Array.isArray(c.activities)
      ? [...new Set(c.activities.map((a) => str(a, 60)).filter(Boolean))].slice(0, 20)
      : cur.company.activities;
    const prefix = i.prefix === undefined ? cur.invoicing.prefix : str(i.prefix, 10).toUpperCase();
    if (!/^[A-Z0-9]{1,10}$/.test(prefix)) throw bad('Préfixe de numérotation invalide (lettres et chiffres).');
    const time = r.time === undefined ? cur.reminders.time : str(r.time, 5);
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) throw bad('Heure de rappel invalide.');
    let defaultRegime = cur.invoicing.default_regime;
    if (i.default_regime !== undefined) {
      defaultRegime = String(i.default_regime).toUpperCase();
      if (!REGIMES[defaultRegime]) throw bad('Régime par défaut invalide.');
    }
    const pick = (obj, key, fallback, max) => (obj[key] === undefined ? fallback : str(obj[key], max));
    const next = {
      company: {
        name: pick(c, 'name', cur.company.name, 150),
        legal_form: pick(c, 'legal_form', cur.company.legal_form, 100),
        ifu: pick(c, 'ifu', cur.company.ifu, 30),
        rccm: pick(c, 'rccm', cur.company.rccm, 50),
        address: pick(c, 'address', cur.company.address, 250),
        city: pick(c, 'city', cur.company.city, 100),
        phone: pick(c, 'phone', cur.company.phone, 50),
        email: pick(c, 'email', cur.company.email, 200),
        activities,
        logo,
      },
      invoicing: {
        prefix,
        default_tva: i.default_tva === undefined ? cur.invoicing.default_tva : num(i.default_tva, 'TVA', { min: 0, max: 100 }),
        default_aib: i.default_aib === undefined ? cur.invoicing.default_aib : num(i.default_aib, 'AIB', { min: 0, max: 100 }),
        payment_days: i.payment_days === undefined ? cur.invoicing.payment_days : num(i.payment_days, 'délai', { min: 0, max: 365, int: true }),
        footer: pick(i, 'footer', cur.invoicing.footer, 500),
        default_regime: defaultRegime,
      },
      reminders: { time },
    };
    await C.users.updateOne({ _id: req.user.id }, { $set: { settings: next } });
    res.json(next);
  });

  // ---------- clients ----------
  const clientFields = (b) => {
    const name = str(b.name, 150);
    if (!name) throw bad('Le nom du client est obligatoire.');
    return { name, phone: str(b.phone, 50), email: str(b.email, 200), city: str(b.city, 100), address: str(b.address, 250), ifu: str(b.ifu, 30) };
  };
  const paidOf = (inv) => (inv.payments || []).reduce((s, p) => s + p.amount, 0);

  app.get('/api/clients', async (req, res) => {
    const [clients, invoices] = await Promise.all([
      C.clients.find({ user_id: req.user.id }).toArray(),
      C.invoices.find({ user_id: req.user.id, status: 'issued' }, { projection: { client_id: 1, total: 1, amount_due: 1, issue_date: 1, payments: 1 } }).toArray(),
    ]);
    const stats = new Map();
    for (const i of invoices) {
      const s = stats.get(i.client_id) || { invoice_count: 0, total_billed: 0, outstanding: 0, last_invoice: null };
      s.invoice_count++; s.total_billed += i.total; s.outstanding += (i.amount_due ?? i.total) - paidOf(i);
      if (!s.last_invoice || i.issue_date > s.last_invoice) s.last_invoice = i.issue_date;
      stats.set(i.client_id, s);
    }
    res.json(clients
      .map((c) => ({ ...out(c), invoice_count: 0, total_billed: 0, outstanding: 0, last_invoice: null, ...stats.get(c._id) }))
      .sort((a, b) => a.name.localeCompare(b.name, 'fr', { sensitivity: 'base' })));
  });

  app.post('/api/clients', async (req, res) => {
    const f = clientFields(req.body);
    const doc = { _id: await nextId(db, 'clients'), user_id: req.user.id, ...f, created_at: nowStamp() };
    await C.clients.insertOne(doc);
    res.status(201).json(out(doc));
  });

  app.put('/api/clients/:id', async (req, res) => {
    const f = clientFields(req.body);
    const r = await C.clients.findOneAndUpdate({ _id: id(req.params.id), user_id: req.user.id }, { $set: f }, { returnDocument: 'after' });
    if (!r) throw new HttpError(404, 'Client introuvable');
    res.json(out(r));
  });

  app.delete('/api/clients/:id', async (req, res) => {
    const cid = id(req.params.id);
    if (await C.invoices.findOne({ client_id: cid, user_id: req.user.id }, { projection: { _id: 1 } })) {
      throw new HttpError(409, 'Ce client a des factures : il ne peut pas être supprimé.');
    }
    const r = await C.clients.deleteOne({ _id: cid, user_id: req.user.id });
    if (!r.deletedCount) throw new HttpError(404, 'Client introuvable');
    res.json({ ok: true });
  });

  // ---------- invoices ----------
  /** Régime D follow-up: the TVA is recovered through a MP credit filed with the MFRE. */
  function mpInfo(inv, paid, today) {
    if (inv.regime !== 'D' || inv.status !== 'issued') return { mp_state: null };
    if (inv.mp_status === 'obtained') return { mp_state: 'obtained' };
    let paidOn = null;
    if (paid >= inv.amount_due) {
      let cum = 0;
      const sorted = [...(inv.payments || [])].sort((a, b) => a.date.localeCompare(b.date) || a.id - b.id);
      for (const p of sorted) { cum += p.amount; if (cum >= inv.amount_due) { paidOn = p.date; break; } }
    }
    const deadline = mpDeadline(paidOn);
    return {
      mp_state: inv.mp_status === 'deposited' ? 'deposited' : paidOn ? 'to_file' : 'awaiting_payment',
      mp_paid_on: paidOn,
      mp_deadline: deadline,
      mp_days_left: deadline ? daysBetween(today, deadline) : null,
    };
  }

  /** API shape of an invoice row (lines/payments kept out of list views). */
  function decorate(inv, clientNames, today = todayISO()) {
    const paid = paidOf(inv);
    const due = inv.amount_due ?? inv.total;
    const { lines: _l, payments: _p, ...rest } = out(inv);
    return {
      ...rest,
      mp_status: inv.mp_status ?? null, mp_deposited_at: inv.mp_deposited_at ?? null, mp_obtained_at: inv.mp_obtained_at ?? null,
      mp_reference: inv.mp_reference ?? '', declared_at: inv.declared_at ?? null,
      client_name: clientNames ? clientNames.get(inv.client_id) ?? null : undefined,
      amount_due: due, paid, remaining: Math.max(0, due - paid),
      display_status: paymentStatus({ ...inv, amount_due: due }, paid, today), ...mpInfo({ ...inv, amount_due: due }, paid, today),
    };
  }

  async function clientNameMap(userId) {
    const rows = await C.clients.find({ user_id: userId }, { projection: { name: 1 } }).toArray();
    return new Map(rows.map((r) => [r._id, r.name]));
  }

  async function loadInvoice(userId, invoiceId, session) {
    const inv = await C.invoices.findOne({ _id: invoiceId, user_id: userId }, { session });
    if (!inv) throw new HttpError(404, 'Facture introuvable');
    return inv;
  }

  async function fullInvoice(userId, invoiceId) {
    const raw = await loadInvoice(userId, invoiceId);
    const clientDoc = raw.client_id ? await C.clients.findOne({ _id: raw.client_id, user_id: userId }) : null;
    const inv = decorate(raw, new Map(clientDoc ? [[clientDoc._id, clientDoc.name]] : []));
    inv.lines = computeInvoice(raw.lines || [], raw.aib_rate, raw.regime).lines;
    inv.payments = [...(raw.payments || [])].sort((a, b) => a.date.localeCompare(b.date) || a.id - b.id).map((p) => ({ ...p, invoice_id: raw._id }));
    inv.client = clientDoc ? out(clientDoc) : null;
    return inv;
  }

  async function nextNumber(userId, year, { reserve, session } = {}) {
    const prefix = (await getSettings(userId, session)).invoicing.prefix;
    const key = `${userId}:${year}`;
    const row = await C.numbering.findOne({ _id: key }, { session });
    let n = (row ? row.last : 0) + 1;
    // Never collide with an existing number (e.g. after a prefix change back).
    while (await C.invoices.findOne({ user_id: userId, number: formatNumber(prefix, year, n) }, { projection: { _id: 1 }, session })) n++;
    if (reserve) await C.numbering.updateOne({ _id: key }, { $set: { last: n } }, { upsert: true, session });
    return formatNumber(prefix, year, n);
  }

  async function parseInvoiceBody(userId, b, { issuing }) {
    const clientId = b.client_id ? Number(b.client_id) : null;
    if (clientId && !(await C.clients.findOne({ _id: clientId, user_id: userId }, { projection: { _id: 1 } }))) throw bad('Client inconnu.');
    if (!Array.isArray(b.lines)) throw bad('Lignes de facture manquantes.');
    if (b.lines.length > 200) throw bad('Trop de lignes.');
    const lines = b.lines
      .map((l) => ({
        description: str(l.description, 300),
        qty: num(l.qty ?? 0, 'quantité', { min: 0, max: 1e9 }),
        unit_price: Math.round(num(l.unit_price ?? 0, 'prix unitaire', { min: 0, max: 1e12 })),
        tva_rate: num(l.tva_rate ?? 0, 'TVA', { min: 0, max: 100 }),
      }))
      .filter((l) => l.description || l.qty || l.unit_price);
    const regime = str(b.regime || 'B', 1).toUpperCase();
    if (!REGIMES[regime]) throw bad('Régime de facturation invalide (A, B ou D).');
    const data = {
      regime,
      client_id: clientId,
      activity: str(b.activity, 60),
      issue_date: date(b.issue_date, 'date d’émission'),
      due_date: date(b.due_date, 'date d’échéance', { optional: true }),
      aib_rate: num(b.aib_rate ?? 0, 'AIB', { min: 0, max: 100 }),
      notes: str(b.notes, 1000),
      lines,
    };
    if (data.due_date && data.due_date < data.issue_date) throw bad('L’échéance de paiement ne peut pas précéder la date d’émission.');
    if (issuing) {
      if (!data.client_id) throw bad('Choisissez un client avant de valider la facture.');
      if (!lines.length) throw bad('Ajoutez au moins une ligne.');
      if (lines.some((l) => !l.description || l.qty <= 0)) throw bad('Chaque ligne doit avoir une désignation et une quantité.');
    }
    return data;
  }

  // Stored lines keep only the inputs; totals are recomputed when read.
  const storedLines = (lines) => lines.map(({ description, qty, unit_price, tva_rate }) => ({ description, qty, unit_price, tva_rate }));

  app.get('/api/invoices', async (req, res) => {
    const q = { user_id: req.user.id };
    const range = {};
    if (req.query.from) range.$gte = date(req.query.from, 'du');
    if (req.query.to) range.$lte = date(req.query.to, 'au');
    if (Object.keys(range).length) q.issue_date = range;
    if (req.query.client_id) q.client_id = Number(req.query.client_id);
    if (req.query.activity) q.activity = str(req.query.activity, 60);
    if (req.query.regime) q.regime = str(req.query.regime, 1).toUpperCase();
    const [names, rowsRaw] = await Promise.all([
      clientNameMap(req.user.id),
      C.invoices.find(q, { projection: { lines: 0 } }).sort({ issue_date: -1, _id: -1 }).toArray(),
    ]);
    const today = todayISO();
    let rows = rowsRaw.map((r) => decorate(r, names, today));
    if (req.query.q) {
      const re = new RegExp(escapeRe(str(req.query.q, 100)), 'i');
      rows = rows.filter((r) => re.test(r.number || '') || re.test(r.client_name || ''));
    }
    if (req.query.status) rows = rows.filter((r) => r.display_status === req.query.status);
    res.json(rows);
  });

  app.get('/api/invoices/next-number', async (req, res) => {
    const year = Number(String(req.query.date || todayISO()).slice(0, 4)) || Number(todayISO().slice(0, 4));
    res.json({ number: await nextNumber(req.user.id, year, { reserve: false }) });
  });

  app.get('/api/invoices/:id', async (req, res) => res.json(await fullInvoice(req.user.id, id(req.params.id))));

  app.post('/api/invoices', async (req, res) => {
    const issuing = !!req.body.issue;
    const d = await parseInvoiceBody(req.user.id, req.body, { issuing });
    const totals = computeInvoice(d.lines, d.aib_rate, d.regime);
    const newId = await withTx(client, async (session) => {
      const number = issuing ? await nextNumber(req.user.id, Number(d.issue_date.slice(0, 4)), { reserve: true, session }) : null;
      const invId = await nextId(db, 'invoices', session);
      await C.invoices.insertOne({
        _id: invId, user_id: req.user.id, number, client_id: d.client_id, activity: d.activity,
        issue_date: d.issue_date, due_date: d.due_date, status: issuing ? 'issued' : 'draft', regime: d.regime,
        aib_rate: d.aib_rate, notes: d.notes, subtotal: totals.subtotal, tva_total: totals.tva_total,
        aib_total: totals.aib_total, total: totals.total, amount_due: totals.amount_due,
        declared_at: null, mp_status: null, mp_deposited_at: null, mp_obtained_at: null, mp_reference: '',
        lines: storedLines(d.lines), payments: [], created_at: nowStamp(), updated_at: nowStamp(),
      }, { session });
      return invId;
    });
    res.status(201).json(await fullInvoice(req.user.id, newId));
  });

  app.put('/api/invoices/:id', async (req, res) => {
    const invId = id(req.params.id);
    const cur = await loadInvoice(req.user.id, invId);
    if (cur.status === 'cancelled') throw new HttpError(409, 'Une facture annulée ne peut plus être modifiée.');
    if (cur.declared_at) throw new HttpError(409, 'Cette facture a déjà été déclarée : elle ne peut plus être modifiée.');
    const issuing = cur.status === 'issued' || !!req.body.issue;
    const d = await parseInvoiceBody(req.user.id, req.body, { issuing });
    const totals = computeInvoice(d.lines, d.aib_rate, d.regime);
    if (paidOf(cur) > totals.amount_due) throw bad('Le nouveau montant à payer est inférieur aux paiements déjà reçus.');
    await withTx(client, async (session) => {
      let number = cur.number;
      if (cur.status === 'draft' && issuing) number = await nextNumber(req.user.id, Number(d.issue_date.slice(0, 4)), { reserve: true, session });
      await C.invoices.updateOne({ _id: invId, user_id: req.user.id }, {
        $set: {
          number, client_id: d.client_id, activity: d.activity, issue_date: d.issue_date, due_date: d.due_date,
          status: issuing ? 'issued' : 'draft', regime: d.regime, aib_rate: d.aib_rate, notes: d.notes,
          subtotal: totals.subtotal, tva_total: totals.tva_total, aib_total: totals.aib_total, total: totals.total,
          amount_due: totals.amount_due, lines: storedLines(d.lines),
          mp_status: d.regime === 'D' ? cur.mp_status ?? null : null, updated_at: nowStamp(),
        },
      }, { session });
    });
    res.json(await fullInvoice(req.user.id, invId));
  });

  app.post('/api/invoices/:id/cancel', async (req, res) => {
    const invId = id(req.params.id);
    const cur = await loadInvoice(req.user.id, invId);
    if (cur.status !== 'issued') throw new HttpError(409, 'Seule une facture validée peut être annulée.');
    if (cur.declared_at) throw new HttpError(409, 'Facture déjà déclarée : établissez plutôt un avoir avec votre comptable.');
    await C.invoices.updateOne({ _id: invId }, { $set: { status: 'cancelled', updated_at: nowStamp() } });
    res.json(await fullInvoice(req.user.id, invId));
  });

  app.delete('/api/invoices/:id', async (req, res) => {
    const invId = id(req.params.id);
    const cur = await loadInvoice(req.user.id, invId);
    if (cur.status !== 'draft') throw new HttpError(409, 'Seuls les brouillons peuvent être supprimés. Une facture validée s’annule.');
    await C.invoices.deleteOne({ _id: invId, user_id: req.user.id });
    res.json({ ok: true });
  });

  app.post('/api/invoices/:id/payments', async (req, res) => {
    const invId = id(req.params.id);
    const raw = await loadInvoice(req.user.id, invId);
    const inv = decorate(raw);
    if (inv.status !== 'issued') throw new HttpError(409, 'Les paiements se saisissent sur une facture validée.');
    const amount = Math.round(num(req.body.amount, 'montant', { min: 1 }));
    if (amount > inv.remaining) throw bad(`Le montant dépasse le reste à payer (${inv.remaining} FCFA).`);
    const payment = {
      id: await nextId(db, 'payments'), date: date(req.body.date, 'date du paiement'), amount,
      method: str(req.body.method, 50), note: str(req.body.note, 200),
    };
    // Guard against a concurrent payment overshooting the amount due.
    const r = await C.invoices.updateOne(
      { _id: invId, user_id: req.user.id, $expr: { $lte: [{ $add: [{ $sum: '$payments.amount' }, amount] }, '$amount_due'] } },
      { $push: { payments: payment }, $set: { updated_at: nowStamp() } },
    );
    if (!r.modifiedCount) throw bad('Le montant dépasse le reste à payer.');
    res.status(201).json(await fullInvoice(req.user.id, invId));
  });

  // Régime D: record the MP credit file filed with the MFRE, then the credit obtained.
  app.put('/api/invoices/:id/mp', async (req, res) => {
    const invId = id(req.params.id);
    const inv = await loadInvoice(req.user.id, invId);
    if (inv.regime !== 'D' || inv.status !== 'issued') throw new HttpError(409, 'Le suivi MP ne concerne que les factures validées au régime D.');
    const status = req.body.status || null;
    if (![null, 'deposited', 'obtained'].includes(status)) throw bad('Statut MP invalide.');
    const deposited = status ? date(req.body.deposited_at || inv.mp_deposited_at, 'date de dépôt') : null;
    const obtained = status === 'obtained' ? date(req.body.obtained_at, 'date d’obtention') : null;
    if (obtained && obtained < deposited) throw bad('L’obtention ne peut pas précéder le dépôt.');
    await C.invoices.updateOne({ _id: invId }, {
      $set: {
        mp_status: status, mp_deposited_at: deposited, mp_obtained_at: obtained,
        mp_reference: status ? str(req.body.reference ?? inv.mp_reference, 80) : '', updated_at: nowStamp(),
      },
    });
    res.json(await fullInvoice(req.user.id, invId));
  });

  app.delete('/api/payments/:id', async (req, res) => {
    const pid = id(req.params.id);
    const inv = await C.invoices.findOneAndUpdate(
      { user_id: req.user.id, 'payments.id': pid },
      { $pull: { payments: { id: pid } }, $set: { updated_at: nowStamp() } },
    );
    if (!inv) throw new HttpError(404, 'Paiement introuvable');
    res.json(await fullInvoice(req.user.id, inv._id));
  });

  // ---------- obligations & deadlines ----------
  const obligationFields = (b) => {
    const name = str(b.name, 100);
    if (!name) throw bad('Nom de l’obligation obligatoire.');
    const remind = parseRemindDays(b.remind_days);
    return {
      name, day: num(b.day, 'jour limite', { min: 1, max: 28, int: true }), remind_days: remind.join(',') || '0',
      uses_invoices: b.uses_invoices ? 1 : 0, active: b.active === false ? 0 : 1,
    };
  };

  app.get('/api/obligations', async (req, res) => {
    const rows = await C.obligations.find({ user_id: req.user.id }).sort({ day: 1, name: 1 }).toArray();
    res.json(rows.map(out));
  });
  app.post('/api/obligations', async (req, res) => {
    const doc = { _id: await nextId(db, 'obligations'), user_id: req.user.id, ...obligationFields(req.body) };
    await C.obligations.insertOne(doc);
    res.status(201).json(out(doc));
  });
  app.put('/api/obligations/:id', async (req, res) => {
    const r = await C.obligations.findOneAndUpdate({ _id: id(req.params.id), user_id: req.user.id }, { $set: obligationFields(req.body) }, { returnDocument: 'after' });
    if (!r) throw new HttpError(404, 'Obligation introuvable');
    res.json(out(r));
  });
  app.delete('/api/obligations/:id', async (req, res) => {
    const oid = id(req.params.id);
    await withTx(client, async (session) => {
      const periods = await C.declarations.distinct('period', { obligation_id: oid, user_id: req.user.id }, { session });
      const r = await C.obligations.deleteOne({ _id: oid, user_id: req.user.id }, { session });
      if (!r.deletedCount) throw new HttpError(404, 'Obligation introuvable');
      await C.declarations.deleteMany({ obligation_id: oid, user_id: req.user.id }, { session });
      for (const period of periods) await refreshDeclaredLock(req.user.id, period, session);
    });
    res.json({ ok: true });
  });

  async function periodCounts(userId, periods) {
    const result = new Map(periods.map((p) => [p, {
      invoice_count: 0, invoice_total: 0, tva_total: 0, aib_total: 0, tva_b: 0, tva_d: 0, ht_exonere: 0,
      count_a: 0, count_b: 0, count_d: 0, undeclared_count: 0,
    }]));
    if (!periods.length) return result;
    const sorted = [...periods].sort();
    const rows = await C.invoices.find(
      { user_id: userId, status: 'issued', issue_date: { $gte: `${sorted[0]}-01`, $lte: periodEnd(sorted.at(-1)) } },
      { projection: { issue_date: 1, total: 1, tva_total: 1, aib_total: 1, subtotal: 1, regime: 1, declared_at: 1 } },
    ).toArray();
    for (const i of rows) {
      const r = result.get(i.issue_date.slice(0, 7));
      if (!r) continue;
      r.invoice_count++; r.invoice_total += i.total; r.tva_total += i.tva_total; r.aib_total += i.aib_total;
      if (i.regime === 'B') { r.tva_b += i.tva_total; r.count_b++; }
      if (i.regime === 'D') { r.tva_d += i.tva_total; r.count_d++; }
      if (i.regime === 'A') { r.ht_exonere += i.subtotal; r.count_a++; }
      if (!i.declared_at) r.undeclared_count++;
    }
    return result;
  }

  async function deadlinesFor(userId, { back = 6, ahead = 2, activeOnly = true } = {}) {
    const today = todayISO();
    const cur = today.slice(0, 7);
    const [obligations, decls, user, firstInv] = await Promise.all([
      C.obligations.find({ user_id: userId, ...(activeOnly ? { active: 1 } : {}) }).toArray(),
      C.declarations.find({ user_id: userId }).toArray(),
      C.users.findOne({ _id: userId }, { projection: { created_at: 1 } }),
      C.invoices.find({ user_id: userId, status: 'issued' }, { projection: { issue_date: 1 } }).sort({ issue_date: 1 }).limit(1).next(),
    ]);
    // Don't invent overdue deadlines for months before the user started: begin at the
    // earliest of account creation, first invoice and first recorded declaration.
    const candidates = [user?.created_at?.slice(0, 7), firstInv?.issue_date?.slice(0, 7), ...decls.map((d) => d.period)].filter(Boolean);
    const start = candidates.length ? candidates.sort()[0] : cur;
    const earliest = addMonths(cur, -back);
    const list = buildDeadlines(
      obligations.map((o) => ({ ...o, id: o._id })),
      decls.map((d) => ({ ...d, id: d._id })),
      { fromPeriod: start > earliest ? start : earliest, toPeriod: addMonths(cur, ahead - 1), today },
    );
    const counts = await periodCounts(userId, [...new Set(list.filter((d) => d.uses_invoices).map((d) => d.period))]);
    return list.map((d) => (d.uses_invoices ? { ...d, ...counts.get(d.period) } : d));
  }

  app.get('/api/deadlines', async (req, res) => {
    const back = Math.min(24, Math.max(0, Number(req.query.back ?? 6) || 0));
    const ahead = Math.min(12, Math.max(1, Number(req.query.ahead ?? 2) || 1));
    res.json(await deadlinesFor(req.user.id, { back, ahead }));
  });

  // Lock (declared_at) issued invoices of a period while at least one
  // invoice-based declaration exists for it; unlock otherwise.
  async function refreshDeclaredLock(userId, period, session) {
    const decls = await C.declarations.find({ user_id: userId, period }, { session }).toArray();
    let doneAt = null;
    if (decls.length) {
      const obs = await C.obligations.find({ _id: { $in: decls.map((d) => d.obligation_id) }, uses_invoices: 1 }, { projection: { _id: 1 }, session }).toArray();
      const ok = new Set(obs.map((o) => o._id));
      const dates = decls.filter((d) => ok.has(d.obligation_id)).map((d) => d.done_at).sort();
      doneAt = dates[0] || null;
    }
    const range = { user_id: userId, issue_date: { $gte: `${period}-01`, $lte: periodEnd(period) } };
    if (doneAt) {
      await C.invoices.updateMany({ ...range, status: 'issued', declared_at: null }, { $set: { declared_at: doneAt } }, { session });
    } else {
      await C.invoices.updateMany(range, { $set: { declared_at: null } }, { session });
    }
  }

  app.post('/api/declarations', async (req, res) => {
    const oid = Number(req.body.obligation_id);
    const ob = await C.obligations.findOne({ _id: oid, user_id: req.user.id });
    if (!ob) throw bad('Obligation inconnue.');
    const period = str(req.body.period, 7);
    if (!PERIOD_RE.test(period)) throw bad('Période invalide.');
    if (period > todayISO().slice(0, 7)) throw bad('On ne déclare pas une période qui n’est pas encore commencée.');
    const doneAt = req.body.done_at ? date(req.body.done_at, 'date de déclaration') : todayISO();
    try {
      await withTx(client, async (session) => {
        if (await C.declarations.findOne({ obligation_id: oid, period }, { session })) throw new HttpError(409, 'Déjà marquée comme faite.');
        await C.declarations.insertOne({
          _id: await nextId(db, 'declarations', session), user_id: req.user.id, obligation_id: oid, period, done_at: doneAt, note: str(req.body.note, 300),
        }, { session });
        await refreshDeclaredLock(req.user.id, period, session);
      });
    } catch (e) {
      if (e.code === 11000) throw new HttpError(409, 'Déjà marquée comme faite.');
      throw e;
    }
    res.status(201).json({ ok: true });
  });

  app.delete('/api/declarations/:id', async (req, res) => {
    const d = await C.declarations.findOne({ _id: id(req.params.id), user_id: req.user.id });
    if (!d) throw new HttpError(404, 'Déclaration introuvable');
    await withTx(client, async (session) => {
      await C.declarations.deleteOne({ _id: d._id }, { session });
      await refreshDeclaredLock(req.user.id, d.period, session);
    });
    res.json({ ok: true });
  });

  // ---------- régime D follow-ups ----------
  async function mpFollowups(userId, names) {
    const today = todayISO();
    const map = names || await clientNameMap(userId);
    const rows = await C.invoices.find({ user_id: userId, status: 'issued', regime: 'D', mp_status: { $ne: 'obtained' } }).sort({ issue_date: 1 }).toArray();
    return rows.map((r) => decorate(r, map, today))
      .sort((a, b) => (a.mp_deadline || '9999').localeCompare(b.mp_deadline || '9999'));
  }
  app.get('/api/mp-followups', async (req, res) => res.json(await mpFollowups(req.user.id)));

  // ---------- dashboard ----------
  // ?period=month|quarter|year — every period-dependent block uses the same range,
  // so all sections of the dashboard stay in sync.
  function periodRange(kind, today) {
    const y = Number(today.slice(0, 4)), m = Number(today.slice(5, 7));
    const pad = (n) => String(n).padStart(2, '0');
    if (kind === 'year') {
      return { from: `${y}-01-01`, to: `${y}-12-31`, prevFrom: `${y - 1}-01-01`, prevTo: `${y - 1}-12-31`, label: `Année ${y}` };
    }
    if (kind === 'quarter') {
      const q = Math.floor((m - 1) / 3), sm = q * 3 + 1;
      const start = `${y}-${pad(sm)}`, prevStart = addMonths(start, -3);
      return { from: `${start}-01`, to: periodEnd(addMonths(start, 2)), prevFrom: `${prevStart}-01`, prevTo: periodEnd(addMonths(prevStart, 2)), label: `T${q + 1} ${y}` };
    }
    const cur = today.slice(0, 7), prev = addMonths(cur, -1);
    return { from: `${cur}-01`, to: periodEnd(cur), prevFrom: `${prev}-01`, prevTo: periodEnd(prev), label: null };
  }

  app.get('/api/dashboard', async (req, res) => {
    const uid = req.user.id;
    const today = todayISO();
    const kind = ['month', 'quarter', 'year'].includes(req.query.period) ? req.query.period : 'month';
    const R = periodRange(kind, today);
    const month = today.slice(0, 7);
    const names = await clientNameMap(uid);
    const issuedRaw = await C.invoices.find({ user_id: uid, status: 'issued' }, { projection: { lines: 0 } }).sort({ issue_date: -1, _id: -1 }).toArray();
    const issued = issuedRaw.map((r) => decorate(r, names, today));
    const allPayments = issuedRaw.flatMap((i) => i.payments || []);
    const paymentsBetween = (from, to) => allPayments.filter((p) => p.date >= from && p.date <= to);
    const inRange = (i, from = R.from, to = R.to) => i.issue_date >= from && i.issue_date <= to;
    const cur = issued.filter((i) => inRange(i));
    const prev = issued.filter((i) => inRange(i, R.prevFrom, R.prevTo));
    const sum = (arr, f) => arr.reduce((s, i) => s + f(i), 0);
    const collectedList = paymentsBetween(R.from, R.to);
    const collected = { s: sum(collectedList, (p) => p.amount), n: collectedList.length };
    const open = issued.filter((i) => i.remaining > 0);
    const late = open.filter((i) => i.display_status === 'late');

    // Receivables ageing (by days past the payment due date).
    const buckets = [
      { key: 'current', label: 'Non échues', amount: 0, count: 0 },
      { key: 'd30', label: '1 à 30 j', amount: 0, count: 0 },
      { key: 'd60', label: '31 à 60 j', amount: 0, count: 0 },
      { key: 'd90', label: '61 à 90 j', amount: 0, count: 0 },
      { key: 'd90p', label: 'Plus de 90 j', amount: 0, count: 0 },
    ];
    for (const i of open) {
      const lateDays = i.due_date ? daysBetween(i.due_date, today) : 0;
      const b = lateDays <= 0 ? 0 : lateDays <= 30 ? 1 : lateDays <= 60 ? 2 : lateDays <= 90 ? 3 : 4;
      buckets[b].amount += i.remaining; buckets[b].count++;
    }

    const regimes = ['B', 'D', 'A'].map((r) => {
      const list = cur.filter((i) => i.regime === r);
      return { regime: r, count: list.length, ht: sum(list, (i) => i.subtotal), tva: sum(list, (i) => i.tva_total), ttc: sum(list, (i) => i.total) };
    });
    const actMap = new Map();
    for (const i of cur) {
      const k = i.activity || 'Sans activité';
      const a = actMap.get(k) || { activity: k, count: 0, total: 0, paid: 0, remaining: 0 };
      a.count++; a.total += i.total; a.paid += Math.min(i.paid, i.amount_due); a.remaining += i.remaining;
      actMap.set(k, a);
    }
    const clientMap = new Map();
    for (const i of cur) {
      const k = i.client_id || 0;
      const c = clientMap.get(k) || { client_id: i.client_id, name: i.client_name || '—', count: 0, total: 0, remaining: 0 };
      c.count++; c.total += i.total; c.remaining += i.remaining;
      clientMap.set(k, c);
    }

    const series = [];
    for (let k = 11; k >= 0; k--) {
      const p = addMonths(month, -k);
      series.push({
        period: p,
        billed: sum(issued.filter((i) => i.issue_date.startsWith(p)), (i) => i.total),
        collected: sum(paymentsBetween(`${p}-01`, periodEnd(p)), (x) => x.amount),
        in_range: `${p}-01` >= R.from && `${p}-01` <= R.to,
      });
    }

    const [deadlines, drafts, mp] = await Promise.all([
      deadlinesFor(uid, { back: 3, ahead: 2 }),
      C.invoices.countDocuments({ user_id: uid, status: 'draft' }),
      mpFollowups(uid, names),
    ]);
    const upcoming = deadlines.filter((d) => d.status !== 'done').slice(0, 5);
    const mpToFile = mp.filter((i) => i.mp_state === 'to_file');
    const billed = sum(cur, (i) => i.total);
    const due = sum(cur, (i) => i.amount_due);
    const paidOnRange = sum(cur, (i) => Math.min(i.paid, i.amount_due));

    res.json({
      today,
      period: { kind, from: R.from, to: R.to, label: R.label },
      kpi: {
        billed, billed_prev: sum(prev, (i) => i.total), count: cur.length,
        collected: collected.s, collected_count: collected.n,
        collection_rate: due ? Math.round((paidOnRange / due) * 100) : null,
        tva: sum(cur, (i) => i.tva_total),
      },
      month: { billed, count: cur.length, previous: sum(prev, (i) => i.total) },
      collected: { amount: collected.s, count: collected.n },
      outstanding: { amount: sum(open, (i) => i.remaining), count: open.length },
      late: { amount: sum(late, (i) => i.remaining), count: late.length },
      aging: buckets,
      regimes,
      by_activity: [...actMap.values()].sort((x, y) => y.total - x.total),
      top_clients: [...clientMap.values()].sort((x, y) => y.total - x.total).slice(0, 5),
      drafts,
      recent: issued.slice(0, 6),
      upcoming,
      series,
      mp: {
        tva_pending: sum(mp, (i) => i.tva_total),
        count: mp.length,
        to_file: mpToFile.length,
        urgent: mpToFile.filter((i) => i.mp_days_left <= 30).length,
        overdue: mpToFile.filter((i) => i.mp_days_left < 0).length,
        next: mpToFile[0] ? { id: mpToFile[0].id, number: mpToFile[0].number, deadline: mpToFile[0].mp_deadline, days_left: mpToFile[0].mp_days_left, tva: mpToFile[0].tva_total } : null,
      },
    });
  });

  // ---------- exports ----------
  const csvCell = (v) => {
    let s = v === null || v === undefined ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+([.,]\d+)?$/.test(s)) s = "'" + s; // neutralise spreadsheet formulas
    return /[";\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const toCsv = (rows) => '﻿' + rows.map((r) => r.map(csvCell).join(';')).join('\r\n') + '\r\n';
  const STATUS_FR = { draft: 'Brouillon', cancelled: 'Annulée', paid: 'Payée', partial: 'Partielle', late: 'En retard', unpaid: 'Non payée' };

  function exportRange(req) {
    const from = req.query.from ? date(req.query.from, 'du') : '0000-01-01';
    const to = req.query.to ? date(req.query.to, 'au') : '9999-12-31';
    return { from, to };
  }
  function sendCsv(res, name, rows) {
    res.set('Content-Type', 'text/csv; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="${name}"`);
    res.send(toCsv(rows));
  }
  const fileTag = (from, to) => `${from === '0000-01-01' ? 'debut' : from}_${to === '9999-12-31' ? 'fin' : to}`;

  app.get('/api/export/invoices.csv', async (req, res) => {
    const { from, to } = exportRange(req);
    const today = todayISO();
    const clients = await C.clients.find({ user_id: req.user.id }).toArray();
    const byId = new Map(clients.map((c) => [c._id, c]));
    const names = new Map(clients.map((c) => [c._id, c.name]));
    const rows = await C.invoices.find({ user_id: req.user.id, status: { $ne: 'draft' }, issue_date: { $gte: from, $lte: to } })
      .sort({ issue_date: 1, number: 1 }).toArray();
    const outRows = [['Numéro', 'Date', 'Échéance', 'Régime', 'Client', 'IFU client', 'Activité', 'Total HT', 'TVA', 'AIB', 'Total TTC', 'Net à payer client', 'Payé', 'Reste', 'Statut', 'Déclarée le', 'Suivi MP (régime D)']];
    const MP_FR = { awaiting_payment: 'En attente du paiement client', to_file: 'Dossier MP à déposer', deposited: 'Déposé à la MFRE', obtained: 'Crédit MP obtenu' };
    for (const r of rows) {
      const d = decorate(r, names, today);
      outRows.push([d.number, d.issue_date, d.due_date || '', d.regime, d.client_name || '', byId.get(r.client_id)?.ifu || '', d.activity,
        d.subtotal, d.tva_total, d.aib_total, d.total, d.amount_due, d.status === 'cancelled' ? 0 : d.paid, d.status === 'cancelled' ? 0 : d.remaining,
        STATUS_FR[d.display_status], d.declared_at || '', d.mp_state ? MP_FR[d.mp_state] : '']);
    }
    sendCsv(res, `factures_${fileTag(from, to)}.csv`, outRows);
  });

  app.get('/api/export/lines.csv', async (req, res) => {
    const { from, to } = exportRange(req);
    const names = await clientNameMap(req.user.id);
    const rows = await C.invoices.find({ user_id: req.user.id, status: 'issued', issue_date: { $gte: from, $lte: to } })
      .sort({ issue_date: 1, number: 1 }).toArray();
    const outRows = [['Numéro', 'Date', 'Régime', 'Client', 'Activité', 'Désignation', 'Quantité', 'Prix unitaire', 'Taux TVA %', 'Total HT', 'TVA', 'Total TTC']];
    for (const inv of rows) {
      for (const l of computeInvoice(inv.lines || [], 0, inv.regime).lines) {
        outRows.push([inv.number, inv.issue_date, inv.regime, names.get(inv.client_id) || '', inv.activity, l.description, String(l.qty).replace('.', ','), l.unit_price,
          String(l.tva_rate).replace('.', ','), l.total_ht, l.total_tva, l.total_ttc]);
      }
    }
    sendCsv(res, `lignes_factures_${fileTag(from, to)}.csv`, outRows);
  });

  app.get('/api/export/backup.json', async (req, res) => {
    const uid = req.user.id;
    const ids = await C.invoices.find({ user_id: uid }, { projection: { _id: 1 } }).sort({ _id: 1 }).toArray();
    const invoices = [];
    for (const r of ids) invoices.push(await fullInvoice(uid, r._id));
    const [settings, clients, obligations, declarations] = await Promise.all([
      getSettings(uid),
      C.clients.find({ user_id: uid }).toArray(),
      C.obligations.find({ user_id: uid }).toArray(),
      C.declarations.find({ user_id: uid }).toArray(),
    ]);
    res.set('Content-Disposition', `attachment; filename="sauvegarde_ydymef_${todayISO()}.json"`);
    res.json({
      exported_at: new Date().toISOString(),
      settings,
      clients: clients.map(out),
      obligations: obligations.map(out),
      declarations: declarations.map(out),
      invoices,
    });
  });

  app.use('/api', (_req, _res, next) => next(new HttpError(404, 'Route inconnue')));

  // ---------- static front-end ----------
  app.use(express.static(PUBLIC_DIR, { extensions: ['html'], maxAge: 0 }));
  app.get('/{*splat}', (_req, res) => res.sendFile(path.join(PUBLIC_DIR, 'index.html')));

  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Requête mal formée.' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Contenu trop volumineux.' });
    const status = err.status || 500;
    if (status >= 500) console.error(err);
    res.status(status).json({ error: status >= 500 ? 'Erreur interne, réessayez.' : err.message });
  });

  return app;
}
