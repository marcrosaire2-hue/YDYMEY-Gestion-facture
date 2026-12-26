// Transfère les données de l'ancienne base SQLite (data/fiscal-benin.db) vers MongoDB.
//
//   node scripts/migrate-sqlite-to-mongo.js            (refuse si la base MongoDB contient déjà des comptes)
//   node scripts/migrate-sqlite-to-mongo.js --force    (vide d'abord les collections MongoDB)
//
// Cible : MONGODB_URI (Atlas) si défini, sinon la base MongoDB locale (data/mongo).
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openStore, ROOT } from '../src/store.js';

const SQLITE = process.env.SQLITE_FILE || path.join(ROOT, 'data', 'fiscal-benin.db');
const force = process.argv.includes('--force');
if (!fs.existsSync(SQLITE)) { console.error(`Base SQLite introuvable : ${SQLITE}`); process.exit(1); }

const sql = new DatabaseSync(SQLITE, { readOnly: true });
const has = (t) => !!sql.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t);
const all = (q, ...a) => sql.prepare(q).all(...a);

const store = await openStore();
const { db, client } = store;
const COLS = ['users', 'sessions', 'clients', 'invoices', 'obligations', 'declarations', 'numbering', 'sequences'];

try {
  if (await db.collection('users').countDocuments() > 0) {
    if (!force) throw new Error('La base MongoDB contient déjà des comptes. Relancez avec --force pour la remplacer.');
    for (const c of COLS) await db.collection(c).deleteMany({});
  }

  const users = all('SELECT * FROM users').map((u) => {
    const s = sql.prepare('SELECT data FROM settings WHERE user_id = ?').get(u.id);
    return {
      _id: u.id, email: u.email.toLowerCase(), name: u.name, password_hash: u.password_hash,
      demo_data: u.demo_data || 0, created_at: u.created_at, settings: s ? JSON.parse(s.data) : {},
    };
  });

  const clients = all('SELECT * FROM clients').map(({ id, ...c }) => ({ _id: id, ...c }));

  const linesBy = new Map();
  for (const l of all('SELECT * FROM invoice_lines ORDER BY invoice_id, position')) {
    if (!linesBy.has(l.invoice_id)) linesBy.set(l.invoice_id, []);
    linesBy.get(l.invoice_id).push({ description: l.description, qty: l.qty, unit_price: l.unit_price, tva_rate: l.tva_rate });
  }
  const paysBy = new Map();
  for (const p of all('SELECT * FROM payments ORDER BY invoice_id, date, id')) {
    if (!paysBy.has(p.invoice_id)) paysBy.set(p.invoice_id, []);
    paysBy.get(p.invoice_id).push({ id: p.id, date: p.date, amount: p.amount, method: p.method, note: p.note });
  }
  const invoices = all('SELECT * FROM invoices').map(({ id, ...i }) => ({
    _id: id, ...i,
    regime: i.regime || 'B', amount_due: i.amount_due ?? i.total,
    declared_at: i.declared_at ?? null, mp_status: i.mp_status ?? null, mp_deposited_at: i.mp_deposited_at ?? null,
    mp_obtained_at: i.mp_obtained_at ?? null, mp_reference: i.mp_reference ?? '',
    lines: linesBy.get(id) || [], payments: paysBy.get(id) || [],
  }));

  const obligations = all('SELECT * FROM obligations').map(({ id, ...o }) => ({ _id: id, ...o }));
  const declarations = has('declarations') ? all('SELECT * FROM declarations').map(({ id, ...d }) => ({ _id: id, ...d })) : [];
  const numbering = has('counters') ? all('SELECT * FROM counters').map((c) => ({ _id: `${c.user_id}:${c.year}`, last: c.last })) : [];

  const maxId = (rows, key = '_id') => rows.reduce((m, r) => Math.max(m, r[key] || 0), 0);
  const sequences = [
    { _id: 'users', seq: maxId(users) }, { _id: 'clients', seq: maxId(clients) }, { _id: 'invoices', seq: maxId(invoices) },
    { _id: 'obligations', seq: maxId(obligations) }, { _id: 'declarations', seq: maxId(declarations) },
    { _id: 'payments', seq: maxId(invoices.flatMap((i) => i.payments), 'id') },
  ];

  const session = client.startSession();
  await session.withTransaction(async () => {
    const ins = async (name, docs) => { if (docs.length) await db.collection(name).insertMany(docs, { session }); };
    await ins('users', users);
    await ins('clients', clients);
    await ins('invoices', invoices);
    await ins('obligations', obligations);
    await ins('declarations', declarations);
    await ins('numbering', numbering);
    await ins('sequences', sequences);
  });
  await session.endSession();

  console.log(`Migration terminée vers ${store.kind} (« ${store.dbName} ») :`);
  for (const [n, rows] of Object.entries({ users, clients, invoices, obligations, declarations })) console.log(`  ${n.padEnd(13)} ${rows.length}`);
  console.log(`  paiements     ${invoices.reduce((s, i) => s + i.payments.length, 0)}`);
  console.log('Les sessions ne sont pas reprises : reconnectez-vous.');
} catch (e) {
  console.error(`Migration interrompue : ${e.message}`);
  process.exitCode = 1;
} finally {
  await client.close();
  process.exit();
}
