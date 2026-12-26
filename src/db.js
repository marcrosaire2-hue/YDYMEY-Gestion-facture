// Accès MongoDB : connexion, index et identifiants numériques séquentiels.
//
// Collections :
//   users         { _id, email, name, password_hash, demo_data, created_at, settings }
//   sessions      { _id: sha256(token), user_id, expires_at: Date }   (TTL)
//   clients       { _id, user_id, name, phone, email, city, address, ifu, created_at }
//   invoices      { _id, user_id, number, client_id, ..., lines: [...], payments: [{ id, date, amount, method, note }] }
//   obligations   { _id, user_id, name, day, remind_days, uses_invoices, active }
//   declarations  { _id, user_id, obligation_id, period, done_at, note }
//   numbering     { _id: "<user>:<année>", last }   (numérotation des factures)
//   sequences     { _id: "<collection>", seq }      (identifiants numériques)
import { MongoClient } from 'mongodb';

export async function connectMongo(uri, dbName = 'ydymef') {
  const client = new MongoClient(uri, { serverSelectionTimeoutMS: 15000 });
  await client.connect();
  const db = client.db(dbName);
  await ensureIndexes(db);
  return { client, db };
}

export async function ensureIndexes(db) {
  await Promise.all([
    db.collection('users').createIndex({ email: 1 }, { unique: true }),
    db.collection('sessions').createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 }),
    db.collection('sessions').createIndex({ user_id: 1 }),
    db.collection('clients').createIndex({ user_id: 1, name: 1 }),
    db.collection('invoices').createIndex({ user_id: 1, issue_date: -1 }),
    db.collection('invoices').createIndex({ user_id: 1, number: 1 }, { unique: true, partialFilterExpression: { number: { $type: 'string' } } }),
    db.collection('invoices').createIndex({ 'payments.id': 1 }),
    db.collection('obligations').createIndex({ user_id: 1 }),
    db.collection('declarations').createIndex({ obligation_id: 1, period: 1 }, { unique: true }),
    db.collection('declarations').createIndex({ user_id: 1, period: 1 }),
  ]);
}

/** Next numeric id for a collection (atomic). */
export async function nextId(db, name, session) {
  const r = await db.collection('sequences').findOneAndUpdate(
    { _id: name }, { $inc: { seq: 1 } }, { upsert: true, returnDocument: 'after', session },
  );
  return r.seq;
}

/** Run fn(session) inside a MongoDB transaction (retried by the driver on transient errors). */
export async function withTx(client, fn) {
  const session = client.startSession();
  try {
    let result;
    await session.withTransaction(async () => { result = await fn(session); });
    return result;
  } finally {
    await session.endSession();
  }
}

/** UTC timestamp formatted like the original SQL schema: "YYYY-MM-DD HH:MM:SS". */
export const nowStamp = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
