// Starts a real, throw-away MongoDB (single-node replica set, so transactions work).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { MongoMemoryReplSet } from 'mongodb-memory-server';
import { MongoClient } from 'mongodb';
import { ensureIndexes } from '../src/db.js';

// Keep MongoDB's temporary data inside the project (works even if /tmp is full).
const tmp = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '.cache', 'tmp');
fs.mkdirSync(tmp, { recursive: true });
process.env.TMPDIR = tmp;

let rs;
let refs = 0;

/** Returns { store: { client, db }, stop() } on a fresh database. */
export async function startStore() {
  if (!rs) rs = await MongoMemoryReplSet.create({ replSet: { count: 1, storageEngine: 'wiredTiger' } });
  refs++;
  const client = await MongoClient.connect(rs.getUri());
  const db = client.db(`test_${crypto.randomBytes(4).toString('hex')}`);
  await ensureIndexes(db);
  return {
    store: { client, db },
    async stop() {
      await db.dropDatabase().catch(() => {});
      await client.close();
      if (--refs === 0) { await rs.stop(); rs = null; }
    },
  };
}
