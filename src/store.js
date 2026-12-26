// Ouvre la base MongoDB de l'application.
//  - MONGODB_URI défini (ex. MongoDB Atlas) : connexion directe.
//  - sinon, hors production : MongoDB local dans data/mongo (voir local-mongo.js).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { connectMongo } from './db.js';

export const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Charge le fichier .env s'il existe (sans écraser les variables déjà définies). */
export function loadEnv() {
  const file = path.join(ROOT, '.env');
  if (fs.existsSync(file) && typeof process.loadEnvFile === 'function') process.loadEnvFile(file);
}

export async function openStore() {
  loadEnv();
  const dbName = process.env.MONGODB_DB || 'ydymef';
  let uri = process.env.MONGODB_URI;
  let kind = 'MongoDB (MONGODB_URI)';
  if (!uri) {
    if (process.env.NODE_ENV === 'production' || process.env.RENDER) {
      throw new Error('MONGODB_URI manquant : renseignez la chaîne de connexion MongoDB Atlas.');
    }
    const tmp = path.join(ROOT, '.cache', 'tmp');
    fs.mkdirSync(tmp, { recursive: true });
    process.env.TMPDIR ||= tmp;
    const { startLocalMongo } = await import('./local-mongo.js');
    ({ uri } = await startLocalMongo(ROOT));
    kind = 'MongoDB local (data/mongo)';
  }
  const store = await connectMongo(uri, dbName);
  return { ...store, kind, dbName };
}
