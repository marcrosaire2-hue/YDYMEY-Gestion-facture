// Développement local sans MONGODB_URI : lance un vrai serveur `mongod`
// (binaire fourni par mongodb-memory-server) avec ses données dans data/mongo,
// en replica set à un nœud pour que les transactions fonctionnent.
// Les données sont conservées d'un démarrage à l'autre.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { MongoClient } from 'mongodb';

const PORT = Number(process.env.LOCAL_MONGO_PORT || 27027);

export async function startLocalMongo(rootDir) {
  const { MongoBinary } = await import('mongodb-memory-server');
  const dbPath = process.env.LOCAL_MONGO_DIR || path.join(rootDir, 'data', 'mongo');
  fs.mkdirSync(dbPath, { recursive: true });
  const bin = await MongoBinary.getPath();
  const logFile = fs.openSync(path.join(dbPath, '..', 'mongod.log'), 'a');
  const child = spawn(bin, [
    '--dbpath', dbPath, '--port', String(PORT), '--bind_ip', '127.0.0.1', '--replSet', 'rs0', '--quiet',
  ], { stdio: ['ignore', logFile, logFile] });
  child.on('exit', (code) => { if (code) console.error(`mongod local arrêté (code ${code}) — voir data/mongod.log`); });
  const stop = () => { if (!child.killed) child.kill('SIGINT'); };
  process.once('exit', stop);
  process.once('SIGINT', () => { stop(); process.exit(0); });
  process.once('SIGTERM', () => { stop(); process.exit(0); });

  // Wait for mongod, then initiate the replica set once (no-op afterwards).
  const direct = `mongodb://127.0.0.1:${PORT}/?directConnection=true`;
  for (let i = 0; ; i++) {
    try {
      const c = await MongoClient.connect(direct, { serverSelectionTimeoutMS: 1000 });
      try {
        await c.db('admin').command({ replSetInitiate: { _id: 'rs0', members: [{ _id: 0, host: `127.0.0.1:${PORT}` }] } });
      } catch (e) {
        if (!/already initialized/i.test(e.message) && e.codeName !== 'AlreadyInitialized') throw e;
      }
      // Wait until this node is primary.
      for (let j = 0; j < 60; j++) {
        const h = await c.db('admin').command({ hello: 1 });
        if (h.isWritablePrimary) break;
        await new Promise((r) => setTimeout(r, 250));
      }
      await c.close();
      break;
    } catch (e) {
      if (i > 60) throw new Error(`mongod local injoignable : ${e.message}`);
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  return { uri: `mongodb://127.0.0.1:${PORT}/?replicaSet=rs0`, stop };
}
