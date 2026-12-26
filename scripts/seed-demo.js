// Crée (ou recrée) le compte de DÉMONSTRATION demo@ydymef.bj rempli de fausses
// données, dans la base MongoDB de l'application. Les autres comptes ne sont pas touchés.
//
//   npm run demo
//
// Le mot de passe est tiré au hasard à chaque lancement (ou pris dans
// DEMO_PASSWORD) et écrit dans data/demo-acces.txt, jamais publié.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { openStore, ROOT } from '../src/store.js';
import { createApp } from '../src/app.js';

export const DEMO_EMAIL = 'demo@ydymef.bj';
const DEMO_PASSWORD = process.env.DEMO_PASSWORD || `Demo-${crypto.randomBytes(6).toString('base64url')}`;

const store = await openStore();
const { db } = store;
let server;
try {
  // Supprimer l'ancien compte de démonstration (et seulement lui).
  const old = await db.collection('users').findOne({ email: DEMO_EMAIL });
  if (old) {
    const uid = old._id;
    await Promise.all(['invoices', 'clients', 'obligations', 'declarations', 'sessions'].map((c) => db.collection(c).deleteMany({ user_id: uid })));
    await db.collection('numbering').deleteMany({ _id: { $regex: `^${uid}:` } });
    await db.collection('users').deleteOne({ _id: uid });
  }

  // demoOnSignup remplit le compte au moment de l'inscription.
  const app = createApp(store, { demoOnSignup: true });
  server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const headers = { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' };
  const reg = await fetch(`${base}/api/auth/register`, {
    method: 'POST', headers,
    body: JSON.stringify({ email: DEMO_EMAIL, name: 'Compte Démo', company: 'YDYMEF SARL (démo)', password: DEMO_PASSWORD }),
  });
  if (!reg.ok) throw new Error(`inscription refusée (${reg.status})`);
  const cookie = reg.headers.get('set-cookie').split(';')[0];
  const all = await (await fetch(`${base}/api/invoices`, { headers: { ...headers, Cookie: cookie } })).json();
  console.log(`Compte de démonstration prêt dans ${store.kind} : ${all.length} factures.`);
  fs.mkdirSync(path.join(ROOT, 'data'), { recursive: true });
  fs.writeFileSync(path.join(ROOT, 'data', 'demo-acces.txt'),
    `Compte de démonstration YDYMEF\nE-mail : ${DEMO_EMAIL}\nMot de passe : ${DEMO_PASSWORD}\n`, { mode: 0o600 });
  console.log(`Connexion : ${DEMO_EMAIL} — mot de passe dans data/demo-acces.txt`);
} catch (e) {
  console.error(`Échec : ${e.message}`);
  process.exitCode = 1;
} finally {
  server?.close();
  await store.client.close();
  process.exit();
}
