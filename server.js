import { openStore, loadEnv } from './src/store.js';
import { createApp } from './src/app.js';

loadEnv();
// Sur Render (variable RENDER définie), écouter sur toutes les interfaces.
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');

let store;
try {
  store = await openStore();
} catch (e) {
  console.error(`Impossible d'ouvrir la base de données : ${e.message}`);
  process.exit(1);
}

const app = createApp(store, {
  allowSignup: process.env.ALLOW_SIGNUP !== 'false',
  secureCookies: process.env.SECURE_COOKIES === 'true',
  // Derrière le proxy HTTPS de Render : faire confiance au premier proxy
  // (adresse IP réelle pour la limitation des tentatives de connexion).
  trustProxy: process.env.TRUST_PROXY ? (Number.isNaN(Number(process.env.TRUST_PROXY)) ? process.env.TRUST_PROXY : Number(process.env.TRUST_PROXY)) : 'loopback',
  // Phase de présentation : chaque nouveau compte reçoit des données de démo.
  // Mettre DEMO_ON_SIGNUP=false pour passer aux vraies données.
  demoOnSignup: process.env.DEMO_ON_SIGNUP !== 'false',
});

app.listen(PORT, HOST, () => {
  console.log(`YDYMEF démarré sur http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT} — base : ${store.kind}, « ${store.dbName} »`);
  ensureDemoAccount().catch((e) => console.error('Compte de démonstration non créé :', e.message));
});

// Si DEMO_EMAIL et DEMO_PASSWORD sont définis et que ce compte n'existe pas,
// on le crée (rempli de données si DEMO_ON_SIGNUP est actif).
async function ensureDemoAccount() {
  const email = process.env.DEMO_EMAIL, password = process.env.DEMO_PASSWORD;
  if (!email || !password) return;
  if (await store.db.collection('users').findOne({ email: email.toLowerCase() }, { projection: { _id: 1 } })) return;
  const res = await fetch(`http://127.0.0.1:${PORT}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
    body: JSON.stringify({ email, password, name: 'Compte Démo', company: 'YDYMEF SARL (démo)' }),
  });
  if (!res.ok) throw new Error(`inscription refusée (${res.status})`);
  console.log(`Compte de démonstration ${email} prêt.`);
}
