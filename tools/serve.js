#!/usr/bin/env node
/*
 * Serveur local d'OpenDashboard : sert les fichiers statiques et relaie
 * /graphql vers une instance OpenCTI. La page et l'API ont alors la même
 * origine, ce qui évite toute configuration CORS côté OpenCTI.
 *
 *   node tools/serve.js --target https://opencti.exemple.fr [--port 8080] [--host 0.0.0.0] [--insecure]
 *
 * Dans les Réglages de la page : mode « Instance OpenCTI », URL http://localhost:8080
 * et votre jeton API (il est transmis tel quel à OpenCTI, jamais stocké ici).
 * (ou laissez l'URL vide : la page appelle alors son propre serveur).
 * --insecure accepte un certificat auto-signé sur l'instance cible.
 * --host 0.0.0.0 ouvre le serveur aux autres postes (par défaut : 127.0.0.1 seulement).
 *
 * Tableaux de bord : enregistrés sur ce serveur, jamais dans le navigateur.
 *   --dashboards <fichier>  où les enregistrer (défaut : data/dashboards.json)
 * Chaque appel à /api/dashboards est authentifié par le jeton OpenCTI de l'utilisateur
 * (requête `me` sur la cible) : chacun retrouve ses tableaux depuis n'importe quel poste.
 * Un tableau « public » est le même objet, visible en lecture seule par tous les autres
 * utilisateurs : les modifications de son auteur s'y appliquent aussitôt. Seul l'auteur le
 * modifie ou le supprime ; un administrateur OpenCTI (BYPASS ou SETTINGS_SETACCESSES) peut
 * le rendre privé. Sans --target (mock), un seul utilisateur « local ». Le fichier ne contient
 * que des définitions de tableaux, jamais de jeton ni de données OpenCTI.
 * L'ancien fichier des tableaux publiés (--published, data/published-dashboards.json) est
 * repris au premier démarrage : ses tableaux deviennent des tableaux publics de leur auteur.
 */
'use strict';
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : def; };
const target = opt('target', process.env.OPENCTI_URL || '');
const port = Number(opt('port', 8080));
const insecure = args.includes('--insecure');
const host = opt('host', process.env.OD_HOST || '127.0.0.1');
const root = path.join(__dirname, '..');
const crypto = require('node:crypto');
const publishedFile = path.resolve(opt('published', process.env.OD_PUBLISHED || path.join(root, 'data', 'published-dashboards.json')));
const dashboardsFile = path.resolve(opt('dashboards', process.env.OD_DASHBOARDS || path.join(root, 'data', 'dashboards.json')));

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8' };

// ---------------------------------------------------------------------------
// Tableaux de bord
// ---------------------------------------------------------------------------
const MAX_BODY = 2 * 1024 * 1024;
const ADMIN_CAPS = ['BYPASS', 'SETTINGS_SETACCESSES'];
const identities = new Map(); // empreinte du jeton → { at, user }
const LOCAL_USER = { id: 'local', name: 'Utilisateur local', admin: true };

function sendJson(res, code, body) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

/** Utilisateur OpenCTI derrière ce jeton (mis en cache 60 s), ou null. Sans cible : l'utilisateur local. */
function identify(authorization) {
  if (!target) return Promise.resolve(LOCAL_USER);
  if (!authorization) return Promise.resolve(null);
  const key = crypto.createHash('sha256').update(authorization).digest('hex');
  const hit = identities.get(key);
  if (hit && Date.now() - hit.at < 60000) return Promise.resolve(hit.user);
  return new Promise((resolve) => {
    const url = new URL('/graphql', target);
    const client = url.protocol === 'https:' ? https : http;
    const up = client.request(url, { method: 'POST', headers: { 'content-type': 'application/json', authorization }, rejectUnauthorized: !insecure, timeout: 15000 }, (r) => {
      let b = '';
      r.on('data', (c) => { b += c; });
      r.on('end', () => {
        let user = null;
        try {
          const me = JSON.parse(b).data?.me;
          if (me && me.id) user = { id: me.id, name: me.name, admin: (me.capabilities || []).some((c) => ADMIN_CAPS.includes(c.name)) };
        } catch { /* réponse illisible : non identifié */ }
        if (user) identities.set(key, { at: Date.now(), user });
        resolve(user);
      });
    });
    up.on('error', () => resolve(null));
    up.on('timeout', () => { up.destroy(); resolve(null); });
    up.end(JSON.stringify({ query: '{ me { id name capabilities { name } } }' }));
  });
}

function writeJson(file, d) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2));
  fs.renameSync(tmp, file); // remplacement atomique
}
/** Reprise des anciens tableaux publiés : ils deviennent des tableaux publics de leur auteur. */
function migratePublished() {
  try {
    const old = JSON.parse(fs.readFileSync(publishedFile, 'utf8'));
    const items = (old.items || []).map((it) => ({ id: it.id, owner: it.author, public: true, created_at: it.published_at, updated_at: it.updated_at || it.published_at, dashboard: it.dashboard }));
    if (items.length) console.log(`${items.length} tableau(x) publié(s) repris depuis ${publishedFile}`);
    return items;
  } catch { return []; }
}
let store = null;
function readStore() {
  if (store) return store;
  try {
    const d = JSON.parse(fs.readFileSync(dashboardsFile, 'utf8'));
    store = { items: Array.isArray(d.items) ? d.items : [], users: d.users && typeof d.users === 'object' ? d.users : {} };
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    store = { items: migratePublished(), users: {} };
    if (store.items.length) writeJson(dashboardsFile, store);
  }
  return store;
}
const writeStore = () => writeJson(dashboardsFile, store);
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0, tooBig = false; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { if (!tooBig) { tooBig = true; chunks.length = 0; reject(Object.assign(new Error('Tableau trop volumineux (2 Mo au plus)'), { code: 413 })); } } else chunks.push(c); });
    req.on('end', () => { if (tooBig) return; try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { reject(Object.assign(new Error('JSON invalide'), { code: 400 })); } });
    req.on('error', reject);
  });
}
function cleanDashboard(d) {
  if (!d || typeof d !== 'object' || !Array.isArray(d.widgets)) throw Object.assign(new Error('Tableau invalide : « widgets » doit être une liste'), { code: 400 });
  // Champs propres à l'affichage (propriétaire, droits…) : jamais enregistrés dans le tableau.
  const { id, pub, owner, mine, readOnly, rev, public: _p, pubInfo, ...rest } = d;
  return { ...rest, title: String(d.title || 'Tableau').slice(0, 200), description: String(d.description || '').slice(0, 2000) };
}

async function dashboardsApi(req, res, id) {
  const user = await identify(req.headers.authorization);
  if (!user) return sendJson(res, 401, { error: 'Jeton OpenCTI absent ou refusé : renseignez votre jeton dans les Réglages pour retrouver vos tableaux.' });
  try {
    const st = readStore();
    const now = new Date().toISOString();
    if (id === 'me') {
      // Préférences de l'utilisateur (dernier tableau ouvert…)
      if (req.method !== 'PUT') return sendJson(res, 405, { error: 'Méthode non prise en charge' });
      const body = await readBody(req);
      const u = st.users[user.id] || (st.users[user.id] = { name: user.name, first_seen: now });
      u.prefs = { ...(u.prefs || {}), ...(body.prefs || {}) };
      writeStore();
      return sendJson(res, 200, { ok: true });
    }
    if (!id && req.method === 'GET') {
      const firstVisit = !st.users[user.id];
      if (firstVisit) { st.users[user.id] = { name: user.name, first_seen: now }; writeStore(); }
      const items = st.items.filter((x) => x.owner.id === user.id || x.public);
      return sendJson(res, 200, { me: { ...user, firstVisit, prefs: st.users[user.id].prefs || {} }, items });
    }
    if (!id && req.method === 'POST') {
      const body = await readBody(req);
      const item = { id: crypto.randomUUID(), owner: { id: user.id, name: user.name }, public: !!body.public, created_at: now, updated_at: now, dashboard: cleanDashboard(body.dashboard) };
      st.items.push(item); writeStore();
      return sendJson(res, 201, item);
    }
    const i = st.items.findIndex((x) => x.id === id);
    const item = st.items[i];
    if (!item || (item.owner.id !== user.id && !item.public)) return sendJson(res, 404, { error: 'Tableau introuvable (supprimé, ou rendu privé par son auteur ?)' });
    const mine = item.owner.id === user.id;
    if (req.method === 'GET') return sendJson(res, 200, item);
    if (req.method === 'DELETE') {
      if (!mine) return sendJson(res, 403, { error: `Seul l’auteur (${item.owner.name}) peut supprimer ce tableau.` });
      st.items.splice(i, 1); writeStore();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'PUT') {
      const body = await readBody(req);
      if (!mine) {
        // Administrateur : peut seulement retirer un tableau public des autres
        if (user.admin && body.public === false && body.dashboard === undefined) {
          st.items[i] = { ...item, public: false, updated_at: now, updated_by: { id: user.id, name: user.name } };
          writeStore();
          console.log(`tableau « ${item.dashboard.title} » de ${item.owner.name} rendu privé par ${user.name}`);
          return sendJson(res, 200, st.items[i]);
        }
        return sendJson(res, 403, { error: `Seul l’auteur (${item.owner.name}) peut modifier ce tableau.` });
      }
      // Modifié ailleurs (autre onglet, autre poste) depuis la version de l'appelant : on la lui renvoie
      if (body.rev && body.rev !== item.updated_at) return sendJson(res, 409, { error: 'Ce tableau a été modifié ailleurs entre-temps.', item });
      const next = { ...item, updated_at: now };
      if (body.dashboard !== undefined) next.dashboard = cleanDashboard(body.dashboard);
      if (body.public !== undefined) next.public = !!body.public;
      st.items[i] = next; writeStore();
      return sendJson(res, 200, next);
    }
    return sendJson(res, 405, { error: 'Méthode non prise en charge' });
  } catch (e) {
    return sendJson(res, e.code >= 400 && e.code < 500 ? e.code : 500, { error: e.message });
  }
}

const server = http.createServer((req, res) => {
  const api = /^\/api\/dashboards(?:\/([^/?]+))?\/?(?:\?.*)?$/.exec(req.url);
  if (api) return dashboardsApi(req, res, api[1] ? decodeURIComponent(api[1]) : null);
  if (req.url.startsWith('/graphql')) {
    if (!target) { res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Aucune cible : relancez avec --target https://votre-opencti'); }
    const url = new URL('/graphql', target);
    const client = url.protocol === 'https:' ? https : http;
    const headers = { 'content-type': req.headers['content-type'] || 'application/json' };
    if (req.headers.authorization) headers.authorization = req.headers.authorization;
    const up = client.request(url, { method: req.method, headers, rejectUnauthorized: !insecure }, (r) => {
      res.writeHead(r.statusCode, { 'content-type': r.headers['content-type'] || 'application/json' });
      r.pipe(res);
    });
    up.on('error', (e) => { res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(`Relais vers ${target} impossible : ${e.message}`); });
    return req.pipe(up);
  }
  // Liens « ouvrir dans OpenCTI » (/dashboard/id/<id>) : redirection vers l'interface de l'instance.
  if (target && /^\/dashboard(\/|$)/.test(req.url)) {
    res.writeHead(302, { Location: new URL(req.url, target).href });
    return res.end();
  }
  const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (rel === '/config.js' && target) {
    // Signale à la page qu'elle passe par ce relais : elle appellera toujours /graphql ici,
    // quelle que soit l'URL enregistrée dans ses Réglages (plus de piège CORS).
    const base = fs.existsSync(path.join(root, 'config.js')) ? fs.readFileSync(path.join(root, 'config.js'), 'utf8') : '';
    res.writeHead(200, { 'Content-Type': TYPES['.js'], 'Cache-Control': 'no-store' });
    return res.end(`${base}\nwindow.OD_CONFIG = Object.assign({}, window.OD_CONFIG, { mode: 'live' });\nwindow.OD_RELAY = ${JSON.stringify({ target: new URL(target).origin, publish: true })};\n`);
  }
  const file = path.normalize(path.join(root, rel === '/' ? 'index.html' : rel));
  if (!file.startsWith(root) || file.includes(`${path.sep}node_modules${path.sep}`) || file.startsWith(path.join(root, 'data') + path.sep) || file === publishedFile || file === dashboardsFile) { res.writeHead(403); return res.end(); }
  // Pas de mise en cache aveugle : le navigateur revalide chaque fichier (ETag), sinon il pourrait
  // garder d'anciens scripts après une mise à jour et mélanger deux versions de l'application.
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404); return res.end('Introuvable'); }
    const etag = `"${st.size.toString(36)}-${Math.floor(st.mtimeMs).toString(36)}"`;
    if (req.headers['if-none-match'] === etag) { res.writeHead(304, { ETag: etag, 'Cache-Control': 'no-cache' }); return res.end(); }
    fs.readFile(file, (err2, data) => {
      if (err2) { res.writeHead(404); return res.end('Introuvable'); }
      res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', ETag: etag, 'Cache-Control': 'no-cache' });
      res.end(data);
    });
  });
});

server.listen(port, host, () => {
  console.log(`OpenDashboard : http://${host === '0.0.0.0' ? '<ce-serveur>' : 'localhost'}:${port}`);
  console.log(target ? `/graphql → ${new URL('/graphql', target).href}${insecure ? ' (certificat non vérifié)' : ''}` : 'Pas de --target : seul le mock fonctionnera.');
  console.log(`Tableaux de bord : ${dashboardsFile}`);
});
