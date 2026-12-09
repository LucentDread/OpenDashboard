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
 * Tableaux publiés (partagés entre tous les utilisateurs de ce serveur) :
 *   --published <fichier>   où les enregistrer (défaut : data/published-dashboards.json)
 * Chaque appel à /api/published est authentifié par le jeton OpenCTI de l'utilisateur
 * (requête `me` sur la cible) : seuls l'auteur d'une publication et les administrateurs
 * OpenCTI (BYPASS ou SETTINGS_SETACCESSES) peuvent la modifier ou la retirer. Le fichier
 * ne contient que des définitions de tableaux, jamais de jeton ni de données OpenCTI.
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

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8' };

// ---------------------------------------------------------------------------
// Tableaux publiés
// ---------------------------------------------------------------------------
const MAX_BODY = 2 * 1024 * 1024;
const ADMIN_CAPS = ['BYPASS', 'SETTINGS_SETACCESSES'];
const identities = new Map(); // empreinte du jeton → { at, user }

function sendJson(res, code, body) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}

/** Utilisateur OpenCTI derrière ce jeton (mis en cache 60 s), ou null. */
function identify(authorization) {
  if (!authorization || !target) return Promise.resolve(null);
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

function readPublished() {
  try { const d = JSON.parse(fs.readFileSync(publishedFile, 'utf8')); return Array.isArray(d.items) ? d : { items: [] }; }
  catch (e) { if (e.code === 'ENOENT') return { items: [] }; throw e; }
}
function writePublished(d) {
  fs.mkdirSync(path.dirname(publishedFile), { recursive: true });
  const tmp = `${publishedFile}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2));
  fs.renameSync(tmp, publishedFile); // remplacement atomique
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0, tooBig = false; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { if (!tooBig) { tooBig = true; chunks.length = 0; reject(Object.assign(new Error('Tableau trop volumineux (2 Mo au plus)'), { code: 413 })); } } else chunks.push(c); });
    req.on('end', () => { if (tooBig) return; try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(Object.assign(new Error('JSON invalide'), { code: 400 })); } });
    req.on('error', reject);
  });
}
function cleanDashboard(d) {
  if (!d || typeof d !== 'object' || !Array.isArray(d.widgets)) throw Object.assign(new Error('Tableau invalide : « widgets » doit être une liste'), { code: 400 });
  const { pub, ...rest } = d; // le lien local vers la publication ne se publie pas
  return { ...rest, title: String(d.title || 'Tableau publié').slice(0, 200), description: String(d.description || '').slice(0, 2000) };
}

async function publishedApi(req, res, id) {
  if (!target) return sendJson(res, 503, { error: 'Publication indisponible : relancez tools/serve.js avec --target (l’auteur est vérifié auprès d’OpenCTI).' });
  const user = await identify(req.headers.authorization);
  if (!user) return sendJson(res, 401, { error: 'Jeton OpenCTI absent ou refusé : renseignez votre jeton dans les Réglages.' });
  try {
    const store = readPublished();
    if (!id && req.method === 'GET') return sendJson(res, 200, { me: user, items: store.items });
    if (!id && req.method === 'POST') {
      const body = await readBody(req);
      const now = new Date().toISOString();
      const item = { id: crypto.randomUUID(), author: { id: user.id, name: user.name }, published_at: now, updated_at: now, dashboard: cleanDashboard(body.dashboard) };
      store.items.push(item); writePublished(store);
      console.log(`publié : « ${item.dashboard.title} » par ${user.name} (${item.id})`);
      return sendJson(res, 201, item);
    }
    if (id && !/^[0-9a-f-]{36}$/.test(id)) return sendJson(res, 404, { error: 'Publication introuvable' });
    const i = store.items.findIndex((x) => x.id === id);
    if (id && i < 0) return sendJson(res, 404, { error: 'Publication introuvable (déjà retirée ?)' });
    const item = store.items[i];
    if (id && req.method === 'GET') return sendJson(res, 200, item);
    if (id && (req.method === 'PUT' || req.method === 'DELETE')) {
      if (item.author.id !== user.id && !user.admin) return sendJson(res, 403, { error: `Seul l’auteur (${item.author.name}) ou un administrateur OpenCTI peut modifier cette publication.` });
      if (req.method === 'DELETE') {
        store.items.splice(i, 1); writePublished(store);
        console.log(`publication retirée : « ${item.dashboard.title} » par ${user.name}`);
        return sendJson(res, 200, { ok: true });
      }
      const body = await readBody(req);
      store.items[i] = { ...item, updated_at: new Date().toISOString(), updated_by: { id: user.id, name: user.name }, dashboard: cleanDashboard(body.dashboard) };
      writePublished(store);
      console.log(`publication mise à jour : « ${store.items[i].dashboard.title} » par ${user.name}`);
      return sendJson(res, 200, store.items[i]);
    }
    return sendJson(res, 405, { error: 'Méthode non prise en charge' });
  } catch (e) {
    return sendJson(res, e.code >= 400 && e.code < 500 ? e.code : 500, { error: e.message });
  }
}

const server = http.createServer((req, res) => {
  const api = /^\/api\/published(?:\/([^/?]+))?\/?(?:\?.*)?$/.exec(req.url);
  if (api) return publishedApi(req, res, api[1] ? decodeURIComponent(api[1]) : null);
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
  if (!file.startsWith(root) || file.includes(`${path.sep}node_modules${path.sep}`) || file.startsWith(path.join(root, 'data') + path.sep) || file === publishedFile) { res.writeHead(403); return res.end(); }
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
  if (target) console.log(`Tableaux publiés : ${publishedFile}`);
});
