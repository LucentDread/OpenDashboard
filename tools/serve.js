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

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.md': 'text/plain; charset=utf-8' };

const server = http.createServer((req, res) => {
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
    return res.end(`${base}\nwindow.OD_CONFIG = Object.assign({}, window.OD_CONFIG, { mode: 'live' });\nwindow.OD_RELAY = ${JSON.stringify({ target: new URL(target).origin })};\n`);
  }
  const file = path.normalize(path.join(root, rel === '/' ? 'index.html' : rel));
  if (!file.startsWith(root) || file.includes(`${path.sep}node_modules${path.sep}`)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Introuvable'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream' });
    res.end(data);
  });
});

server.listen(port, host, () => {
  console.log(`OpenDashboard : http://${host === '0.0.0.0' ? '<ce-serveur>' : 'localhost'}:${port}`);
  console.log(target ? `/graphql → ${new URL('/graphql', target).href}${insecure ? ' (certificat non vérifié)' : ''}` : 'Pas de --target : seul le mock fonctionnera.');
});
