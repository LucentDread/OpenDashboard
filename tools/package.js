#!/usr/bin/env node
/*
 * Fabrique l'archive de release : seulement les fichiers utiles en production
 * (page, scripts, vendor, serveur facultatif, documentation).
 *
 *   npm run package   →   dist/opendashboard-<version>.zip et .tar.gz
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const root = path.join(__dirname, '..');
const { version } = require('../package.json');
const name = `opendashboard-${version}`;
const FILES = ['index.html', 'config.js', 'js', 'vendor', 'tools/serve.js', 'README.md', 'CHANGELOG.md'];

const dist = path.join(root, 'dist');
const stage = path.join(dist, name);
fs.rmSync(stage, { recursive: true, force: true });
fs.mkdirSync(stage, { recursive: true });
for (const f of FILES) {
  const src = path.join(root, f);
  if (!fs.existsSync(src)) continue;
  fs.mkdirSync(path.dirname(path.join(stage, f)), { recursive: true });
  fs.cpSync(src, path.join(stage, f), { recursive: true });
}
for (const ext of ['zip', 'tar.gz']) fs.rmSync(path.join(dist, `${name}.${ext}`), { force: true });
execFileSync('zip', ['-qr', `${name}.zip`, name], { cwd: dist });
execFileSync('tar', ['-czf', `${name}.tar.gz`, name], { cwd: dist });
for (const ext of ['zip', 'tar.gz']) {
  const f = path.join(dist, `${name}.${ext}`);
  console.log(`dist/${name}.${ext} (${Math.round(fs.statSync(f).size / 1024)} Ko)`);
}
