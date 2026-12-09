/*
 * Tests de l'API des tableaux de bord de tools/serve.js : stockage par utilisateur (jeton OpenCTI),
 * tableaux publics (même objet, lecture seule pour les autres), conflits, reprise des anciennes
 * publications. Une fausse instance OpenCTI répond à la requête `me`.
 */
'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const USERS = {
  'Bearer alice': { id: 'u-alice', name: 'Alice', capabilities: [{ name: 'KNOWLEDGE' }] },
  'Bearer bob': { id: 'u-bob', name: 'Bob', capabilities: [{ name: 'KNOWLEDGE' }] },
  'Bearer admin': { id: 'u-admin', name: 'Admin', capabilities: [{ name: 'BYPASS' }] },
};

let failures = 0;
async function check(name, fn) {
  try { await fn(); console.log(`ok   ${name}`); } catch (e) { failures++; console.error(`FAIL ${name}\n     ${e.stack}`); }
}

async function main() {
  const fake = http.createServer((req, res) => {
    const me = USERS[req.headers.authorization] || null;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(me ? { data: { me } } : { errors: [{ message: 'AUTH_REQUIRED' }] }));
  });
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'od-serve-'));
  const dashboards = path.join(dir, 'dashboards.json');
  const published = path.join(dir, 'published.json');
  // Ancienne publication d'Alice : doit devenir un tableau public d'Alice
  fs.writeFileSync(published, JSON.stringify({ items: [{ id: '11111111-1111-4111-8111-111111111111', author: { id: 'u-alice', name: 'Alice' }, published_at: '2026-12-01T00:00:00.000Z', updated_at: '2026-12-01T00:00:00.000Z', dashboard: { title: 'Ancienne publication', widgets: [] } }] }));
  const port = 18000 + Math.floor(Math.random() * 1000);
  const srv = spawn(process.execPath, [path.join(__dirname, '..', 'tools', 'serve.js'), '--target', `http://127.0.0.1:${fake.address().port}`, '--port', String(port), '--dashboards', dashboards, '--published', published], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => srv.stdout.once('data', r));
  const call = async (token, method, p = '', body) => {
    const res = await fetch(`http://127.0.0.1:${port}/api/dashboards${p}`, { method, headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: await res.json() };
  };

  try {
    await check('sans jeton : refusé', async () => {
      assert.equal((await call(null, 'GET')).status, 401);
      assert.equal((await call('inconnu', 'GET')).status, 401);
    });

    let aliceId;
    await check('chacun ses tableaux, première visite signalée', async () => {
      const a = await call('alice', 'GET');
      assert.equal(a.status, 200);
      assert.equal(a.body.me.firstVisit, true);
      assert.equal(a.body.me.name, 'Alice');
      // l'ancienne publication est reprise comme tableau public d'Alice
      assert.deepEqual(a.body.items.map((x) => [x.dashboard.title, x.public, x.owner.id]), [['Ancienne publication', true, 'u-alice']]);
      assert.equal((await call('alice', 'GET')).body.me.firstVisit, false);
      const c = await call('alice', 'POST', '', { dashboard: { title: 'Privé d’Alice', widgets: [], owner: { id: 'pirate' }, readOnly: true } });
      assert.equal(c.status, 201);
      aliceId = c.body.id;
      assert.equal(c.body.public, false);
      assert.equal(c.body.dashboard.owner, undefined); // champs d'affichage jamais enregistrés
      // Bob ne voit que le tableau public d'Alice
      const b = await call('bob', 'GET');
      assert.deepEqual(b.body.items.map((x) => x.dashboard.title), ['Ancienne publication']);
      assert.equal((await call('bob', 'GET', `/${aliceId}`)).status, 404);
    });

    await check('public = même objet : les modifications de l’auteur sont visibles aussitôt', async () => {
      const cur = (await call('alice', 'GET', `/${aliceId}`)).body;
      const p = await call('alice', 'PUT', `/${aliceId}`, { public: true, rev: cur.updated_at });
      assert.equal(p.status, 200);
      assert.equal(p.body.public, true);
      const m = await call('alice', 'PUT', `/${aliceId}`, { dashboard: { title: 'Public d’Alice v2', widgets: [] }, rev: p.body.updated_at });
      assert.equal(m.status, 200);
      const seen = (await call('bob', 'GET')).body.items.find((x) => x.id === aliceId);
      assert.equal(seen.dashboard.title, 'Public d’Alice v2');
      // une seule entrée (pas de copie publiée à part)
      assert.equal((await call('alice', 'GET')).body.items.filter((x) => x.id === aliceId).length, 1);
    });

    await check('lecture seule pour les autres ; l’administrateur peut seulement rendre privé', async () => {
      assert.equal((await call('bob', 'PUT', `/${aliceId}`, { dashboard: { title: 'piraté', widgets: [] } })).status, 403);
      assert.equal((await call('bob', 'DELETE', `/${aliceId}`)).status, 403);
      assert.equal((await call('admin', 'PUT', `/${aliceId}`, { dashboard: { title: 'x', widgets: [] } })).status, 403);
      assert.equal((await call('admin', 'DELETE', `/${aliceId}`)).status, 403);
      const r = await call('admin', 'PUT', `/${aliceId}`, { public: false });
      assert.equal(r.status, 200);
      assert.equal((await call('bob', 'GET')).body.items.some((x) => x.id === aliceId), false);
      assert.equal((await call('alice', 'GET', `/${aliceId}`)).body.dashboard.title, 'Public d’Alice v2');
    });

    await check('modification concurrente détectée (409 + version actuelle)', async () => {
      const cur = (await call('alice', 'GET', `/${aliceId}`)).body;
      assert.equal((await call('alice', 'PUT', `/${aliceId}`, { dashboard: { title: 'onglet 1', widgets: [] }, rev: cur.updated_at })).status, 200);
      await new Promise((r) => setTimeout(r, 5));
      const late = await call('alice', 'PUT', `/${aliceId}`, { dashboard: { title: 'onglet 2', widgets: [] }, rev: cur.updated_at });
      assert.equal(late.status, 409);
      assert.equal(late.body.item.dashboard.title, 'onglet 1');
    });

    await check('préférences, suppression, fichier non servi', async () => {
      assert.equal((await call('alice', 'PUT', '/me', { prefs: { activeId: aliceId } })).status, 200);
      assert.equal((await call('alice', 'GET')).body.me.prefs.activeId, aliceId);
      assert.equal((await call('alice', 'DELETE', `/${aliceId}`)).status, 200);
      assert.equal((await call('alice', 'GET', `/${aliceId}`)).status, 404);
      const stored = JSON.parse(fs.readFileSync(dashboards, 'utf8'));
      assert.ok(!JSON.stringify(stored).includes('Bearer'));
      // le dossier de données n'est pas servi
      const f = await fetch(`http://127.0.0.1:${port}/${path.relative(path.join(__dirname, '..'), dashboards)}`);
      assert.notEqual(f.status, 200);
    });
  } finally {
    srv.kill(); fake.close(); fs.rmSync(dir, { recursive: true, force: true });
  }
  if (failures) { console.error(`\n${failures} échec(s)`); process.exit(1); }
  console.log('\nTous les tests du serveur passent.');
}
main();
