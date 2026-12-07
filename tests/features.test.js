/*
 * Tests des fonctions ajoutées pour les tableaux de bord et la recherche :
 * répartition par entité liée (cartes), favoris, recherche, facettes, fiche entité,
 * séries temporelles. npm test
 */
'use strict';
const assert = require('node:assert/strict');
const graphql = require('graphql');
require('../js/opencti-relations.js');
require('../js/mock-data.js');
require('../js/mock-server.js');
require('../js/engine.js');
require('../vendor/world-110m.js');
const OD = globalThis.OD;

async function main() {
  const mock = OD.createMockServer(graphql, OD.mockData.build(), { latency: null });
  const t = new OD.Transport();
  t.configure({ mode: 'mock', mock });
  const engine = new OD.Engine(t, { pageSize: 50 });
  let failures = 0;
  const check = async (label, fn) => {
    try { await fn(); console.log(`ok   ${label}`); } catch (e) { failures++; console.error(`FAIL ${label}\n     ${e.stack}`); }
  };

  await check('pays ciblés par les MOA (relatedDistribution out)', async () => {
    const { items } = await engine.run({ type: 'Intrusion-Set' });
    const dist = await engine.relatedDistribution(items.map((n) => n.id), { relationship: ['targets'], direction: 'out', targetTypes: ['Country'] });
    assert.ok(dist.length >= 10, `${dist.length} pays`);
    assert.ok(dist.every((d) => d.entity.entity_type === 'Country' && d.entity.x_opencti_aliases && d.count > 0));
    assert.ok(dist.every((d) => d.count <= items.length));
  });

  await check('répartition entrante (malwares → MOA qui les utilisent)', async () => {
    const { items } = await engine.run({ type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } });
    const dist = await engine.relatedDistribution(items.map((n) => n.id), { relationship: ['uses'], direction: 'in', targetTypes: ['Intrusion-Set'] });
    assert.deepEqual(dist.map((d) => d.key).sort(), ['Amber Gecko', 'Copper Moth', 'Crimson Heron', 'Silent Quarry', 'Tidal Fox']);
  });

  await check('chaque pays du mock existe sur le fond de carte', async () => {
    const { items } = await engine.run({ type: 'Country' });
    const a3 = new Set(OD.world.countries.map((c) => c.a3));
    items.forEach((c) => assert.ok(c.x_opencti_aliases.some((a) => a3.has(a)), c.name));
  });

  await check('favoris', async () => {
    const b = await engine.bookmarks();
    assert.equal(b.length, 5);
    assert.deepEqual((await engine.bookmarks(['Malware'])).map((n) => n.name).sort(), ['CinderLock', 'QuartzLoader']);
  });

  await check('recherche paginée, triée, facettes', async () => {
    const p1 = await engine.search({ search: 'quartz', first: 2 });
    assert.equal(p1.edges[0].node.name, 'QuartzLoader');
    assert.ok(p1.pageInfo.globalCount > 2 && p1.pageInfo.hasNextPage);
    const p2 = await engine.search({ search: 'quartz', first: 2, after: p1.pageInfo.endCursor });
    assert.notEqual(p2.edges[0].node.id, p1.edges[0].node.id);
    const byName = await engine.search({ search: 'quartz', orderBy: 'name', orderMode: 'asc', first: 50 });
    const names = byName.edges.map((e) => e.node.name);
    assert.deepEqual(names, names.slice().sort((a, b) => a.localeCompare(b, 'fr')));
    const f = await engine.searchFacets({ search: 'quartz' });
    assert.equal(f.reduce((s, x) => s + x.count, 0), p1.pageInfo.globalCount);
    assert.ok(f.some((x) => x.key === 'Report'));
  });

  await check('fiche entité', async () => {
    const id = (await engine.search({ search: 'QuartzLoader', first: 1 })).edges[0].node.id;
    const d = await engine.entityDetail(id);
    assert.equal(d.entity.name, 'QuartzLoader');
    assert.ok(d.relationships.length >= 10);
    assert.ok(d.containers.length >= 3);
  });

  await check('séries temporelles alignées', async () => {
    const a = [{ created: '2026-01-15T00:00:00Z' }, { created: '2026-03-02T00:00:00Z' }];
    const b = [{ created: '2026-02-10T00:00:00Z' }];
    const ts = OD.agg.timeSeries([a, b], 'created', 'month');
    assert.deepEqual(ts.keys, ['2026-01', '2026-02', '2026-03']);
    assert.deepEqual(ts.values, [[1, 0, 1], [0, 1, 0]]);
    assert.deepEqual(OD.agg.timeSeries([a], 'created', 'quarter').keys, ['2026-T1']);
    assert.equal(OD.agg.timeSeries([a], 'created', 'week').keys.length, 8);
  });

  if (failures) { console.error(`\n${failures} échec(s)`); process.exit(1); }
  console.log('\nTous les tests de fonctionnalités passent.');
}
main();
