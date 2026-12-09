/*
 * Tests du moteur contre le mock (Node 18+) : npm test
 * Vérifie que chaque requête d'exemple est valide pour le schéma et que le
 * scénario de référence renvoie le résultat attendu, avec les deux stratégies
 * de résolution des relations.
 */
'use strict';
const assert = require('node:assert/strict');
const graphql = require('graphql');

require('../js/opencti-relations.js');
require('../js/mock-data.js');
require('../js/mock-server.js');
require('../js/engine.js');
require('../js/examples.js');

const OD = globalThis.OD;

async function main() {
  const mock = OD.createMockServer(graphql, OD.mockData.build(), { latency: null });
  let failures = 0;

  for (const strategy of ['regardingOf', 'relationships']) {
    const transport = new OD.Transport();
    transport.configure({ mode: 'mock', mock });
    const engine = new OD.Engine(transport, { relatedStrategy: strategy, pageSize: 7 }); // petite page = teste la pagination
    const names = async (q) => (await engine.run(q)).items.map((n) => n.name).sort();

    const check = async (label, fn) => {
      try { await fn(); console.log(`ok   [${strategy}] ${label}`); }
      catch (e) { failures++; console.error(`FAIL [${strategy}] ${label}\n     ${e.message}`); }
    };

    const ex = Object.fromEntries(OD.examples.map((e) => [e.id, e.query]));

    await check('scénario MOA / QuartzLoader', async () => {
      assert.deepEqual(await names(ex['moa-quartzloader']), ['Copper Moth', 'Crimson Heron', 'Tidal Fox']);
    });

    await check('MOA QuartzLoader absents des rapports', async () => {
      assert.deepEqual(await names(ex['moa-not-in-reports']), ['Silent Quarry']);
    });

    await check('rapports dont le nom contient QuartzLoader', async () => {
      const r = await names({ type: 'Report', where: { field: 'name', op: 'contains', value: 'quartzloader' } });
      assert.equal(r.length, 2);
    });

    await check('rapports qui contiennent QuartzLoader', async () => {
      const r = await names({ type: 'Report', where: { contains: { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } } } });
      assert.equal(r.length, 3);
    });

    await check('MOA présents dans les rapports QuartzLoader (sans relation)', async () => {
      const r = await names({ type: 'Intrusion-Set', where: { containedIn: { type: 'Report', where: { any: [
        { field: 'name', op: 'contains', value: 'QuartzLoader' },
        { contains: { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } } },
      ] } } } });
      assert.deepEqual(r, ['Copper Moth', 'Crimson Heron', 'Glass Viper', 'Iron Sparrow', 'Night Orchid', 'Tidal Fox', 'Velvet Kraken']);
    });

    await check('alias', async () => {
      assert.deepEqual(await names({ type: 'Malware', where: { field: 'alias', op: 'eq', value: 'QZL' } }), ['QuartzLoader']);
    });

    await check('auteur', async () => {
      const r = await engine.run({ type: 'Report', where: { author: 'CERT-Lumen' } });
      assert.ok(r.items.length > 0);
      assert.ok(r.items.every((n) => n.createdBy.name === 'CERT-Lumen'));
    });

    const QZ = { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } };

    await check('sens sortant : MOA qui utilisent QuartzLoader', async () => {
      assert.deepEqual(await names({ type: 'Intrusion-Set', where: { relatedTo: QZ, relationship: ['uses'], direction: 'out' } }),
        ['Amber Gecko', 'Copper Moth', 'Crimson Heron', 'Silent Quarry', 'Tidal Fox']);
    });

    await check('sens entrant : aucun MOA ciblé par QuartzLoader via uses', async () => {
      assert.deepEqual(await names({ type: 'Intrusion-Set', where: { relatedTo: QZ, relationship: ['uses'], direction: 'in' } }), []);
    });

    await check('sens : malwares déposés par QuartzLoader (in) vs qui le déposent (out)', async () => {
      assert.deepEqual(await names({ type: 'Malware', where: { relatedTo: QZ, relationship: ['drops'], direction: 'in' } }), ['CinderLock', 'PetalRAT']);
      assert.deepEqual(await names({ type: 'Malware', where: { relatedTo: QZ, relationship: ['drops'], direction: 'out' } }), []);
    });

    await check('exclusion d’une relation (negate)', async () => {
      const r = await names({ type: 'Intrusion-Set', where: { relatedTo: QZ, relationship: ['uses'], negate: true } });
      assert.equal(r.length, 10); // 15 MOA, dont 5 utilisent QuartzLoader
      assert.ok(!r.includes('Tidal Fox'));
    });

    for (const e of OD.examples) {
      await check(`exemple « ${e.id} » s'exécute`, async () => {
        const r = await engine.run(e.query);
        assert.ok(Array.isArray(r.items));
        assert.ok(r.plan.length >= 1);
      });
    }
  }

  // Agrégations
  {
    const transport = new OD.Transport();
    transport.configure({ mode: 'mock', mock });
    const engine = new OD.Engine(transport);
    const { items } = await engine.run({ type: 'Report' });
    const tl = OD.agg.timeline(items, 'published');
    assert.equal(tl.reduce((s, x) => s + x.count, 0), items.length);
    const g = OD.agg.groupBy(items, 'author');
    assert.equal(g.reduce((s, x) => s + x.count, 0), items.length);
    console.log(`ok   agrégations (${items.length} rapports)`);
  }

  // Table des relations, suggestions, conformité du mock au schéma
  {
    const transport = new OD.Transport();
    transport.configure({ mode: 'mock', mock });
    const engine = new OD.Engine(transport);
    const { mapping, source } = await engine.relationsMapping();
    assert.equal(source, 'instance');
    assert.deepEqual(mapping, OD.relationsMapping.mapping);
    const p = OD.types.possibleRelations(mapping, 'Intrusion-Set', 'Malware');
    assert.deepEqual(p.out, ['uses']);
    assert.deepEqual(p.in, ['authored-by']);
    const p2 = OD.types.possibleRelations(mapping, 'Intrusion-Set', 'Threat-Actor-Group');
    assert.ok(p2.out.includes('attributed-to'));
    const data = OD.mockData.build();
    const byId = Object.fromEntries([...data.entities, ...data.relationships].map((e) => [e.id, e]));
    // Une extrémité peut être une relation (« targets_Country » : la relation targets est située dans un pays)
    const kind = (o) => o.relationship_type || o.entity_type;
    const seen = new Set();
    data.relationships.forEach((r) => {
      const k = `${kind(byId[r.fromId])}_${kind(byId[r.toId])}`;
      seen.add(`${k}:${r.relationship_type}`);
      // related-to est toujours permis par OpenCTI et absent de la table
      assert.ok(r.relationship_type === 'related-to' || (mapping[k] || []).includes(r.relationship_type), `relation hors schéma dans le mock : ${k} ${r.relationship_type}`);
    });
    // Le mock contient au moins une relation de chaque sorte autorisée par OpenCTI
    const absent = Object.entries(mapping).flatMap(([k, v]) => v.map((t) => `${k}:${t}`)).filter((x) => !seen.has(x));
    assert.deepEqual(absent, [], 'sortes de relations absentes du mock');
    console.log('ok   table des relations (instance = embarquée, mock conforme et complet)');

    // Tous les types d'objets d'OpenCTI, au moins deux objets chacun ; relations entièrement renseignées
    const perType = {};
    data.entities.forEach((e) => { perType[e.entity_type] = (perType[e.entity_type] || 0) + 1; });
    assert.deepEqual(OD.mockData.TYPES.filter((t) => !(perType[t] >= 2)), [], 'types absents ou isolés dans le mock');
    data.relationships.forEach((r) => {
      ['start_time', 'stop_time', 'description', 'confidence', 'created', 'modified', 'createdBy'].forEach((k) => assert.ok(r[k] != null && r[k] !== '', `relation sans ${k}`));
      assert.ok(r.start_time <= r.stop_time, 'période inversée');
      assert.ok(r.markings.length, 'relation sans marquage');
    });
    data.entities.filter((e) => OD.types.expandTypes(['Stix-Domain-Object']).includes(e.entity_type))
      .forEach((e) => ['created', 'confidence', 'markings'].forEach((k) => assert.ok(e[k] != null, `${e.entity_type} sans ${k}`)));
    // Noms affichés calculés comme OpenCTI
    const repr = OD.mockData.representative;
    assert.ok(data.entities.some((e) => repr(e) === 'Apache Log4j (2.14.1)'));
    assert.ok(data.entities.some((e) => repr(e) === '[T1078] Valid Accounts'));
    assert.ok(data.entities.some((e) => e.entity_type === 'StixFile' && /^[0-9a-f]{64}$/.test(repr(e))));
    console.log('ok   mock : tous les types d’OpenCTI, objets et relations renseignés');

    assert.equal((await engine.suggest('label')).length, 17); // 13 du scénario + 4 du catalogue
    assert.deepEqual((await engine.suggest('label', { search: 'ransom' })).map((o) => o.value), ['ransomware']);
    assert.ok((await engine.suggest('marking')).some((o) => o.value === 'TLP:RED'));
    // Auteurs possibles : organisations, individus et systèmes (3 auteurs du scénario + 9 identités du catalogue)
    const authorNames = (await engine.suggest('author')).map((o) => o.value);
    assert.equal(authorNames.length, 12);
    assert.ok(['CERT-Lumen', 'Halcyon Threat Intel', 'SOC interne (mock)', 'Camille Durand', 'SIEM central'].every((n) => authorNames.includes(n)));
    assert.ok((await engine.suggest('vocabulary', { category: 'report_types_ov' })).some((o) => o.value === 'malware-analysis'));
    assert.deepEqual((await engine.suggest('entity', { types: ['Malware'], search: 'quartz' })).map((o) => o.value), ['QuartzLoader']);
    console.log('ok   suggestions (libellés, marquages, auteurs, vocabulaires, entités)');

    // Repli sur la table embarquée si l'instance ne répond pas
    const broken = new OD.Transport();
    broken.configure({ mode: 'mock', mock: { execute: async () => ({ errors: [{ message: 'indisponible' }] }) } });
    const e2 = new OD.Engine(broken);
    assert.equal((await e2.relationsMapping()).source, 'embarquée');
    console.log('ok   repli sur la table embarquée');
  }

  if (failures) { console.error(`\n${failures} échec(s)`); process.exit(1); }
  console.log('\nTous les tests passent.');
}

main().catch((e) => { console.error(e); process.exit(1); });
