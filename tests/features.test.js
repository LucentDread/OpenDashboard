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
require('../js/time.js');
require('../js/widgets.js');
require('../js/table.js');
require('../js/choro.js');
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

  await check('répartition par entité contenue : nombre de rapports (d’un statut) qui citent chaque malware', async () => {
    const statuses = (await engine.run({ type: 'Report' })).items.map((n) => n.status?.template?.name).filter(Boolean);
    const st = statuses.sort((x, y) => statuses.filter((v) => v === y).length - statuses.filter((v) => v === x).length)[0];
    const reports = (await engine.run({ type: 'Report', where: { status: [st] } })).items;
    const dist = await engine.linkedDistribution(reports.map((n) => n.id), { via: 'contained', targetTypes: ['Malware'] });
    assert.ok(dist.length >= 2, `${dist.length} malwares`);
    for (const d of dist.slice(0, 4)) {
      assert.equal(d.entity.entity_type, 'Malware');
      const n = (await engine.run({ type: 'Report', where: { all: [{ status: [st] }, { contains: { type: 'Malware', where: { field: 'name', op: 'eq', value: d.key } } }] } })).items.length;
      assert.equal(d.count, n, `${d.key} : ${d.count} ≠ ${n}`);
    }
  });

  await check('répartition par conteneur, comptée par statut du conteneur', async () => {
    const malwares = (await engine.run({ type: 'Malware' })).items;
    const dist = await engine.linkedDistribution(malwares.map((n) => n.id), { via: 'container', targetTypes: ['Report'], attribute: 'status' });
    assert.ok(dist.length >= 2, JSON.stringify(dist));
    for (const d of dist.filter((x) => x.key !== '(aucun)')) {
      const n = (await engine.run({ type: 'Malware', where: { containedIn: { type: 'Report', where: { status: [d.key] } } } })).items.length;
      assert.equal(d.count, n, `${d.key} : ${d.count} ≠ ${n}`);
    }
    // une barre par rapport : nombre de malwares cités
    const per = await engine.linkedDistribution(malwares.map((n) => n.id), { via: 'container', targetTypes: ['Report'] });
    assert.ok(per.every((d) => d.entity.entity_type === 'Report' && d.count >= 1));
  });

  await check('répartition par relation, comptée par libellé de l’entité liée', async () => {
    const { items } = await engine.run({ type: 'Intrusion-Set' });
    const dist = await engine.linkedDistribution(items.map((n) => n.id), { via: 'related', relationship: ['uses'], direction: 'out', targetTypes: ['Malware'], attribute: 'label' });
    assert.ok(dist.length && dist.every((d) => typeof d.key === 'string' && d.count > 0 && d.count <= items.length));
  });

  await check('compter les liens : logiciels (observables) → a → vulnérabilités', async () => {
    const sw = { type: 'Software' };
    const m = { kind: 'links', via: 'related', relationship: ['has'], direction: 'out', targetType: 'Vulnerability' };
    const none = { time: { mode: 'none' } };
    const all = (await engine.run(sw)).items;
    const n = await OD.widgets.compute({ type: 'number', dataSelection: [{ query: sw }], params: { ...none, measure: m } }, { engine });
    assert.equal(n.count, 10); // 7 liens du scénario + 3 logiciels du catalogue (Ivanti, Fortinet, Microsoft)
    assert.equal(n.results, all.length);
    // logiciels ayant au moins une vulnérabilité : 9 (OpenSSL n'en a pas)
    const counts = await engine.linkCounts(all.map((x) => x.id), { relationship: ['has'], targetTypes: ['Vulnerability'] });
    assert.equal([...counts.values()].filter((v) => v > 0).length, 9);
    // répartition par éditeur, pondérée par les liens
    const d = await OD.widgets.compute({ type: 'distribution-list', dataSelection: [{ query: sw }], params: { ...none, attribute: 'vendor', measure: m } }, { engine });
    assert.equal(d.groups.reduce((s, g) => s + g.count, 0), 10);
    assert.equal(d.total, 10);
    assert.deepEqual(Object.fromEntries(d.groups.map((g) => [g.key, g.count])), { Apache: 2, VMware: 2, Citrix: 1, Progress: 1, 'Palo Alto Networks': 1, Ivanti: 1, Fortinet: 1, Microsoft: 1 });
    // une barre par vulnérabilité : nombre de liens (et non de logiciels) — ici identiques
    const v = await OD.widgets.compute({ type: 'distribution-list', dataSelection: [{ query: sw }], params: { ...none, attribute: 'related', related: { relationship: ['has'], direction: 'out', targetType: 'Vulnerability' }, measure: m } }, { engine });
    assert.equal(v.groups.find((g) => g.key === 'CVE-2021-44228').count, 3);
    // série temporelle : la somme des barres = nombre de liens
    const ts = await OD.widgets.compute({ type: 'vertical-bar', dataSelection: [{ label: 'S', query: sw }], params: { ...none, dateField: 'created_at', interval: 'year', measure: m } }, { engine });
    assert.equal(ts.series[0].values.reduce((s, x) => s + x, 0), 10);
    // sans mesure : on compte les logiciels
    assert.equal((await OD.widgets.compute({ type: 'number', dataSelection: [{ query: sw }], params: none }, { engine })).count, all.length);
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
    const local = (y, m, d) => new Date(y, m - 1, d, 12).toISOString(); // midi local : même jour dans tout fuseau
    const a = [{ created: local(2026, 1, 15) }, { created: local(2026, 3, 2) }];
    const b = [{ created: local(2026, 2, 10) }];
    const ts = OD.agg.timeSeries([a, b], 'created', 'month');
    assert.deepEqual(ts.keys, ['2026-01', '2026-02', '2026-03']);
    assert.deepEqual(ts.values, [[1, 0, 1], [0, 1, 0]]);
    assert.deepEqual(OD.agg.timeSeries([a], 'created', 'quarter').keys, ['2026-T1']);
    assert.equal(OD.agg.timeSeries([a], 'created', 'week').keys.length, 8);
  });

  await check('widgets : temporalité du tableau, propre au widget, ignorée', async () => {
    const all = (await engine.run({ type: 'Report' })).items;
    // Les dates saisies sont en heure locale : les attentes aussi (le test passe dans tout fuseau)
    const at = (y, m, d) => new Date(y, m - 1, d).getTime();
    const pub = (n) => Date.parse(n.published);
    const inQ1 = all.filter((n) => pub(n) >= at(2026, 1, 1) && pub(n) < at(2026, 4, 1)).length;
    const w = { type: 'number', dataSelection: [{ query: { type: 'Report' } }], params: { dateField: 'published' } };
    const q1 = { field: 'auto', op: 'between', from: { mode: 'abs', date: '2026-01-01' }, to: { mode: 'abs', date: '2026-03-31' } };
    assert.equal((await OD.widgets.compute(w, { engine, time: q1 })).count, inQ1);
    assert.equal((await OD.widgets.compute({ ...w, params: { ...w.params, time: { mode: 'none' } } }, { engine, time: q1 })).count, all.length);
    const own = { mode: 'own', field: 'published', op: 'gt', from: { mode: 'abs', date: '2026-04-01' } };
    const after = all.filter((n) => pub(n) >= at(2026, 4, 1)).length;
    assert.equal((await OD.widgets.compute({ ...w, params: { time: own } }, { engine, time: q1 })).count, after);
    // champ forcé par le tableau : création dans la plateforme
    const created = { field: 'created_at', op: 'lt', to: { mode: 'abs', date: '2025-01-01' } };
    assert.equal((await OD.widgets.compute(w, { engine, time: created })).count, all.filter((n) => Date.parse(n.created_at) < at(2025, 1, 1)).length);
    // axe temporel étendu à toute la période
    const ts = await OD.widgets.compute({ type: 'vertical-bar', dataSelection: [{ label: 'R', query: { type: 'Report' } }], params: { dateField: 'published', interval: 'month' } }, { engine, time: q1 });
    assert.deepEqual(ts.keys, ['2026-01', '2026-02', '2026-03']);
  });

  await check('séries temporelles : périodes en heure locale', async () => {
    const iso = (...a) => new Date(...a).toISOString();
    // 1er janvier 00:30 et 31 décembre 23:30 locaux : chacun dans son mois, quel que soit le fuseau
    const ts = OD.agg.timeSeries([[{ published: iso(2026, 0, 1, 0, 30) }, { published: iso(2025, 11, 31, 23, 30) }]], 'published', 'month');
    assert.deepEqual(ts.keys, ['2025-12', '2026-01']);
    assert.deepEqual(ts.values[0], [1, 1]);
    // semaines : lundi local, enchaînement sur un changement d'heure (fin mars)
    const w = OD.agg.timeSeries([[{ created: iso(2026, 2, 23, 0, 15) }, { created: iso(2026, 3, 5, 23, 45) }]], 'created', 'week');
    assert.deepEqual(w.keys, ['2026-03-23', '2026-03-30']);
    const d = OD.agg.timeSeries([[{ created: iso(2026, 2, 28, 12) }, { created: iso(2026, 2, 30, 12) }]], 'created', 'day');
    assert.deepEqual(d.keys, ['2026-03-28', '2026-03-29', '2026-03-30']);
    // axe étendu à une période saisie en dates locales
    const q = { field: 'published', op: 'between', from: { mode: 'abs', date: '2026-01-01' }, to: { mode: 'abs', date: '2026-03-31' } };
    const r = OD.time.range(q, new Date(2026, 5, 1));
    assert.deepEqual(OD.agg.timeSeries([[]], 'published', 'month', r).keys, ['2026-01', '2026-02', '2026-03']);
  });

  await check('statut du workflow : filtre par nom de modèle, exclusion, répartition', async () => {
    const all = (await engine.run({ type: 'Report' })).items;
    const name = (n) => n.status?.template?.name || null;
    assert.ok(all.some((n) => name(n)) && all.some((n) => !name(n)), 'des rapports avec et sans statut');
    const res = await engine.run({ type: 'Report', where: { status: ['NEW', 'in_progress'] } });
    // le filtre envoyé à OpenCTI porte sur workflow_id avec des ids de modèle
    const f = JSON.stringify(res.filters);
    assert.ok(f.includes('"workflow_id"'), f);
    assert.deepEqual(res.items.map((n) => n.id).sort(), all.filter((n) => ['NEW', 'IN_PROGRESS'].includes(name(n))).map((n) => n.id).sort());
    const neg = await engine.run({ type: 'Report', where: { status: ['NEW'], negate: true } });
    assert.deepEqual(neg.items.map((n) => n.id).sort(), all.filter((n) => name(n) !== 'NEW').map((n) => n.id).sort());
    // un même modèle couvre les statuts de plusieurs types (rapports et malwares)
    const multi = await engine.run({ type: 'Stix-Domain-Object', where: { status: ['ANALYZED'] } });
    assert.ok(new Set(multi.items.map((n) => n.entity_type)).size >= 2);
    assert.ok(multi.items.every((n) => name(n) === 'ANALYZED'));
    // statut inconnu : aucun résultat, avec un avertissement dans le plan
    const none = await engine.run({ type: 'Report', where: { status: ['INEXISTANT'] } });
    assert.equal(none.items.length, 0);
    assert.ok(none.plan.some((p) => p.warn === 'statut introuvable'));
    const sugg = await engine.suggest('status', { search: '' });
    assert.ok(sugg.some((o) => o.value === 'IN_PROGRESS' && o.color));
    const g = OD.agg.groupBy(all, 'status');
    assert.equal(g.reduce((n, x) => n + x.count, 0), all.length);
  });

  await check('sélection → liens OpenCTI vers la page de chaque type, par lots', async () => {
    const id = (i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`;
    const app = { openctiUrl: (path) => `https://opencti.interne${path}` };
    const reports = Array.from({ length: 320 }, (_, i) => ({ id: id(i), entity_type: 'Report' }));
    const links = OD.table.openctiLinks(app, reports);
    assert.deepEqual(links.map((l) => [l.from, l.to]), [[1, 150], [151, 300], [301, 320]]);
    assert.ok(links.every((l) => l.type === 'Report' && l.count === 320));
    const u = new URL(links[0].url);
    assert.equal(u.pathname, '/dashboard/analyses/reports', 'onglet Rapports : actions en masse propres aux rapports');
    const f = JSON.parse(u.searchParams.get('filters'));
    assert.deepEqual(f, { mode: 'and', filters: [{ key: 'internal_id', values: reports.slice(0, 150).map((x) => x.id), operator: 'eq', mode: 'or' }], filterGroups: [] });
    // jamais la clé ids : retirée par OpenCTI du filtre des tâches « tout sélectionner »
    assert.ok(links.every((l) => !JSON.parse(new URL(l.url).searchParams.get('filters')).filters.some((x) => x.key === 'ids')));
    assert.ok(links.every((l) => l.url.length < 8000), 'URL bien sous la limite d’en-têtes de Node (16 Ko, cookies compris)');
    // sélection mélangée : un lien par type ; types sans page dédiée regroupés sur Données → Entités
    const mixed = [
      { id: id(1), entity_type: 'Report' }, { id: id(2), entity_type: 'Intrusion-Set' }, { id: id(3), entity_type: 'Report' },
      { id: id(4), entity_type: 'IPv4-Addr' }, { id: id(5), entity_type: 'Software' }, { id: id(6), entity_type: 'Language' },
    ];
    const m = OD.table.openctiLinks(app, mixed);
    assert.deepEqual(m.map((l) => [new URL(l.url).pathname, l.count]), [
      ['/dashboard/analyses/reports', 2], ['/dashboard/threats/intrusion_sets', 1], ['/dashboard/observations/observables', 2], ['/dashboard/data/entities', 1],
    ]);
    assert.equal(m[2].type, null, 'observables de types différents : page commune');
    assert.equal(m[3].type, null);
    // chaque page existe pour les types d'entités de l'application
    assert.ok(Object.values(OD.table.TYPE_PAGES).every((p) => /^[a-z]+\/[a-z_]+$/.test(p)));
    // mode mock : pas de lien
    assert.deepEqual(OD.table.openctiLinks({ openctiUrl: () => null }, reports), []);
  });

  await check('attributs de répartition propres au type de l’entité', async () => {
    const keys = (t) => OD.agg.groupByFor(t).map((a) => a.key);
    assert.ok(keys(['Software']).includes('vendor'));
    assert.ok(!keys(['Report']).includes('vendor') && keys(['Report']).includes('report_types'));
    assert.ok(!keys(['Software']).includes('status'), 'pas de statut sur un observable');
    assert.ok(keys(['Malware']).includes('kill_chain_phase') && keys(['Vulnerability']).includes('cvss_severity'));
    // type abstrait : les attributs propres à certains types restent proposés, avec les types concernés
    const v = OD.agg.groupByFor(['Stix-Cyber-Observable']).find((a) => a.key === 'vendor');
    assert.deepEqual([v.common, v.types], [false, ['Software']]);
    assert.ok(OD.agg.groupByFor([]).every((a) => OD.agg.GROUP_BY[a.key]), 'sans type : tout le catalogue');
    assert.equal(OD.agg.groupByFor([]).length, Object.keys(OD.agg.GROUP_BY).length);
    // le widget « Attribut » et les colonnes suivent la même règle
    assert.ok(OD.widgets.attributesFor(['Software']).some(([k]) => k === 'vendor'));
    assert.ok(!OD.widgets.attributesFor(['Report']).some(([k]) => k === 'vendor'));
    assert.ok(OD.widgets.attributesFor(['Report'], ['vendor']).some(([k]) => k === 'vendor'), 'un attribut déjà choisi reste affiché');
    assert.ok(OD.table.COLUMN_KEYS.every((k) => OD.table.COLUMNS[k]));
  });

  await check('valeur retenue pour chaque entité liée : éditeur des logiciels', async () => {
    const none = { time: { mode: 'none' } };
    // vulnérabilités, une valeur par éditeur des logiciels qui les ont (logiciel → has → vulnérabilité)
    const d = await OD.widgets.compute({ type: 'distribution-list', dataSelection: [{ query: { type: 'Vulnerability' } }],
      params: { ...none, attribute: 'related', related: { relationship: ['has'], direction: 'in', targetType: 'Software' }, linkedAttribute: 'vendor' } }, { engine });
    const by = Object.fromEntries(d.groups.map((g) => [g.key, g.count]));
    // Apache (2 logiciels) et VMware : CVE-2021-44228 ; VMware et Progress : CVE-2023-34362
    assert.equal(by.Apache, 1);
    assert.equal(by.VMware, 2);
    assert.equal(by.Progress, 1);
    assert.ok(!('(aucun)' in by));
  });

  await check('colonnes par défaut du widget Liste', async () => {
    assert.deepEqual(OD.table.defaultColumns([{}], { dateField: 'published' }), ['name', 'entity_type', 'createdBy', 'objectLabel', 'objectMarking', 'published']);
    assert.ok(OD.table.defaultColumns([{ status: { template: { name: 'NEW' } } }]).includes('status'));
    assert.ok(OD.table.COLUMN_KEYS.every((k) => OD.table.COLUMNS[k] && OD.LABELS.label(k) !== k), 'chaque colonne a un libellé');
  });

  await check('plusieurs termes : au moins un (ou) / tous (et) / aucun', async () => {
    const names = async (where) => (await engine.run({ type: 'Report', where })).items.map((n) => n.name).sort();
    const a = await names({ field: 'name', op: 'contains', value: 'ransomware' });
    const b = await names({ field: 'name', op: 'contains', value: '2026' });
    const or = await names({ field: 'name', op: 'contains', value: ['ransomware', '2026'] });
    const and = await names({ field: 'name', op: 'contains', value: ['ransomware', '2026'], mode: 'and' });
    const none = await names({ field: 'name', op: 'not_contains', value: ['ransomware', '2026'] });
    const all = await names(undefined);
    assert.ok(a.length && b.length, 'jeu de test');
    assert.deepEqual(or, [...new Set([...a, ...b])].sort());
    assert.deepEqual(and, a.filter((x) => b.includes(x)));
    assert.deepEqual(none, all.filter((x) => !a.includes(x) && !b.includes(x)));
    // « tous » : un filtre par terme dans un groupe ET (aussi pour search)
    const r = await engine.run({ type: 'Report', where: { field: 'content', op: 'contains', value: ['double extorsion', 'hyperviseurs'], mode: 'and' } });
    const f = JSON.stringify(r.filters);
    assert.ok(f.includes('"mode":"and"') && (f.match(/"operator":"search"/g) || []).length === 2, f);
    assert.deepEqual(r.items.map((n) => n.name), ['Bilan trimestriel ransomware T2 2026']);
  });

  await check('libellés / marquages : au moins un (ou) / tous (et)', async () => {
    const lbl = (n) => (n.objectLabel || []).map((l) => l.value);
    const all = (await engine.run({ type: 'Report' })).items;
    // deux libellés portés ensemble par au moins une entité
    const pair = (() => { for (const n of all) { const l = lbl(n); if (l.length > 1) return l.slice(0, 2); } return null; })();
    assert.ok(pair, 'jeu de test : une entité avec deux libellés');
    const ids = async (where) => (await engine.run({ type: 'Report', where })).items.map((n) => n.id).sort();
    const or = await ids({ label: pair });
    const and = await ids({ label: pair, mode: 'and' });
    assert.deepEqual(or, all.filter((n) => lbl(n).some((x) => pair.includes(x))).map((n) => n.id).sort());
    assert.deepEqual(and, all.filter((n) => pair.every((x) => lbl(n).includes(x))).map((n) => n.id).sort());
    assert.ok(and.length && and.length < or.length);
    // marquages : une entité n'en a souvent qu'un → ET de deux TLP = aucun
    assert.deepEqual(await ids({ marking: ['TLP:RED', 'TLP:GREEN'], mode: 'and' }),
      all.filter((n) => ['TLP:RED', 'TLP:GREEN'].every((m) => (n.objectMarking || []).some((x) => x.definition === m))).map((n) => n.id).sort());
  });

  await check('libellés / marquages / auteurs : commence par, contient, finit par, critères', async () => {
    const reps = (await engine.run({ type: 'Report' })).items;
    const lbl = (n) => (n.objectLabel || []).map((l) => l.value);
    const ids = async (where) => (await engine.run({ type: 'Report', where })).items.map((n) => n.id).sort();
    const exp = (fn) => reps.filter(fn).map((n) => n.id).sort();
    const apt = await ids({ label: ['APT:'], match: 'starts_with' });
    assert.ok(apt.length > 2, 'jeu de test');
    assert.deepEqual(apt, exp((n) => lbl(n).some((l) => l.startsWith('apt:'))));
    assert.deepEqual(await ids({ label: ['sante'], match: 'contains' }), exp((n) => lbl(n).includes('secteur:santé')), 'accents ignorés');
    assert.deepEqual(await ids({ label: ['-moth'], match: 'ends_with' }), exp((n) => lbl(n).includes('apt:copper-moth')));
    assert.deepEqual(await ids({ label: ['apt:'], match: 'starts_with', negate: true }), exp((n) => !lbl(n).some((l) => l.startsWith('apt:'))));
    // ET : un libellé apt: et un libellé secteur:
    assert.deepEqual(await ids({ label: ['apt:', 'secteur:'], match: 'starts_with', mode: 'and' }),
      exp((n) => lbl(n).some((l) => l.startsWith('apt:')) && lbl(n).some((l) => l.startsWith('secteur:'))));
    // couleur seule (sans nom), puis nom + couleur
    const blue = await ids({ label: [], props: { color: ['#1D4ED8'] } });
    assert.deepEqual(blue, exp((n) => (n.objectLabel || []).some((l) => l.color === '#1d4ed8')));
    assert.deepEqual(await ids({ label: ['fin'], match: 'contains', props: { color: ['#1d4ed8'] } }), exp((n) => lbl(n).includes('secteur:finance')));
    // marquages : type, niveau
    const mk = (n) => n.objectMarking || [];
    assert.deepEqual(await ids({ marking: [], props: { type: ['PAP'] } }), exp((n) => mk(n).some((m) => m.definition_type === 'PAP')));
    assert.ok((await ids({ marking: [], props: { type: ['PAP'] } })).length > 3);
    const lvl = await ids({ marking: [], props: { type: ['TLP'], level: { op: 'gte', value: 3 } } });
    assert.deepEqual(lvl, exp((n) => mk(n).some((m) => ['TLP:AMBER', 'TLP:RED'].includes(m.definition))));
    assert.deepEqual(await ids({ marking: ['pap:'], match: 'starts_with', negate: true }), exp((n) => !mk(n).some((m) => m.definition_type === 'PAP')));
    // statut commençant par, auteur par type
    assert.deepEqual(await ids({ status: ['in_'], match: 'starts_with' }), exp((n) => n.status?.template?.name === 'IN_PROGRESS'));
    assert.deepEqual(await ids({ author: [], props: { type: ['Organization'] } }), exp((n) => n.createdBy?.entity_type === 'Organization'));
    assert.deepEqual(await ids({ author: ['soc'], match: 'starts_with' }), exp((n) => /^soc/i.test(n.createdBy?.name || '')));
  });

  await check('répartition : valeurs affichées (motif, critères), aucun, n premières + Autres', async () => {
    const none = { time: { mode: 'none' } };
    const w = (params) => ({ type: 'distribution-list', dataSelection: [{ query: { type: 'Report' } }], params: { ...none, attribute: 'label', ...params } });
    const all = (await OD.widgets.compute(w({}), { engine })).groups;
    const apt = (await OD.widgets.compute(w({ valueFilter: { names: ['apt:'], match: 'starts_with' } }), { engine })).groups;
    assert.deepEqual(apt.map((g) => g.key).sort(), all.map((g) => g.key).filter((k) => k.startsWith('apt:')).sort());
    assert.ok(apt.length === 3);
    const notApt = (await OD.widgets.compute(w({ valueFilter: { names: ['apt:'], match: 'starts_with', negate: true }, hideNone: true }), { engine })).groups;
    assert.ok(notApt.length && notApt.every((g) => !g.key.startsWith('apt:') && g.key !== '(aucun)'));
    const blue = (await OD.widgets.compute(w({ valueFilter: { names: [], match: 'eq', props: { color: ['#1d4ed8'] } } }), { engine })).groups;
    assert.deepEqual(blue.map((g) => g.key).sort(), all.map((g) => g.key).filter((k) => k.startsWith('secteur:')).sort());
    const top = (await OD.widgets.compute(w({ maxValues: 3, others: true }), { engine })).groups;
    assert.equal(top.length, 4);
    assert.equal(top[3].key, 'Autres');
    assert.equal(top.reduce((t, g) => t + g.count, 0), all.reduce((t, g) => t + g.count, 0));
    // barres horizontales : mêmes règles
    const hb = await OD.widgets.compute({ ...w({ maxValues: 2, others: true }), type: 'horizontal-bar' }, { engine });
    assert.deepEqual(hb.keys.slice(-1), ['Autres']);
    assert.equal(hb.keys.length, 3);
    // types de marquage
    const mt = (await OD.widgets.compute(w({ attribute: 'marking_type' }), { engine })).groups.map((g) => g.key).sort();
    assert.deepEqual(mt, ['PAP', 'TLP']);
    // répartition liée, comptée par libellé des malwares cités, filtrée
    const lk = (await OD.widgets.compute({ type: 'distribution-list', dataSelection: [{ query: { type: 'Report' } }], params: { ...none, attribute: 'contained', linked: { targetType: 'Malware' }, valueFilter: { names: ['ransom'], match: 'contains' } } }, { engine })).groups;
    assert.ok(lk.every((g) => /ransom/i.test(g.key)));
  });

  await check('relations citées dans les rapports : carte, répartition, condition', async () => {
    const none = { time: { mode: 'none' } };
    const data = OD.mockData.build();
    const rel = new Map(data.relationships.map((r) => [r.id, r]));
    const byId = new Map(data.entities.map((e) => [e.id, e]));
    const sel = (where) => [{ query: { type: 'Report', ...(where ? { where } : {}) } }];
    const reps = (await engine.run({ type: 'Report', where: { label: ['ransomware'] } })).items;
    // attendu : pour chaque pays, nombre de rapports filtrés qui citent une relation targets vers lui
    const expected = new Map();
    for (const r of reps) {
      const raw = data.entities.find((e) => e.id === r.id);
      const countries = new Set(raw.objects.map((id) => rel.get(id)).filter((x) => x && x.relationship_type === 'targets' && byId.get(x.toId)?.entity_type === 'Country').map((x) => byId.get(x.toId).name));
      countries.forEach((c) => expected.set(c, (expected.get(c) || 0) + 1));
    }
    assert.ok(expected.size >= 1, 'jeu de test');
    const map = await OD.widgets.compute({ type: 'map', dataSelection: sel({ label: ['ransomware'] }), params: { ...none, attribute: 'containedRel', linked: { relationship: ['targets'], end: 'to' } } }, { engine });
    assert.deepEqual(Object.fromEntries(map.groups.map((g) => [g.key, g.count])), Object.fromEntries(expected));
    // relations de toute la plateforme : comptes plus grands → la nouvelle option reste dans le filtre
    const all = await OD.widgets.compute({ type: 'map', dataSelection: [{ query: { type: 'Intrusion-Set', where: { containedIn: { type: 'Report', where: { label: ['ransomware'] } } } } }], params: { ...none, attribute: 'related', related: { relationship: ['targets'], direction: 'out' } } }, { engine });
    assert.ok(all.groups.reduce((t, g) => t + g.count, 0) >= 1);
    // pays contenus dans les rapports filtrés
    const cont = await OD.widgets.compute({ type: 'map', dataSelection: sel({ label: ['ransomware'] }), params: { ...none, attribute: 'contained' } }, { engine });
    assert.ok(cont.groups.length && cont.groups.every((g) => g.entity.entity_type === 'Country'));
    // barres : même dimension, n'importe quel type, extrémité source
    const src = await OD.widgets.compute({ type: 'distribution-list', dataSelection: sel(), params: { ...none, attribute: 'containedRel', linked: { relationship: ['targets'], end: 'from', targetType: 'Intrusion-Set' } } }, { engine });
    assert.ok(src.groups.length && src.groups.every((g) => g.entity.entity_type === 'Intrusion-Set'));
    // condition : rapports qui citent une relation targets vers la France
    const fr = await engine.run({ type: 'Report', where: { citesRelation: { relationship: ['targets'], to: { type: 'Country', where: { field: 'name', op: 'eq', value: 'France' } } } } });
    const frAll = await OD.widgets.compute({ type: 'map', dataSelection: sel(), params: { ...none, attribute: 'containedRel', linked: { relationship: ['targets'] } } }, { engine });
    assert.equal(fr.items.length, frAll.groups.find((g) => g.key === 'France').count);
    const notFr = await engine.run({ type: 'Report', where: { citesRelation: { relationship: ['targets'], to: { type: 'Country', where: { field: 'name', op: 'eq', value: 'France' } } }, negate: true } });
    assert.equal(notFr.items.length + fr.items.length, (await engine.run({ type: 'Report' })).items.length);
    // mesure : relations targets → pays citées (une relation citée dans deux rapports compte deux fois)
    const m = { kind: 'links', via: 'containedRel', relationship: ['targets'], end: 'to', targetType: 'Country' };
    const occ = new Map();
    let total = 0;
    for (const raw of data.entities.filter((e) => e.entity_type === 'Report')) {
      raw.objects.map((id) => rel.get(id)).filter((x) => x && x.relationship_type === 'targets' && byId.get(x.toId)?.entity_type === 'Country')
        .forEach((x) => { total++; const c = byId.get(x.toId).name; occ.set(c, (occ.get(c) || 0) + 1); });
    }
    const n = await OD.widgets.compute({ type: 'number', dataSelection: sel(), params: { ...none, measure: m } }, { engine });
    assert.equal(n.count, total);
    // carte, même lien que la mesure : relations citées par pays (et non plus nombre de rapports)
    const mm = await OD.widgets.compute({ type: 'map', dataSelection: sel(), params: { ...none, attribute: 'containedRel', linked: { relationship: ['targets'], end: 'to' }, measure: m } }, { engine });
    assert.deepEqual(Object.fromEntries(mm.groups.map((g) => [g.key, g.count])), Object.fromEntries(occ));
    assert.ok([...occ].some(([c, v]) => v > frAll.groups.find((g) => g.key === c).count), 'au moins un pays ciblé plusieurs fois dans un même rapport');
    assert.equal(mm.groups.reduce((t, g) => t + g.count, 0), total);
  });

  await check('suggestions triées par ordre alphabétique, recherche des marquages', async () => {
    for (const kind of ['label', 'marking', 'status', 'author']) {
      const r = (await engine.suggest(kind, {})).map((o) => o.label);
      assert.deepEqual(r, r.slice().sort((a, b) => a.localeCompare(b, 'fr', { sensitivity: 'base', numeric: true })), kind);
    }
    assert.deepEqual((await engine.suggest('marking', { search: 'tlp:red' })).map((o) => o.value), ['TLP:RED']);
    assert.deepEqual((await engine.suggest('status', { search: 'progr' })).map((o) => o.value).every((v) => /progr/i.test(v)), true);
  });

  await check('texte dans la description et le contenu principal (opérateur search)', async () => {
    assert.equal(OD.text.searchValue('double extorsion'), '"double extorsion"');
    assert.equal(OD.text.searchValue('loader'), 'loader');
    assert.equal(OD.text.searchValue('Mark-of-the-Web'), '"Mark-of-the-Web"');
    assert.equal(OD.text.searchValue('d’infection'), '"d’infection"');
    assert.equal(OD.text.searchValue('"déjà cité"'), '"déjà cité"');
    // contains sur le contenu → search, expression exacte
    const r1 = await engine.run({ type: 'Report', where: { field: 'content', op: 'contains', value: 'double extorsion' } });
    assert.ok(JSON.stringify(r1.filters).includes('"operator":"search"'), JSON.stringify(r1.filters));
    assert.deepEqual(r1.items.map((n) => n.name), ['Bilan trimestriel ransomware T2 2026']);
    // mot seul = début de mot, insensible à la casse ; le HTML est ignoré
    const r2 = await engine.run({ type: 'Report', where: { field: 'content', op: 'contains', value: 'HYPERVISEUR' } });
    assert.equal(r2.items.length, 1);
    assert.equal((await engine.run({ type: 'Report', where: { field: 'content', op: 'contains', value: 'h2' } })).items.length, 0, 'balises ignorées');
    // l'expression doit être contiguë
    assert.equal((await engine.run({ type: 'Report', where: { field: 'content', op: 'contains', value: 'extorsion double' } })).items.length, 0);
    // description
    const all = (await engine.run({ type: 'Intrusion-Set' })).items;
    const withWord = all.filter((n) => /fictif/i.test(n.description || ''));
    const r3 = await engine.run({ type: 'Intrusion-Set', where: { field: 'description', op: 'contains', value: 'fictif' } });
    assert.ok(withWord.length > 0);
    assert.equal(r3.items.length, withWord.length);
    // exclusion : sous-requête puis exclusion par identifiant
    const r4 = await engine.run({ type: 'Report', where: { field: 'content', op: 'not_contains', value: 'double extorsion' } });
    const reports = (await engine.run({ type: 'Report' })).items;
    assert.equal(r4.items.length, reports.length - 1);
    assert.ok(!r4.items.some((n) => n.name === 'Bilan trimestriel ransomware T2 2026'));
    // OU description / contenu, comme le filtre de la Recherche
    const r5 = await engine.run({ type: 'Stix-Domain-Object', where: { any: [{ field: 'description', op: 'contains', value: 'Mark-of-the-Web' }, { field: 'content', op: 'contains', value: 'Mark-of-the-Web' }] } });
    assert.deepEqual(r5.items.map((n) => n.name), ["QuartzLoader : nouvelle chaîne d'infection via fichiers ISO"]);
    // comme OpenCTI : un contains brut sur la description (sous-champ keyword absent) ne trouve rien
    const raw = await mock.execute('query { stixCoreObjects(types: ["Intrusion-Set"], filters: { mode: and, filters: [{ key: ["description"], values: ["fictif"], operator: contains }], filterGroups: [] }) { edges { node { id } } } }', {});
    assert.equal(raw.data.stixCoreObjects.edges.length, 0);
    // fiche entité : contenu principal lu
    const d = await engine.entityDetail(r1.items[0].id);
    assert.ok(/double extorsion/.test(d.entity.content));
  });

  await check('réglages d’affichage : pas de nouvelle requête', async () => {
    const W = OD.widgets;
    const base = { type: 'map', dataSelection: [{ query: { type: 'Intrusion-Set' } }], params: { time: { mode: 'none' }, attribute: 'related', related: { relationship: ['targets'], direction: 'out', targetType: 'Country' } } };
    const k0 = W.cacheKeys(base);
    // couleurs : ni requête ni remise en forme
    const k1 = W.cacheKeys({ ...base, params: { ...base.params, mapColors: { palette: 'viridis', method: 'quantile', classes: 4 } } });
    assert.equal(k1.data, k0.data); assert.equal(k1.shape, k0.shape);
    // dimension : nouvelle requête
    assert.notEqual(W.cacheKeys({ ...base, params: { ...base.params, attribute: 'contained' } }).data, k0.data);
    // valeurs affichées : même requête, remise en forme identique à un calcul complet
    const w = (params) => ({ type: 'distribution-list', dataSelection: [{ query: { type: 'Report' } }], params: { time: { mode: 'none' }, attribute: 'label', ...params } });
    const d0 = await W.compute(w({}), { engine });
    const w3 = w({ maxValues: 3, others: true, valueFilter: { names: ['apt:'], match: 'starts_with', negate: true } });
    assert.equal(W.cacheKeys(w3).data, W.cacheKeys(w({})).data);
    assert.notEqual(W.cacheKeys(w3).shape, W.cacheKeys(w({})).shape);
    const re = await W.reshape(w3, d0, { engine });
    const full = await W.compute(w3, { engine });
    assert.deepEqual(re.groups, full.groups);
  });

  await check('mêmes requêtes → mêmes données, période relative figée', async () => {
    const W = OD.widgets;
    const now = new Date('2026-10-01T12:00:00Z');
    const w = (params) => ({ type: 'vertical-bar', dataSelection: [{ query: { type: 'Report' } }], params: { time: { mode: 'own', field: 'auto', op: 'last', n: 90, unit: 'days' }, ...params } });
    const seen = [];
    const t0 = engine.t;
    const spy = Object.create(t0); spy.request = (q, v, l) => { seen.push(JSON.stringify([q, v])); return t0.request(q, v, l); };
    const eng = Object.create(engine); eng.t = spy;
    await W.compute(w({ interval: 'month' }), { engine: eng, now });
    const first = seen.splice(0);
    await W.compute(w({ interval: 'week', stacked: true }), { engine: eng, now });
    // l'intervalle ne change pas les requêtes envoyées : la mémoire du tableau les sert sans réseau
    assert.deepEqual(seen, first);
  });

  await check('carte : palettes et répartitions des couleurs', async () => {
    const C = globalThis.OD.choro;
    const vals = [1, 2, 2, 3, 4, 5, 8, 13, 21, 34, 55, 89];
    // intervalles égaux : 4 classes de même largeur, la dernière = max
    assert.deepEqual(C.breaksOf(vals, { method: 'equal', classes: 4 }), [23, 45, 67, 89]);
    // quantiles : autant de valeurs par classe
    const q = C.scale(vals, { method: 'quantile', classes: 4 });
    assert.deepEqual(q.classes.map((c) => c.count), [3, 3, 3, 3]);
    // déciles bornés au nombre de valeurs distinctes
    assert.ok(C.breaksOf([1, 1, 2], { method: 'quantile', classes: 10 }).length <= 2);
    // Jenks : sépare les deux groupes
    assert.deepEqual(C.breaksOf([1, 2, 3, 50, 52, 55], { method: 'jenks', classes: 2 }), [3, 55]);
    // logarithmique : 1 → 1000 en 3 classes = 10, 100, 1000
    assert.deepEqual(C.breaksOf([1, 1000], { method: 'log', classes: 3 }).map(Math.round), [10, 100, 1000]);
    // seuils personnalisés : ceux ≥ max sont ignorés, le max ferme la dernière classe
    assert.deepEqual(C.breaksOf(vals, { method: 'manual', breaks: [5, 20, 200] }), [5, 20, 89]);
    assert.equal(C.classLabel({ from: 5, to: 20 }), '6 – 20');
    assert.equal(C.classLabel({ from: 1, to: 5, first: true }), '1 – 5');
    // palettes : inversion, personnalisée, continu
    const s = C.scale([0, 10], { palette: 'viridis', method: 'continuous' });
    assert.equal(s.color(0), '#440154'); assert.equal(s.color(10), '#fde725');
    const r = C.scale([0, 10], { palette: 'viridis', method: 'continuous', reverse: true });
    assert.equal(r.color(0), '#fde725');
    const c = C.scale([0, 10], { palette: 'custom', custom: ['#000000', '#ffffff'], method: 'continuous' });
    assert.equal(c.color(5), '#808080');
    // classes : la plus forte prend la couleur la plus foncée de la palette
    const b = C.scale(vals, { palette: 'reds', method: 'equal', classes: 3 });
    assert.equal(b.color(89), '#67000d');
    assert.equal(new Set(vals.map(b.color)).size, 3);
  });

  // ---------------------------------------------------------------------------
  // 1.2.0 : relations comme résultat, filtres sur tous les attributs
  // ---------------------------------------------------------------------------
  const db = OD.mockData.build();
  const byId = new Map(db.entities.map((e) => [e.id, e]));
  const REL = 'stix-core-relationship';
  const rels = db.relationships;

  await check('relations : toutes, puis par type, source et cible', async () => {
    assert.equal((await engine.run({ type: REL })).items.length, rels.length);
    const r = await engine.run({ type: REL, where: { all: [{ relationshipType: ['uses'] }, { from: { type: 'Intrusion-Set' } }, { to: { type: 'Malware' } }] } });
    const want = rels.filter((x) => x.relationship_type === 'uses' && byId.get(x.fromId)?.entity_type === 'Intrusion-Set' && byId.get(x.toId)?.entity_type === 'Malware');
    assert.equal(r.items.length, want.length);
    assert.ok(r.items.length > 5);
    const n = r.items[0];
    assert.equal(n.relationship_type, 'uses');
    assert.equal(n.from.entity_type, 'Intrusion-Set');
    assert.match(n.representative.main, / ➡️ /);
    // le filtre passe par les types (fromTypes / toTypes), sans sous-requête
    assert.ok(JSON.stringify(r.filters).includes('fromTypes') && JSON.stringify(r.filters).includes('toTypes'));
  });

  await check('relations : extrémité filtrée (sous-requête résolue en identifiants)', async () => {
    const r = await engine.run({ type: REL, where: { to: { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } } } });
    const q = db.entities.find((e) => e.name === 'QuartzLoader');
    assert.equal(r.items.length, rels.filter((x) => x.toId === q.id).length);
    assert.ok(r.items.every((n) => n.to.id === q.id));
    const both = await engine.run({ type: REL, where: { fromOrTo: { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } } } });
    assert.equal(both.items.length, rels.filter((x) => x.toId === q.id || x.fromId === q.id).length);
  });

  await check('relations : exclusion, attributs, libellé, phase de kill chain', async () => {
    const notRel = await engine.run({ type: REL, where: { relationshipType: ['related-to'], negate: true } });
    assert.equal(notRel.items.length, rels.filter((x) => x.relationship_type !== 'related-to').length);
    const conf = await engine.run({ type: REL, where: { all: [{ field: 'confidence', op: 'gte', value: 80 }, { field: 'start_time', op: 'gte', value: '2026-01-01T00:00:00.000Z' }] } });
    assert.equal(conf.items.length, rels.filter((x) => x.confidence >= 80 && x.start_time >= '2026-01-01').length);
    const kc = await engine.run({ type: REL, where: { killChainPhase: ['defense-evasion'] } });
    assert.ok(kc.items.length > 0 && kc.items.every((n) => n.killChainPhases.some((k) => k.phase_name === 'defense-evasion')));
    const lab = await engine.run({ type: REL, where: { label: ['surveillance'] } });
    assert.ok(lab.items.length > 0 && lab.items.every((n) => n.objectLabel.some((l) => l.value === 'surveillance')));
  });

  await check('relations citées dans des rapports, et rapports qui contiennent des relations', async () => {
    const inRep = await engine.run({ type: REL, where: { containedIn: { type: 'Report' } } });
    const cited = new Set(db.entities.filter((e) => e.entity_type === 'Report').flatMap((e) => e.objects || []));
    assert.equal(inRep.items.length, rels.filter((x) => cited.has(x.id)).length);
    const reps = await engine.run({ type: 'Report', where: { contains: { type: REL, where: { relationshipType: ['targets'] } } } });
    const tIds = new Set(rels.filter((x) => x.relationship_type === 'targets').map((x) => x.id));
    assert.equal(reps.items.length, db.entities.filter((e) => e.entity_type === 'Report' && (e.objects || []).some((id) => tIds.has(id))).length);
  });

  await check('attributs ajoutés en 1.1 : opinion, CISA KEV, CVSS, échéance, empreinte', async () => {
    const count = async (type, where) => (await engine.run({ type, where })).items.length;
    const of = (t) => db.entities.filter((e) => e.entity_type === t);
    assert.equal(await count('Opinion', { field: 'opinion', op: 'eq', value: 'agree' }), of('Opinion').filter((e) => e.opinion === 'agree').length);
    assert.equal(await count('Vulnerability', { field: 'x_opencti_cisa_kev', op: 'eq', value: 'true' }), of('Vulnerability').filter((e) => e.x_opencti_cisa_kev === true).length);
    assert.equal(await count('Vulnerability', { field: 'x_opencti_cvss_base_score', op: 'gte', value: 9 }), of('Vulnerability').filter((e) => e.x_opencti_cvss_base_score >= 9).length);
    assert.equal(await count('Task', { field: 'due_date', op: 'lte', value: '2026-12-31T00:00:00.000Z' }), of('Task').filter((e) => e.due_date && e.due_date <= '2026-12-31T00:00:00.000Z').length);
    const f = of('StixFile').find((e) => e.hashes && e.hashes['SHA-256']);
    assert.equal(await count('StixFile', { field: 'hashes.SHA-256', op: 'eq', value: f.hashes['SHA-256'] }), 1);
    assert.ok(await count('Attack-Pattern', { killChainPhase: ['initial-access'] }) > 0);
  });

  await check('catalogue des attributs filtrables (filterKeysSchema) et libellés OpenCTI', async () => {
    const rel = OD.fields.filterable(REL).map((f) => f.key);
    for (const k of ['start_time', 'stop_time', 'confidence', 'killChainPhases']) assert.ok(rel.includes(k), k);
    assert.equal(OD.fields.kind('x_opencti_cvss_base_score', ['Vulnerability']), 'float');
    assert.equal(OD.fields.kind('x_opencti_cisa_kev', ['Vulnerability']), 'boolean');
    assert.equal(OD.fields.vocab('opinion', ['Opinion']), 'opinion_ov');
    // la sévérité dépend du type (cas / incidents)
    assert.notEqual(OD.fields.vocab('severity', ['Case-Rfi']), OD.fields.vocab('severity', ['Incident']));
    assert.equal(OD.LABELS.label('start_time', REL), 'Début d’obs.'.replace('’', "'"));
    assert.equal(OD.LABELS.label('relationship_type'), 'Type de relation');
  });

  await check('widgets sur des relations : répartition par type, carte des pays, courbe', async () => {
    const W = OD.widgets;
    const dist = W.blank('donut');
    dist.dataSelection = [{ query: { type: REL, where: { from: { type: 'Intrusion-Set' } } } }];
    dist.params.attribute = 'relationship_type';
    const d = await W.compute(dist, { engine, time: OD.time.ALL });
    const want = new Set(rels.filter((x) => byId.get(x.fromId)?.entity_type === 'Intrusion-Set').map((x) => x.relationship_type));
    assert.deepEqual(new Set(d.groups.map((g) => g.key).filter((k) => k !== 'Autres')).size <= want.size, true);
    assert.ok(d.groups.some((g) => g.key === 'targets'));
    const map = W.blank('map');
    map.dataSelection = [{ query: { type: REL, where: { all: [{ relationshipType: ['targets'] }, { to: { type: 'Country' } }] } } }];
    const m = await W.compute(map, { engine, time: OD.time.ALL });
    const nT = rels.filter((x) => x.relationship_type === 'targets' && byId.get(x.toId)?.entity_type === 'Country').length;
    assert.equal(m.groups.reduce((s, g) => s + g.count, 0), nT);
    assert.ok(m.groups.every((g) => g.entity.entity_type === 'Country'));
    assert.equal(W.defaultDateField({ type: REL }), 'created_at');
    const line = W.blank('line');
    line.dataSelection = [{ query: { type: REL, where: { relationshipType: ['uses'] } } }];
    line.params.dateField = 'start_time';
    const l = await W.compute(line, { engine, time: OD.time.ALL });
    assert.equal(l.series[0].values.reduce((a, b) => a + b, 0), rels.filter((x) => x.relationship_type === 'uses' && x.start_time).length);
  });

  await check('fiche d’une relation : extrémités, attributs, conteneurs qui la citent', async () => {
    const cited = new Set(db.entities.filter((e) => e.entity_type === 'Report').flatMap((e) => e.objects || []));
    const r = rels.find((x) => cited.has(x.id) && (x.killChainPhases || []).length) || rels.find((x) => cited.has(x.id));
    const d = await engine.entityDetail(r.id);
    assert.equal(d.isRelation, true);
    assert.equal(d.entity.id, r.id);
    assert.equal(d.entity.from.id, r.fromId);
    assert.equal(d.entity.to.id, r.toId);
    assert.match(d.entity.representative.main, / ➡️ /);
    assert.equal(d.containerCount, db.entities.filter((e) => (e.objects || []).includes(r.id)).length);
    assert.ok(d.containerCount >= 1);
    // « Rapports qui la citent »
    const reps = await engine.run({ type: 'Report', where: { contains: { type: REL, where: { ids: [r.id] } } } });
    assert.equal(reps.items.length, db.entities.filter((e) => e.entity_type === 'Report' && (e.objects || []).includes(r.id)).length);
    // relation visée par une autre relation : la fiche les liste
    const relIds = new Set(rels.map((x) => x.id));
    const target = rels.find((x) => relIds.has(x.fromId));
    const d2 = await engine.entityDetail(target.fromId);
    assert.equal(d2.isRelation, true);
    assert.ok(d2.relationships.some((x) => x.id === target.id));
    // une entité reste une entité
    assert.equal((await engine.entityDetail(db.entities.find((e) => e.name === 'QuartzLoader').id)).isRelation, false);
  });

  await check('tableau : colonnes des relations et lien vers Données → Relations', async () => {
    const { items } = await engine.run({ type: REL, where: { relationshipType: ['uses'] } });
    assert.deepEqual(OD.table.defaultColumns(items).slice(0, 3), ['from', 'relationship_type', 'to']);
    const app = { openctiUrl: (p) => `https://octi.example${p}` };
    const links = OD.table.openctiLinks(app, items.slice(0, 3));
    assert.equal(links.length, 1);
    assert.match(links[0].url, /\/dashboard\/data\/relationships\?filters=/);
  });

  if (failures) { console.error(`\n${failures} échec(s)`); process.exit(1); }
  console.log('\nTous les tests de fonctionnalités passent.');
}
main();
