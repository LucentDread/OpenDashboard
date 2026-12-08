#!/usr/bin/env node
/*
 * Compare le mock et une vraie instance OpenCTI chargée avec le même jeu de
 * données (tools/opencti-local/seed.js) : mêmes requêtes, mêmes widgets,
 * mêmes résultats attendus. Les identifiants diffèrent forcément : tout est
 * comparé par nom.
 *
 *   node tests/live-compare.js [--url http://localhost:8088] [--token …] [--verbose]
 *
 * Hors de `npm test` : il faut une instance en marche.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');
const graphql = require('graphql');
require('../js/opencti-relations.js');
require('../js/mock-data.js');
require('../js/mock-server.js');
require('../js/engine.js');
require('../js/time.js');
require('../js/widgets.js');
require('../js/examples.js');
const OD = globalThis.OD;

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : def; };
const verbose = args.includes('--verbose');
const env = (() => {
  try {
    return Object.fromEntries(fs.readFileSync(path.join(__dirname, '../tools/opencti-local/.env'), 'utf8').split('\n')
      .filter((l) => /^\w+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  } catch { return {}; }
})();
const URL_ = opt('url', process.env.OPENCTI_URL || 'http://localhost:8088');
const TOKEN = opt('token', process.env.OPENCTI_TOKEN || env.OPENCTI_ADMIN_TOKEN);

// « Maintenant » figé : les périodes relatives donnent les mêmes bornes des deux côtés.
const NOW = new Date('2026-12-01T12:00:00Z');

function engines() {
  const mt = new OD.Transport();
  mt.configure({ mode: 'mock', mock: OD.createMockServer(graphql, OD.mockData.build(), { latency: null }) });
  const lt = new OD.Transport();
  lt.configure({ mode: 'live', url: URL_, token: TOKEN });
  return { mock: new OD.Engine(mt, { pageSize: 200 }), live: new OD.Engine(lt, { pageSize: 200 }) };
}

// ---------------------------------------------------------------------------
// Normalisation : on ne garde que ce qui doit être identique des deux côtés.
// ---------------------------------------------------------------------------
const nameOf = (n) => (n ? n.name || n.representative?.main || n.value || n.definition || n.id : null);
const names = (items) => items.map(nameOf).sort((a, b) => a.localeCompare(b));
const byKey = (groups) => (groups || []).map((g) => [String(g.key), g.count]).sort((a, b) => a[0].localeCompare(b[0]));

/** Attributs d'une entité tels qu'affichés par la page (sans id ni dates de la plateforme). */
function entityView(n) {
  return {
    name: nameOf(n),
    entity_type: n.entity_type,
    created: n.created,
    published: n.published,
    confidence: n.confidence,
    createdBy: n.createdBy?.name || null,
    labels: (n.objectLabel || []).map((l) => l.value).sort(),
    markings: (n.objectMarking || []).map((m) => m.definition).sort(),
    aliases: n.aliases ?? undefined,
    x_opencti_aliases: n.x_opencti_aliases ? [...n.x_opencti_aliases].sort() : undefined,
    report_types: n.report_types ?? undefined,
    malware_types: n.malware_types ?? undefined,
    tool_types: n.tool_types ?? undefined,
    threat_actor_types: n.threat_actor_types ?? undefined,
    is_family: n.is_family ?? undefined,
    primary_motivation: n.primary_motivation ?? undefined,
    resource_level: n.resource_level ?? undefined,
    first_seen: n.first_seen ?? undefined,
    last_seen: n.last_seen ?? undefined,
    x_mitre_id: n.x_mitre_id ?? undefined,
    x_opencti_cvss_base_score: n.x_opencti_cvss_base_score ?? undefined,
    context: n.context ?? undefined,
    description: n.description || null,
  };
}

function widgetView(w, d) {
  const T = OD.widgets.TYPE[w.type];
  switch (T.cat) {
    case 'number': return { count: d.count, prev: d.prev, names: names(d.items) };
    case 'list': return { names: names(d.items) };
    case 'bookmark': return { names: names(d.items) };
    case 'attribute': return { count: d.count, entity: d.entity && Object.fromEntries((w.params.attributes || []).map((k) => [k, k === 'createdBy' ? d.entity.createdBy?.name : d.entity[k]]).concat([['name', nameOf(d.entity)]])) };
    case 'timeseries': return { keys: d.keys, series: d.series };
    case 'distribution':
      if (w.type === 'horizontal-bar') {
        const rows = d.keys.map((k, i) => [k, d.series.map((s) => s.values[i])]).sort((a, b) => a[0].localeCompare(b[0]));
        return { rows };
      }
      return { total: d.total, groups: byKey(d.groups) };
    default: return null;
  }
}

// ---------------------------------------------------------------------------
// Comparaison
// ---------------------------------------------------------------------------
function diff(a, b, at = '') {
  const out = [];
  if (Array.isArray(a) && Array.isArray(b) && a.every((x) => typeof x !== 'object') && b.every((x) => typeof x !== 'object')) {
    const sa = new Set(a.map(String)), sb = new Set(b.map(String));
    const onlyM = a.filter((x) => !sb.has(String(x))), onlyL = b.filter((x) => !sa.has(String(x)));
    if (onlyM.length || onlyL.length) out.push(`${at || '.'} : mock seul ${JSON.stringify(onlyM)} · instance seule ${JSON.stringify(onlyL)}`);
    else if (JSON.stringify(a) !== JSON.stringify(b)) out.push(`${at || '.'} : même contenu, ordre différent`);
    return out;
  }
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    new Set([...Object.keys(a), ...Object.keys(b)]).forEach((k) => out.push(...diff(a[k], b[k], `${at}.${k}`)));
    return out;
  }
  const same = a === b || (typeof a === 'string' && typeof b === 'string' && !Number.isNaN(Date.parse(a)) && /^\d{4}-/.test(a) && Date.parse(a) === Date.parse(b));
  if (!same && !(a == null && b == null)) out.push(`${at || '.'} : mock ${JSON.stringify(a)} ≠ instance ${JSON.stringify(b)}`);
  return out;
}

async function main() {
  const { mock, live } = engines();
  const results = [];
  const check = async (group, label, fn, { known } = {}) => {
    try {
      const [m, l] = await Promise.all([fn(mock, 'mock'), fn(live, 'live')]);
      const d = diff(m, l);
      results.push({ group, label, ok: !d.length, known: d.length ? known : null, diffs: d });
      if (verbose && d.length) console.log(util.inspect({ mock: m, live: l }, { depth: 6, colors: true }));
    } catch (e) {
      results.push({ group, label, ok: false, error: e.message.split('\n')[0] });
    }
  };

  const about = await live.t.request('{ about { version } }');
  console.log(`Instance : ${URL_} (OpenCTI ${about.about.version})\n`);

  // 1. Données : chaque entité du mock existe sur l'instance avec les mêmes attributs.
  const TYPES = ['Report', 'Grouping', 'Intrusion-Set', 'Threat-Actor-Group', 'Campaign', 'Malware', 'Tool', 'Attack-Pattern', 'Vulnerability', 'Country', 'Sector', 'Organization'];
  for (const type of TYPES) {
    await check('Données', `${type} : entités et attributs`, async (e) => {
      const { items } = await e.run({ type });
      const views = items.map(entityView);
      // Clé : nom (+ date de publication pour les rapports, plusieurs rapports ont le même nom)
      return Object.fromEntries(views.map((v) => [`${v.name}${v.published ? ` @${v.published.slice(0, 10)}` : ''}`, v]));
    }, { known: type === 'Organization' ? 'OpenCTI crée aussi l’organisation de la plateforme' : null });
  }
  await check('Données', 'relations (type, source, cible)', async (e) => {
    const q = `query($first: Int, $after: ID) { stixCoreRelationships(first: $first, after: $after) {
      edges { node { relationship_type confidence created from { ... on StixCoreObject { representative { main } } } to { ... on StixCoreObject { representative { main } } } } }
      pageInfo { endCursor hasNextPage globalCount } } }`;
    const list = await e.fetchAll(q, 'stixCoreRelationships', {}, e.newCtx ? e.newCtx() : { requests: 0 }, 'relations');
    return list.map((r) => `${r.from?.representative?.main} -${r.relationship_type}-> ${r.to?.representative?.main} (c${r.confidence}, ${r.created?.slice(0, 10)})`).sort();
  });

  // 2. Requêtes d'exemple de l'explorateur
  for (const ex of OD.examples) {
    await check('Explorateur', ex.title, async (e) => names((await e.run(ex.query)).items));
  }

  // 3. Widgets des tableaux de bord par défaut (temporalité « toutes dates » puis 6 derniers mois)
  const periods = [
    ['toutes dates', { field: 'auto', op: 'all' }],
    ['6 derniers mois', { field: 'auto', op: 'last', n: 6, unit: 'months' }],
  ];
  for (const [pName, time] of periods) {
    for (const d of OD.defaultDashboards.items) {
      for (const w of d.widgets) {
        if (w.type === 'text') continue;
        await check(`Tableau « ${d.title} » (${pName})`, `${w.id} ${w.type} — ${w.title}`,
          async (e) => widgetView(w, await OD.widgets.compute(w, { engine: e, time, now: NOW })));
      }
    }
  }
  // Temporalité sur la date d'ajout dans la plateforme : diffère par construction (created_at = date du chargement).
  await check('Temporalité', 'Rapports ajoutés à la plateforme ces 6 derniers mois (created_at)', async (e) => {
    const w = OD.defaultDashboards.items[1].widgets.find((x) => x.id === 'p3');
    return widgetView(w, await OD.widgets.compute(w, { engine: e, time: { field: 'created_at', op: 'last', n: 6, unit: 'months' }, now: NOW }));
  }, { known: 'created_at vaut la date du chargement sur l’instance (non modifiable)' });

  // 4. Recherche
  for (const s of ['quartz', 'QuartzLoader', 'Heron', 'ransomware', 'CVE-2021']) {
    await check('Recherche', `plein texte « ${s} » : résultats`, async (e) => names((await e.search({ search: s, first: 100 })).edges.map((x) => x.node)),
      { known: 'le mock fait un « contient » sur nom/description/alias ; OpenCTI fait une recherche Elasticsearch (mots, tous les champs)' });
    await check('Recherche', `plein texte « ${s} » : facettes`, async (e) => byKey(await e.searchFacets({ search: s })),
      { known: 'même raison que les résultats' });
  }
  await check('Recherche', 'fiche QuartzLoader', async (e) => {
    const id = (await e.run({ type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } })).items[0].id;
    const d = await e.entityDetail(id);
    return {
      entity: entityView(d.entity), relCount: d.relCount, containerCount: d.containerCount,
      relationships: d.relationships.map((r) => `${nameOf(r.from)} -${r.relationship_type}-> ${nameOf(r.to)}`).sort(),
      containers: names(d.containers),
    };
  });

  // 5. Suggestions (listes dynamiques du constructeur)
  await check('Suggestions', 'libellés', async (e) => (await e.suggest('label')).map((x) => x.value).sort());
  await check('Suggestions', 'marquages', async (e) => (await e.suggest('marking')).map((x) => x.value).sort(),
    { known: 'OpenCTI a aussi TLP:AMBER+STRICT et les PAP' });
  await check('Suggestions', 'auteurs', async (e) => (await e.suggest('author')).map((x) => x.value).sort(),
    { known: 'OpenCTI crée aussi l’organisation de la plateforme et des identités système' });
  for (const cat of ['report_types_ov', 'malware_type_ov', 'attack_motivation_ov']) {
    await check('Suggestions', `vocabulaire ${cat}`, async (e) => (await e.suggest('vocabulary', { category: cat })).map((x) => `${x.value}${x.hint ? ` (${x.hint})` : ''}`).sort(),
      { known: 'le mock simplifie les vocabulaires par défaut et le décompte des usages' });
  }

  // Rapport
  let group = null;
  let fail = 0, known = 0, ok = 0;
  for (const r of results) {
    if (r.group !== group) { group = r.group; console.log(`\n## ${group}`); }
    if (r.ok) { ok++; console.log(`  ok    ${r.label}`); continue; }
    if (r.known && !r.error) known++; else fail++;
    console.log(`  ${r.error ? 'ERREUR' : r.known ? 'connu ' : 'ÉCART '} ${r.label}${r.known ? `  [${r.known}]` : ''}`);
    if (r.error) console.log(`        ${r.error}`);
    (r.diffs || []).slice(0, 8).forEach((x) => console.log(`        ${x.length > 300 ? `${x.slice(0, 300)}…` : x}`));
    if (r.diffs && r.diffs.length > 8) console.log(`        … ${r.diffs.length - 8} autres écarts`);
  }
  console.log(`\n${ok} identiques, ${known} écarts connus, ${fail} écarts ou erreurs inattendus (${results.length} vérifications)`);
  process.exit(fail ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(2); });
