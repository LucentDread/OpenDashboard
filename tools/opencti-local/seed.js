#!/usr/bin/env node
/*
 * Charge dans une instance OpenCTI 6.7.x le jeu de données du mock
 * (js/mock-data.js) : mêmes libellés, auteurs, entités, relations, rapports,
 * marquages et favoris. Idempotent : OpenCTI fusionne sur standard_id.
 *
 *   node tools/opencti-local/seed.js [--url http://localhost:8088] [--token …]
 *
 * Par défaut, l'URL est http://localhost:8088 et le jeton celui de
 * tools/opencti-local/.env (OPENCTI_ADMIN_TOKEN).
 *
 * Ce qui ne peut pas être identique à l'instance :
 *   - les identifiants (id, standard_id) sont attribués par OpenCTI ;
 *   - created_at / updated_at valent la date du chargement (non modifiables) ;
 *   - OpenCTI supprime les valeurs hors vocabulaire : le script ajoute au
 *     préalable celles du mock (comme un admin le ferait) ;
 *   - OpenCTI ajoute ses propres données (marquages TLP:AMBER+STRICT, PAP,
 *     vocabulaires par défaut, l'organisation de la plateforme…).
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
require('../../js/mock-data.js');

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : def; };
const env = (() => {
  try {
    return Object.fromEntries(fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split('\n')
      .filter((l) => /^\w+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  } catch { return {}; }
})();
const URL_ = opt('url', process.env.OPENCTI_URL || 'http://localhost:8088').replace(/\/+$/, '');
const TOKEN = opt('token', process.env.OPENCTI_TOKEN || env.OPENCTI_ADMIN_TOKEN);
if (!TOKEN) { console.error('Jeton manquant (--token ou tools/opencti-local/.env)'); process.exit(1); }

async function gql(query, variables = {}) {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch(`${URL_}/graphql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify({ query, variables }),
    });
    const body = await res.json().catch(() => ({ errors: [{ message: `HTTP ${res.status}` }] }));
    if (!body.errors) return body.data;
    const msg = body.errors.map((e) => e.message).join(' | ');
    // Verrous d'écriture concurrents : OpenCTI demande de réessayer.
    if (attempt < 5 && /lock|Execution timeout|too many/i.test(msg)) { await new Promise((r) => setTimeout(r, 500 * (attempt + 1))); continue; }
    throw new Error(`${msg}\n  variables: ${JSON.stringify(variables).slice(0, 400)}`);
  }
}

async function pool(items, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; await fn(items[k], k); } }));
}

// Entité du mock → mutation OpenCTI et champs propres au type.
const MUTATIONS = {
  'Organization': ['organizationAdd', 'OrganizationAddInput', []],
  'Country': ['countryAdd', 'CountryAddInput', ['x_opencti_aliases']],
  'Sector': ['sectorAdd', 'SectorAddInput', []],
  'Attack-Pattern': ['attackPatternAdd', 'AttackPatternAddInput', ['x_mitre_id', 'aliases']],
  'Vulnerability': ['vulnerabilityAdd', 'VulnerabilityAddInput', ['x_opencti_cvss_base_score']],
  'Tool': ['toolAdd', 'ToolAddInput', ['tool_types', 'aliases']],
  'Malware': ['malwareAdd', 'MalwareAddInput', ['malware_types', 'is_family', 'aliases']],
  'Intrusion-Set': ['intrusionSetAdd', 'IntrusionSetAddInput', ['aliases', 'primary_motivation', 'resource_level', 'first_seen', 'last_seen', 'goals']],
  'Threat-Actor-Group': ['threatActorGroupAdd', 'ThreatActorGroupAddInput', ['threat_actor_types', 'aliases']],
  'Campaign': ['campaignAdd', 'CampaignAddInput', ['aliases', 'first_seen', 'last_seen', 'objective']],
  'Report': ['reportAdd', 'ReportAddInput', ['report_types', 'published']],
  'Grouping': ['groupingAdd', 'GroupingAddInput', ['context']],
};
// Ordre : les auteurs d'abord (createdBy), les conteneurs en dernier (objects).
const ORDER = ['Organization', 'Country', 'Sector', 'Attack-Pattern', 'Vulnerability', 'Tool', 'Malware', 'Intrusion-Set', 'Threat-Actor-Group', 'Campaign', 'Report', 'Grouping'];

async function main() {
  const about = await gql('{ about { version } }');
  console.log(`OpenCTI ${about.about.version} sur ${URL_}`);
  const data = OD.mockData.build();
  const idMap = new Map(); // id du mock → id OpenCTI

  // Marquages : ceux d'OpenCTI (TLP:CLEAR, GREEN, AMBER, RED existent par défaut).
  const mk = await gql('{ markingDefinitions(first: 100) { edges { node { id definition } } } }');
  const byDef = new Map(mk.markingDefinitions.edges.map((e) => [e.node.definition, e.node.id]));
  data.markings.forEach((m) => {
    if (!byDef.has(m.definition)) throw new Error(`Marquage ${m.definition} absent de l'instance`);
    idMap.set(m.id, byDef.get(m.definition));
  });

  // Libellés
  for (const l of data.labels) {
    const r = await gql('mutation($input: LabelAddInput!) { labelAdd(input: $input) { id value } }', { input: { value: l.value, color: l.color } });
    idMap.set(l.id, r.labelAdd.id);
  }
  console.log(`libellés : ${data.labels.length}, marquages : ${data.markings.length}`);

  // Vocabulaires : OpenCTI supprime en silence les valeurs absentes de la liste
  // (ex. primary_motivation « espionage »). On ajoute celles du mock, comme le ferait un admin.
  let vocabAdded = 0;
  for (const category of [...new Set(data.vocabularies.map((v) => v.category))]) {
    const r = await gql('query($c: VocabularyCategory) { vocabularies(category: $c, first: 500) { edges { node { name } } } }', { c: category });
    const existing = new Set(r.vocabularies.edges.map((e) => e.node.name));
    for (const v of data.vocabularies.filter((x) => x.category === category && !existing.has(x.name))) {
      await gql('mutation($input: VocabularyAddInput!) { vocabularyAdd(input: $input) { id } }', { input: { category, name: v.name } });
      vocabAdded++;
    }
  }
  console.log(`vocabulaires : ${vocabAdded} valeurs ajoutées`);

  // Entités
  const refs = (list) => (list || []).map((id) => { const v = idMap.get(id); if (!v) throw new Error(`référence inconnue ${id}`); return v; });
  for (const type of ORDER) {
    const [mutation, inputType, extra] = MUTATIONS[type];
    const list = data.entities.filter((e) => e.entity_type === type);
    await pool(list, type === 'Report' ? 4 : 8, async (e) => {
      const input = {
        name: e.name,
        description: e.description || undefined,
        created: e.created,
        modified: e.modified,
        confidence: e.confidence,
        createdBy: e.createdBy ? idMap.get(e.createdBy) : undefined,
        objectLabel: refs(e.labels),
        objectMarking: refs(e.markings),
      };
      extra.forEach((k) => { if (e[k] !== undefined && e[k] !== null) input[k] = e[k]; });
      if (e.objects) input.objects = refs(e.objects);
      const r = await gql(`mutation($input: ${inputType}!) { ${mutation}(input: $input) { id } }`, { input });
      idMap.set(e.id, r[mutation].id);
    });
    console.log(`${type} : ${list.length}`);
  }

  // Relations
  await pool(data.relationships, 8, async (rl) => {
    const r = await gql('mutation($input: StixCoreRelationshipAddInput!) { stixCoreRelationshipAdd(input: $input) { id } }', {
      input: {
        fromId: idMap.get(rl.fromId), toId: idMap.get(rl.toId), relationship_type: rl.relationship_type,
        confidence: rl.confidence, created: rl.created, modified: rl.created,
        createdBy: rl.createdBy ? idMap.get(rl.createdBy) : undefined, objectMarking: refs(rl.markings),
      },
    });
    idMap.set(rl.id, r.stixCoreRelationshipAdd.id);
  });
  console.log(`relations : ${data.relationships.length}`);

  // Favoris de l'utilisateur du jeton
  for (const id of data.bookmarks) {
    const e = data.entities.find((x) => x.id === id);
    await gql('mutation($id: ID!, $type: String!) { bookmarkAdd(id: $id, type: $type) { id } }', { id: idMap.get(id), type: e.entity_type });
  }
  console.log(`favoris : ${data.bookmarks.length}`);
  console.log('Terminé.');
}

main().catch((e) => { console.error(e.message || e); process.exit(1); });
