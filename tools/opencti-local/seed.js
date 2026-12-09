#!/usr/bin/env node
/*
 * Charge dans une instance OpenCTI 6.7.x le jeu de données du mock
 * (js/mock-data.js) : libellés, phases de kill chain, vocabulaires, entités et
 * observables de tous les types, relations (y compris celles dont une
 * extrémité est une relation), conteneurs et favoris.
 * Idempotent : OpenCTI fusionne sur standard_id.
 *
 *   node tools/opencti-local/seed.js [--url http://localhost:8088] [--token …]
 *
 * Par défaut, l'URL est http://localhost:8088 et le jeton celui de
 * tools/opencti-local/.env (OPENCTI_ADMIN_TOKEN).
 *
 * Les champs envoyés sont ceux de l'entrée de création de chaque type
 * (XxxAddInput), lus sur l'instance : tout attribut du mock qui y figure
 * est transmis. Les autres attributs du type (ceux que l'entrée de création
 * ignore) sont posés juste après, par fieldPatch.
 *
 * Ce qui ne peut pas être identique à l'instance :
 *   - les identifiants (id, standard_id) sont attribués par OpenCTI ;
 *   - created_at / updated_at et la date de modification (modified) valent la
 *     date du chargement : OpenCTI les fixe lui-même ;
 *   - OpenCTI supprime les valeurs hors vocabulaire : le script ajoute au
 *     préalable celles du mock (comme un admin le ferait) ;
 *   - OpenCTI ajoute ses propres données (marquages TLP:AMBER+STRICT, PAP,
 *     vocabulaires par défaut, l'organisation de la plateforme…) ;
 *   - les statuts de workflow ne sont pas repris (configuration de la plateforme).
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
require('../../js/opencti-relations.js');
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
    throw new Error(`${msg}\n  variables: ${JSON.stringify(variables).slice(0, 600)}`);
  }
}

async function pool(items, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; await fn(items[k], k); } }));
}

const SCO = new Set(OD.mockData.TYPES.filter((t) => OD.mockData.parentsOf(t).includes('Stix-Cyber-Observable')));
const CONTAINER = (t) => OD.mockData.parentsOf(t).includes('Container');
const gqlName = (t) => t.replace(/-/g, '');
const lcFirst = (s) => s[0].toLowerCase() + s.slice(1);

// Champs d'une entrée de création, lus sur l'instance (une fois par type).
const inputs = new Map();
async function inputFields(name) {
  if (!inputs.has(name)) {
    const d = await gql('query($n: String!) { __type(name: $n) { inputFields { name } } }', { n: name });
    if (!d.__type) throw new Error(`Entrée ${name} absente de l'instance`);
    inputs.set(name, new Set(d.__type.inputFields.map((f) => f.name)));
  }
  return inputs.get(name);
}

// Identifiants du mock → identifiants OpenCTI
const idMap = new Map();
const ref = (id) => { const v = idMap.get(id); if (!v) throw new Error(`référence inconnue ${id}`); return v; };
const refs = (list) => (list || []).map(ref);
// Champs qui ne se copient pas tels quels
const SPECIAL = {
  createdBy: (o) => (o.createdBy ? ref(o.createdBy) : undefined),
  objectMarking: (o) => refs(o.markings),
  objectLabel: (o) => refs(o.labels),
  objects: (o) => (o.objects ? refs(o.objects) : undefined),
  killChainPhases: (o) => (o.killChainPhases && o.killChainPhases.length ? refs(o.killChainPhases) : undefined),
  dataSource: (o) => (o.dataSource ? ref(o.dataSource) : undefined),
  hashes: (o) => (o.hashes ? Object.entries(o.hashes).map(([algorithm, hash]) => ({ algorithm, hash })) : undefined),
  fromId: (o) => ref(o.fromId),
  toId: (o) => ref(o.toId),
};
const NEVER = new Set(['stix_id', 'x_opencti_stix_ids', 'update', 'file', 'files', 'fileMarkings', 'clientMutationId', 'upsertOperations', 'externalReferences', 'objectOrganization', 'x_opencti_workflow_id']);

/** Entrée de création : chaque champ de l'entrée OpenCTI renseigné dans le mock. */
function inputOf(o, fields) {
  const input = {};
  for (const f of fields) {
    if (NEVER.has(f)) continue;
    const v = SPECIAL[f] ? SPECIAL[f](o) : o[f];
    if (v !== undefined && v !== null && !(Array.isArray(v) && !v.length && f !== 'objectMarking')) input[f] = v;
  }
  return input;
}

// Champs scalaires du type sur l'instance (une fois par type), pour compléter après création
// ce que l'entrée de création ne prend pas.
const scalars = new Map();
const unwrap = (t) => { while (t.ofType) t = t.ofType; return t; };
async function scalarFields(name) {
  if (!scalars.has(name)) {
    const d = await gql('query($n: String!) { __type(name: $n) { fields { name type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } }', { n: name });
    scalars.set(name, new Set(d.__type.fields.filter((f) => ['SCALAR', 'ENUM'].includes(unwrap(f.type).kind)).map((f) => f.name)));
  }
  return scalars.get(name);
}
// Calculés par OpenCTI ou propres à la plateforme : jamais modifiés après coup
const COMPUTED = new Set(['id', 'standard_id', 'entity_type', 'parent_types', 'created_at', 'updated_at', 'modified', 'created', 'name',
  'observable_value', 'representative', 'identity_class', 'x_opencti_stix_ids', 'spec_version', 'is_inferred', 'x_opencti_score', 'x_opencti_description']);

async function patchRest(e, id) {
  const T = gqlName(e.entity_type);
  const add = await inputFields(`${T}AddInput`);
  const rest = [...(await scalarFields(T))].filter((f) => !COMPUTED.has(f) && !add.has(f) && e[f] !== undefined && e[f] !== null
    && !(Array.isArray(e[f]) && !e[f].length));
  if (!rest.length) return 0;
  const input = rest.map((key) => ({ key, value: [].concat(e[key]) }));
  if (SCO.has(e.entity_type)) {
    await gql('mutation($id: ID!, $input: [EditInput]!) { stixCyberObservableEdit(id: $id) { fieldPatch(input: $input) { id } } }', { id, input });
  } else {
    await gql('mutation($id: ID!, $input: [EditInput]!) { stixDomainObjectEdit(id: $id) { fieldPatch(input: $input) { id } } }', { id, input });
  }
  return rest.length;
}

async function createEntity(e) {
  const T = gqlName(e.entity_type);
  if (SCO.has(e.entity_type)) {
    const fields = await inputFields(`${T}AddInput`);
    const r = await gql(`mutation($type: String!, $score: Int, $desc: String, $createdBy: String, $markings: [String], $labels: [String], $input: ${T}AddInput) {
      stixCyberObservableAdd(type: $type, x_opencti_score: $score, x_opencti_description: $desc, createdBy: $createdBy,
        objectMarking: $markings, objectLabel: $labels, ${T}: $input) { id } }`, {
      type: e.entity_type, score: e.x_opencti_score, desc: e.x_opencti_description, createdBy: e.createdBy ? ref(e.createdBy) : null,
      markings: refs(e.markings), labels: refs(e.labels), input: inputOf(e, fields),
    });
    return r.stixCyberObservableAdd.id;
  }
  const mutation = `${lcFirst(T)}Add`;
  const fields = await inputFields(`${T}AddInput`);
  const r = await gql(`mutation($input: ${T}AddInput!) { ${mutation}(input: $input) { id } }`, { input: inputOf(e, fields) });
  return r[mutation].id;
}

async function main() {
  const about = await gql('{ about { version } }');
  console.log(`OpenCTI ${about.about.version} sur ${URL_}`);
  const data = OD.mockData.build();

  // Marquages : ceux d'OpenCTI (TLP et PAP existent par défaut).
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

  // Phases de kill chain
  for (const k of data.killChainPhases) {
    const r = await gql('mutation($input: KillChainPhaseAddInput!) { killChainPhaseAdd(input: $input) { id } }',
      { input: { kill_chain_name: k.kill_chain_name, phase_name: k.phase_name, x_opencti_order: k.x_opencti_order } });
    idMap.set(k.id, r.killChainPhaseAdd.id);
  }
  console.log(`phases de kill chain : ${data.killChainPhases.length}`);

  // Vocabulaires : OpenCTI supprime en silence les valeurs absentes de la liste.
  // On ajoute celles du mock, comme le ferait un admin.
  let vocabAdded = 0;
  for (const category of [...new Set(data.vocabularies.map((v) => v.category))]) {
    const r = await gql('query($c: VocabularyCategory) { vocabularies(category: $c, first: 500) { edges { node { name } } } }', { c: category });
    const existing = new Set(r.vocabularies.edges.map((e) => e.node.name.trim()));
    for (const v of data.vocabularies.filter((x) => x.category === category && !existing.has(x.name.trim()))) {
      await gql('mutation($input: VocabularyAddInput!) { vocabularyAdd(input: $input) { id } }', { input: { category, name: v.name } });
      vocabAdded++;
    }
  }
  console.log(`vocabulaires : ${vocabAdded} valeurs ajoutées`);

  // Entités et observables (hors conteneurs) : auteurs d'abord, sources de données avant leurs composants.
  const rank = (e) => (data.entities.some((x) => x.createdBy === e.id) ? 0 : e.entity_type === 'Data-Component' ? 2 : 1);
  let patched = 0;
  const plain = data.entities.filter((e) => !CONTAINER(e.entity_type)).sort((a, b) => rank(a) - rank(b));
  for (const level of [0, 1, 2]) {
    await pool(plain.filter((e) => rank(e) === level), 8, async (e) => { const id = await createEntity(e); idMap.set(e.id, id); patched += await patchRest(e, id); });
  }
  const count = (list) => Object.entries(list.reduce((m, e) => ({ ...m, [e.entity_type]: (m[e.entity_type] || 0) + 1 }), {})).map(([t, n]) => `${t} ${n}`).join(', ');
  console.log(`entités et observables : ${plain.length} (${count(plain)})`);

  // Relations et conteneurs, par vagues : une relation dès que ses deux extrémités existent,
  // un conteneur dès que tout son contenu (objets et relations) existe.
  const relFields = await inputFields('StixCoreRelationshipAddInput');
  let rels = data.relationships.slice();
  let conts = data.entities.filter((e) => CONTAINER(e.entity_type));
  const ready = (ids) => ids.every((id) => idMap.has(id));
  let nRels = 0, nConts = 0;
  while (rels.length || conts.length) {
    const r1 = rels.filter((r) => ready([r.fromId, r.toId]));
    await pool(r1, 8, async (rl) => {
      const r = await gql('mutation($input: StixCoreRelationshipAddInput!) { stixCoreRelationshipAdd(input: $input) { id } }', { input: inputOf(rl, relFields) });
      idMap.set(rl.id, r.stixCoreRelationshipAdd.id);
    });
    rels = rels.filter((r) => !r1.includes(r));
    const c1 = conts.filter((c) => ready([...(c.objects || []), ...(c.createdBy ? [c.createdBy] : [])]));
    await pool(c1, 4, async (c) => { const id = await createEntity(c); idMap.set(c.id, id); patched += await patchRest(c, id); });
    conts = conts.filter((c) => !c1.includes(c));
    nRels += r1.length; nConts += c1.length;
    if (!r1.length && !c1.length) throw new Error(`dépendances impossibles : ${rels.length} relations, ${conts.length} conteneurs`);
  }
  console.log(`relations : ${nRels}, conteneurs : ${nConts}`);
  console.log(`attributs complétés après création (absents des entrées de création) : ${patched}`);

  // Favoris de l'utilisateur du jeton
  for (const id of data.bookmarks) {
    const e = data.entities.find((x) => x.id === id);
    await gql('mutation($id: ID!, $type: String!) { bookmarkAdd(id: $id, type: $type) { id } }', { id: ref(id), type: e.entity_type });
  }
  console.log(`favoris : ${data.bookmarks.length}`);
  console.log('Terminé.');
}

main().catch((e) => { console.error(e.message || e); process.exit(1); });
