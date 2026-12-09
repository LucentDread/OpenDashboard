#!/usr/bin/env node
/*
 * Génère, dans js/mock-server.js, les types d'entités du schéma du mock à partir
 * du schéma GraphQL d'OpenCTI (mêmes champs, mêmes types, même nullabilité) :
 * une requête valide sur le mock l'est aussi sur OpenCTI, et inversement pour
 * les champs simples (scalaires, phases de kill chain, empreintes).
 *
 * Outil de développement uniquement (nécessite l'accès à GitHub, ou --sdl) :
 *   node tools/gen-mock-schema.js [6.7.7] [--sdl dossier/des/fichiers.graphql]
 *
 * Le bloc remplacé est délimité par « <types générés> » et « </types générés> ».
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const g = require('graphql');

const args = process.argv.slice(2);
const TAG = args.find((a) => /^\d+\.\d+\.\d+$/.test(a)) || '6.7.7';
const sdlDir = args.includes('--sdl') ? args[args.indexOf('--sdl') + 1] : null;

// Types d'entités du mock (noms OpenCTI) → type GraphQL : on retire les tirets.
const TYPES = {
  sdo: ['Attack-Pattern', 'Campaign', 'Channel', 'Course-Of-Action', 'Data-Component', 'Data-Source', 'Event', 'Incident', 'Indicator',
    'Infrastructure', 'Intrusion-Set', 'Language', 'Malware', 'Malware-Analysis', 'Narrative', 'Threat-Actor-Group',
    'Threat-Actor-Individual', 'Tool', 'Vulnerability'],
  container: ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'],
  identity: ['Individual', 'Organization', 'Sector', 'System', 'SecurityPlatform'],
  location: ['Administrative-Area', 'City', 'Country', 'Position', 'Region'],
  sco: ['Artifact', 'Autonomous-System', 'Bank-Account', 'Credential', 'Cryptocurrency-Wallet', 'Cryptographic-Key', 'Directory',
    'Domain-Name', 'Email-Addr', 'Email-Message', 'Email-Mime-Part-Type', 'Hostname', 'IPv4-Addr', 'IPv6-Addr', 'Mac-Addr',
    'Media-Content', 'Mutex', 'Network-Traffic', 'Payment-Card', 'Persona', 'Phone-Number', 'Process', 'Software', 'StixFile', 'Text',
    'Tracking-Number', 'Url', 'User-Account', 'User-Agent', 'Windows-Registry-Key', 'Windows-Registry-Value-Type', 'X509-Certificate'],
};
// Champs déjà déclarés par les fragments communs du mock (COMMON, SDO, SCO dans mock-server.js).
const COMMON = ['id', 'standard_id', 'entity_type', 'parent_types', 'representative', 'is_inferred', 'created_at', 'updated_at',
  'createdBy', 'objectMarking', 'objectLabel', 'containers', 'stixCoreRelationships'];
const BASE = {
  sdo: new Set([...COMMON, 'confidence', 'created', 'modified', 'status']),
  sco: new Set([...COMMON, 'observable_value', 'x_opencti_score', 'x_opencti_description']),
};
// Champs repris : scalaires, listes de scalaires, phases de kill chain et empreintes.
const KEEP = new Set(['String', 'Int', 'Float', 'Boolean', 'DateTime', 'KillChainPhase', 'Hash', 'DataSource']);
const SKIP = new Set(['x_opencti_stix_ids', 'spec_version', 'lang', 'revoked', 'x_opencti_graph_data', 'toStix', 'workflowEnabled',
  'currentUserAccessRight', 'authorized_members_activation_date', 'numberOfConnectedElement', 'deleteWithElementsCount', 'isUser']);

async function loadSdl() {
  if (sdlDir) return fs.readdirSync(sdlDir).filter((f) => f.endsWith('.graphql')).map((f) => [f, fs.readFileSync(path.join(sdlDir, f), 'utf8')]);
  const tree = await (await fetch(`https://api.github.com/repos/OpenCTI-Platform/opencti/git/trees/${TAG}?recursive=1`)).json();
  const files = tree.tree.map((x) => x.path).filter((p) => p.startsWith('opencti-platform/opencti-graphql/') && p.endsWith('.graphql') && !p.includes('/tests/'));
  const out = [];
  for (const f of files) {
    const res = await fetch(`https://raw.githubusercontent.com/OpenCTI-Platform/opencti/${TAG}/${f}`);
    if (res.ok) out.push([f, await res.text()]);
  }
  return out;
}

function buildSchema(files) {
  // Les modules redéclarent Query / Mutation / Subscription : on en fait des extensions.
  const sdl = files.map(([f, t]) => (f.includes('config/schema') || f.includes('config_schema') ? t : t.replace(/^type (Query|Mutation|Subscription)\b/gm, 'extend type $1'))).join('\n');
  const doc = g.parse(sdl);
  const used = new Set(); g.visit(doc, { Directive(n) { used.add(n.name.value); } });
  const declared = new Set(doc.definitions.filter((d) => d.kind === 'DirectiveDefinition').map((d) => d.name.value));
  const directives = [...used].filter((d) => !declared.has(d) && !['deprecated', 'specifiedBy', 'include', 'skip', 'oneOf'].includes(d))
    .map((d) => `directive @${d}(for: [Any], and: Boolean, minLength: Int, format: String, maxLength: Int, pattern: String) repeatable on FIELD_DEFINITION | OBJECT | INPUT_FIELD_DEFINITION | ARGUMENT_DEFINITION | ENUM_VALUE | INTERFACE | SCALAR | ENUM | UNION | INPUT_OBJECT`);
  const known = new Set(doc.definitions.filter((d) => d.name).map((d) => d.name.value).concat(['String', 'Int', 'Float', 'Boolean', 'ID']));
  const refs = new Set(); g.visit(doc, { NamedType(n) { refs.add(n.name.value); } });
  const stubs = [...refs].filter((r) => !known.has(r)).map((r) => `scalar ${r}`);
  const full = g.parse([sdl, ...directives, ...stubs].join('\n'));
  const base = g.buildASTSchema({ kind: 'Document', definitions: full.definitions.filter((d) => !d.kind.endsWith('Extension')) }, { assumeValidSDL: true });
  return g.extendSchema(base, { kind: 'Document', definitions: full.definitions.filter((d) => d.kind.endsWith('Extension')) }, { assumeValidSDL: true });
}

async function main() {
  const schema = buildSchema(await loadSdl());
  const lines = [];
  const names = [];
  for (const [kind, list] of Object.entries(TYPES)) {
    for (const t of list) {
      const name = t.replace(/-/g, '');
      const T = schema.getType(name);
      if (!T) throw new Error(`type ${name} absent du schéma OpenCTI ${TAG}`);
      const ifaces = new Set(T.getInterfaces().map((i) => i.name));
      const impl = ['StixCoreObject', kind === 'sco' ? 'StixCyberObservable' : 'StixDomainObject',
        ...['Container', 'Case', 'Identity', 'Location', 'ThreatActor', 'HashedObservable'].filter((i) => ifaces.has(i))];
      const fields = Object.values(T.getFields())
        .filter((f) => !f.args.length && !BASE[kind === 'sco' ? 'sco' : 'sdo'].has(f.name) && !SKIP.has(f.name) && KEEP.has(g.getNamedType(f.type).name))
        .map((f) => `${f.name}: ${f.type}`);
      const head = kind === 'sco' ? '${SCO}' : '${SDO}';
      const tail = kind === 'container' ? ' ${OBJECTS_FIELD}' : '';
      lines.push(`    type ${name} implements ${impl.join(' & ')} { ${head} ${fields.join(' ')}${tail} }`);
      names.push([t, name]);
    }
  }
  const block = [
    `    # <types générés> par tools/gen-mock-schema.js depuis le schéma OpenCTI ${TAG} : ne pas éditer à la main.`,
    ...lines,
    `    union StixObjectOrStixRelationship = MarkingDefinition | Label | ${names.map(([, n]) => n).join(' | ')} | StixCoreRelationship`,
    `    union StixObjectOrStixRelationshipOrCreator = MarkingDefinition | Label | ${names.map(([, n]) => n).join(' | ')} | StixCoreRelationship`,
    '    # </types générés>',
  ].join('\n');
  const file = path.join(__dirname, '../js/mock-server.js');
  const src = fs.readFileSync(file, 'utf8');
  const re = /    # <types générés>[\s\S]*?# <\/types générés>/;
  if (!re.test(src)) throw new Error('marqueurs « <types générés> » absents de js/mock-server.js');
  fs.writeFileSync(file, src.replace(re, block));
  const typeNames = `  const TYPE_NAMES = {\n${names.map(([t, n]) => `    '${t}': '${n}',`).join('\n')}\n  };`;
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/  const TYPE_NAMES = \{[\s\S]*?\n  \};/, typeNames));
  console.log(`${names.length} types écrits dans js/mock-server.js`);
}

main().catch((e) => { console.error(e.message || e); process.exit(1); });
