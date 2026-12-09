#!/usr/bin/env node
/*
 * Génère js/opencti-filters.js : attributs filtrables de chaque type (copie hors
 * ligne de filterKeysSchema, lue sur une instance OpenCTI), avec leur nature
 * (texte, date, nombre, oui/non, vocabulaire) et leur libellé français.
 *
 * Libellés : ceux qu'affiche OpenCTI, c'est-à-dire le libellé du schéma traduit
 * par le dictionnaire fr du front (lang/front/fr.json de la même version) ; un
 * libellé sans traduction reste en anglais, comme dans OpenCTI.
 *
 *   node tools/gen-filters.js [--url http://localhost:8088] [--token …] [--fr fr.json]
 * Par défaut : instance locale de tools/opencti-local (jeton du .env), fr.json
 * téléchargé depuis le dépôt OpenCTI à la version de l'instance.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
require('../js/mock-data.js');

const args = process.argv.slice(2);
const opt = (name, def) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : def; };
const env = (() => {
  try {
    return Object.fromEntries(fs.readFileSync(path.join(__dirname, 'opencti-local/.env'), 'utf8').split('\n')
      .filter((l) => /^\w+=/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  } catch { return {}; }
})();
const URL_ = opt('url', process.env.OPENCTI_URL || 'http://localhost:8088').replace(/\/+$/, '');
const TOKEN = opt('token', process.env.OPENCTI_TOKEN || env.OPENCTI_ADMIN_TOKEN);

async function gql(query) {
  const res = await fetch(`${URL_}/graphql`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` }, body: JSON.stringify({ query }) });
  const body = await res.json();
  if (body.errors) throw new Error(body.errors.map((e) => e.message).join(' | '));
  return body.data;
}

// Types couverts : tous ceux du mock (= d'OpenCTI), les types abstraits proposés dans l'explorateur, les relations.
const ABSTRACT = ['Stix-Core-Object', 'Stix-Domain-Object', 'Stix-Cyber-Observable', 'Container', 'Identity', 'Location', 'Threat-Actor', 'stix-core-relationship'];
// Natures retenues ; les références (id) le sont seulement pour savoir quelles conditions nommées proposer.
const KINDS = new Set(['string', 'text', 'date', 'integer', 'float', 'boolean', 'vocabulary']);
const REFS = new Set(['createdBy', 'objectLabel', 'objectMarking', 'killChainPhases', 'workflow_id', 'objects']);
// Clés internes ou traitées autrement (conditions dédiées de l'explorateur)
const SKIP = /^(draft_change|opinions_metrics|creator_id$|is_inferred$|relationship_type$|fromTypes$|toTypes$|elementWithTargetTypes$|entity_type$)/;

(async () => {
  const { about, filterKeysSchema } = await gql(`{ about { version } filterKeysSchema { entity_type filters_schema { filterKey filterDefinition {
    filterKey label type elementsForFilterValuesSearch } } } }`);
  const version = about.version;
  const frPath = opt('fr', null);
  const fr = frPath ? JSON.parse(fs.readFileSync(frPath, 'utf8'))
    : await (await fetch(`https://raw.githubusercontent.com/OpenCTI-Platform/opencti/${version}/opencti-platform/opencti-front/lang/front/fr.json`)).json();
  const tr = (s) => fr[s] || s;

  const byType = Object.fromEntries(filterKeysSchema.map((x) => [x.entity_type, x.filters_schema.map((f) => f.filterDefinition)]));
  const wanted = [...OD.mockData.TYPES, ...ABSTRACT];
  const types = {};
  const labels = {};
  const typeLabels = {};
  for (const t of wanted) {
    const defs = byType[t];
    if (!defs) throw new Error(`Type absent de filterKeysSchema : ${t}`);
    const out = [];
    for (const d of defs) {
      const k = d.filterKey;
      if (SKIP.test(k)) continue;
      if (d.type === 'id' && !REFS.has(k)) continue;
      if (d.type !== 'id' && !KINDS.has(d.type)) continue;
      const kind = d.type === 'id' ? 'ref' : d.type;
      const vocab = kind === 'vocabulary' ? (d.elementsForFilterValuesSearch || [])[0] || null : null;
      out.push(vocab ? [k, kind, vocab] : [k, kind]);
      const l = tr(d.label);
      if (!(k in labels)) labels[k] = l;
      else if (labels[k] !== l) (typeLabels[t] = typeLabels[t] || {})[k] = l;
    }
    out.sort((a, b) => (a[0] < b[0] ? -1 : 1));
    types[t] = out;
  }
  const json = (o) => JSON.stringify(o);
  const js = `/*
 * Généré par tools/gen-filters.js depuis filterKeysSchema d'OpenCTI ${version} : ne pas éditer à la main.
 * types[type] = [[clé, nature, catégorie de vocabulaire ?], …] ; nature : string, text, date, integer,
 * float, boolean, vocabulary, ref (référence : auteur, libellés, marquages, phases, statut, contenu).
 * labels[clé] : libellé de l'interface française d'OpenCTI ; typeLabels[type][clé] : libellé propre à un type.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  OD.filterKeys = {
    version: ${json(version)},
    types: {
${Object.entries(types).map(([t, l]) => `      ${json(t)}: ${json(l)},`).join('\n')}
    },
    labels: ${json(Object.fromEntries(Object.entries(labels).sort()))},
    typeLabels: ${json(typeLabels)},
  };
})(typeof window !== 'undefined' ? window : globalThis);
`;
  const out = path.join(__dirname, '../js/opencti-filters.js');
  fs.writeFileSync(out, js);
  console.log(`${Object.keys(types).length} types, ${Object.keys(labels).length} attributs (OpenCTI ${version}) → ${path.relative(process.cwd(), out)}`);
})().catch((e) => { console.error(e.message || e); process.exit(1); });
