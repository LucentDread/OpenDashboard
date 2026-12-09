#!/usr/bin/env node
/*
 * Génère js/opencti-relations.js : table des relations autorisées entre types
 * (copie hors ligne de schemaRelationsTypesMapping), lue sur une instance OpenCTI.
 *
 * L'instance est la seule source complète : les modules d'OpenCTI (canaux,
 * événements, analyses de malware, observables…) déclarent leurs propres
 * relations en plus de database/stix.ts.
 *
 *   node tools/gen-relations.js [--url http://localhost:8088] [--token …]
 * Par défaut : instance locale de tools/opencti-local (jeton du .env).
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');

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

(async () => {
  const { about, schemaRelationsTypesMapping } = await gql('{ about { version } schemaRelationsTypesMapping { key values } }');
  const mapping = Object.fromEntries(schemaRelationsTypesMapping
    .map(({ key, values }) => [key, [...new Set(values)].sort()])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)));
  const js = `/*
 * Relations autorisées entre types d'entités dans OpenCTI ${about.version}.
 * Fichier généré par tools/gen-relations.js depuis schemaRelationsTypesMapping : ne pas éditer.
 * Clé « Source_Cible » → types de relation possibles (related-to et revoked-by
 * sont toujours autorisés et ne figurent pas ici). La source peut être une
 * relation (« targets_Country » : la relation targets est située dans un pays).
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  OD.relationsMapping = { version: '${about.version}', mapping: ${JSON.stringify(mapping, null, 0).replace(/\],"/g, '],\n"')} };
})(typeof window !== 'undefined' ? window : globalThis);
`;
  fs.writeFileSync(path.join(__dirname, '../js/opencti-relations.js'), js);
  const n = Object.values(mapping).reduce((s, v) => s + v.length, 0);
  console.log(`${Object.keys(mapping).length} paires, ${n} relations écrites dans js/opencti-relations.js`);
})().catch((e) => { console.error(e.message || e); process.exit(1); });
