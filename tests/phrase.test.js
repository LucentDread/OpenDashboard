/*
 * Tests du générateur de phrases (français) : npm test
 */
'use strict';
const assert = require('node:assert/strict');
require('../js/phrase.js');
require('../js/examples.js');

const OD = globalThis.OD;
const P = (q) => OD.phrase.query(q);
const ex = Object.fromEntries(OD.examples.map((e) => [e.id, e.query]));
const cases = [
  ['relations : type, source, cible', P({ type: 'stix-core-relationship', where: { all: [{ relationshipType: ['uses'] }, { from: { type: 'Intrusion-Set' } },
    { to: { type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } } }] } }),
    'les relations de type « uses », qui partent de modes opératoires et qui pointent vers des malwares dont le nom est « QuartzLoader »'],
  ['relations : exclusions, extrémité, phase', P({ type: 'stix-core-relationship', where: { all: [{ relationshipType: ['related-to'], negate: true },
    { fromOrTo: { type: 'Country' }, negate: true }, { killChainPhase: ['initial-access'] }] } }),
    'les relations qui ne sont pas de type « related-to », qui n’impliquent pas de pays et associées à la phase de kill chain « initial-access »'],
  ['conteneurs qui contiennent des relations', P({ type: 'Report', where: { contains: { type: 'stix-core-relationship', where: { relationshipType: ['targets'] } } } }),
    'les rapports qui contiennent des relations de type « targets »'],
  ['contenu principal : texte, exclusion', P({ type: 'Report', where: { all: [{ field: 'content', op: 'contains', value: 'double extorsion' }, { field: 'description', op: 'not_contains', value: 'test' }] } }),
    'les rapports dont le contenu principal contient le texte « double extorsion » et dont la description ne contient pas le texte « test »'],
  ['plusieurs termes : au moins un / tous / aucun', P({ type: 'Report', where: { all: [
    { field: 'name', op: 'contains', value: ['ransomware', 'loader'] },
    { field: 'content', op: 'contains', value: ['double extorsion', 'hyperviseurs'], mode: 'and' },
    { field: 'description', op: 'not_contains', value: ['test', 'brouillon'] }] } }),
    'les rapports dont le nom contient « ransomware » ou « loader », dont le contenu principal contient le texte « double extorsion » et « hyperviseurs » et dont la description ne contient pas le texte « test » ni « brouillon »'],
  ['libellés, marquages, vocabulaire : toutes les valeurs (ET)', P({ type: 'Report', where: { all: [
    { label: ['ransomware', 'espionnage'], mode: 'and' }, { marking: ['TLP:RED', 'PAP:RED'], mode: 'and' },
    { field: 'report_types', op: 'eq', value: ['threat-report', 'internal-report'], mode: 'and' }] } }),
    'les rapports qui portent tous les libellés « ransomware » et « espionnage », qui portent tous les marquages « TLP:RED » et « PAP:RED » et dont le type de rapport comprend « threat-report » et « internal-report »'],
  ['libellé / marquage / statut / auteur : motifs', P({ type: 'Report', where: { all: [
    { label: ['apt:'], match: 'starts_with' }, { label: ['apt:', 'secteur:'], match: 'starts_with', mode: 'and' },
    { marking: ['PAP'], match: 'contains', negate: true }, { status: ['_PROGRESS'], match: 'ends_with' }, { author: ['soc'], match: 'starts_with' }] } }),
    'les rapports qui portent un libellé commençant par « apt: », qui portent un libellé commençant par « apt: » et un libellé commençant par « secteur: », qui ne portent aucun marquage contenant « PAP », dont le statut finit par « _PROGRESS » et dont le nom de l’auteur commence par « soc »'],
  ['critères : couleur, type, niveau, type d’auteur', P({ type: 'Report', where: { all: [
    { label: [], props: { color: ['#1d4ed8'] } }, { marking: [], props: { type: ['PAP'], level: { op: 'gte', value: 3 } } },
    { author: [], props: { type: ['Organization', 'Individual'] } }, { label: ['fin'], match: 'contains', props: { color: ['#1d4ed8'] }, negate: true }] } }),
    'les rapports qui portent un libellé de couleur « #1d4ed8 », qui portent un marquage de type « PAP » et de niveau supérieur ou égal à 3, dont l’auteur est une organisation ou un individu et qui ne portent aucun libellé contenant « fin » de couleur « #1d4ed8 »'],
  ['cite une relation', P({ type: 'Report', where: { citesRelation: { relationship: ['targets'], from: { type: 'Intrusion-Set' }, to: { type: 'Country', where: { field: 'name', op: 'eq', value: 'France' } } } } }),
    'les rapports qui citent une relation « targets » de modes opératoires vers des pays (dont le nom est « France »)'],
  ['statut', P({ type: 'Report', where: { status: ['NEW', 'IN_PROGRESS'] } }),
    'les rapports dont le statut est « NEW » ou « IN_PROGRESS »'],
  ['exemple MOA / QuartzLoader (parenthèses de désambiguïsation)', P(ex['moa-quartzloader']),
    'les modes opératoires qui figurent dans des rapports (dont le nom contient « QuartzLoader » ou qui contiennent des entités dont le nom est « QuartzLoader » ou dont un alias est « QuartzLoader ») et qui sont liés à des entités dont le nom est « QuartzLoader » ou dont un alias est « QuartzLoader »'],
  ['date + verbe de relation', P({ type: 'Report', where: { all: [
    { field: 'published', op: 'gte', value: '2026-01-01T00:00:00.000Z' },
    { contains: { type: 'Intrusion-Set', where: { relatedTo: { type: 'Sector', where: { field: 'name', op: 'eq', value: ['Énergie', 'Transport'] } }, relationship: ['targets'], direction: 'out' } } },
  ] } }),
  'les rapports publiés à partir du 1er janvier 2026 et qui contiennent des modes opératoires qui ciblent des secteurs dont le nom est « Énergie » ou « Transport »'],
  ['participe après « et »', P({ type: 'Report', where: { all: [{ label: ['a'] }, { field: 'published', op: 'lt', value: '2025-03-03T00:00:00Z' }] } }),
    'les rapports qui portent le libellé « a » et qui sont publiés avant le 3 mars 2025'],
  ['passif accordé au féminin', P(ex['ttp-tlp-red']),
    'les techniques qui sont utilisées par des modes opératoires qui figurent dans des rapports dont le marquage est « TLP:RED »'],
  ['négations', P({ type: 'Attack-Pattern', where: { all: [
    { field: 'name', op: 'not_eq', value: ['A', 'B'] }, { relatedTo: { type: 'Tool' }, relationship: ['uses'], direction: 'out', negate: true },
    { field: 'confidence', op: 'gte', value: 50 }, { field: 'description', op: 'nil' }] } }),
  'les techniques dont le nom n’est ni « A » ni « B », qui n’utilisent pas d’outils, dont le niveau de confiance est supérieur ou égal à 50 et dont la description n’est pas renseignée'],
  ['groupe OU contenant un ET', P({ type: 'Campaign', where: { any: [
    { relatedTo: { type: 'Intrusion-Set' }, relationship: ['attributed-to'], direction: 'out' },
    { all: [{ field: 'created', op: 'lt', value: '2025-03-03T00:00:00Z' }, { author: ['A', 'B'] }] }] } }),
  'les campagnes qui sont attribuées à des modes opératoires ou (créées avant le 3 mars 2025 et dont l’auteur est « A » ou « B »)'],
  ['pronominal nié', P({ type: 'Intrusion-Set', where: { relatedTo: { type: 'Campaign' }, relationship: ['attributed-to'], direction: 'in', negate: true } }),
    'les modes opératoires qui ne se voient pas attribuer de campagnes'],
  ['préposition « de »', P({ type: 'Malware', where: { relatedTo: { type: 'Tool' }, relationship: ['part-of'], direction: 'out' } }),
    'les malwares qui font partie d’outils'],
  ['absent de tout conteneur', P(ex['moa-not-in-reports']),
    'les modes opératoires qui utilisent des entités (dont le nom est « QuartzLoader » ou dont un alias est « QuartzLoader ») et qui ne figurent dans aucun rapport'],
  ['relation sans type, peu importe le sens', P({ type: 'Malware', where: { relatedTo: { type: 'Campaign' } } }), 'les malwares qui sont liés à des campagnes'],
  ['relation typée, peu importe le sens', P({ type: 'Malware', where: { relatedTo: { type: 'Campaign' }, relationship: ['uses'] } }),
    'les malwares qui sont liés par une relation « uses » (dans un sens ou l’autre) à des campagnes'],
];

let failures = 0;
for (const [label, got, expected] of cases) {
  try { assert.equal(got, expected); console.log(`ok   phrase : ${label}`); }
  catch { failures++; console.error(`FAIL phrase : ${label}\n     attendu : ${expected}\n     obtenu  : ${got}`); }
}
// Toutes les relations de la table ont-elles une tournure ? (information, pas un échec)
require('../js/opencti-relations.js');
const allRels = new Set(Object.values(OD.relationsMapping.mapping).flat());
const missing = [...allRels].filter((r) => !OD.phrase.RELATIONS[r]);
console.log(`info relations sans tournure dédiée (formulation générique) : ${missing.length ? missing.join(', ') : 'aucune'}`);
if (failures) { console.error(`\n${failures} échec(s) phrase`); process.exit(1); }
