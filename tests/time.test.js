/* Tests de la temporalité (js/time.js) : npm test */
'use strict';
const assert = require('node:assert/strict');
require('../js/time.js');
const T = globalThis.OD.time;
const now = new Date(2026, 11, 7, 15, 30); // 7 déc. 2026 15:30, heure locale
let failures = 0;
const check = (label, fn) => { try { fn(); console.log(`ok   ${label}`); } catch (e) { failures++; console.error(`FAIL ${label}\n     ${e.message}`); } };
const iso = (d) => (d ? `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : null);
const R = (t) => { const r = T.range(t, now); return r && [iso(r.start), iso(r.end)]; };

check('toutes dates', () => assert.equal(R({ op: 'all' }), null));
check('derniers : minutes, heures, jours, mois, années', () => {
  assert.deepEqual(R({ op: 'last', n: 15, unit: 'minutes' }), ['2026-12-07 15:15', null]);
  assert.deepEqual(R({ op: 'last', n: 3, unit: 'hours' }), ['2026-12-07 12:30', null]);
  assert.deepEqual(R({ op: 'last', n: 7, unit: 'days' }), ['2026-11-30 15:30', null]);
  assert.deepEqual(R({ op: 'last', n: 2, unit: 'weeks' }), ['2026-11-23 15:30', null]);
  assert.deepEqual(R({ op: 'last', n: 6, unit: 'months' }), ['2026-06-07 15:30', null]);
  assert.deepEqual(R({ op: 'last', n: 1, unit: 'years' }), ['2025-12-07 15:30', null]);
});
check('après / avant : date précise ou relative', () => {
  assert.deepEqual(R({ op: 'gt', from: { mode: 'abs', date: '2026-01-01' } }), ['2026-01-01 00:00', null]);
  assert.deepEqual(R({ op: 'gt', from: { mode: 'abs', date: '2026-01-01T08:45' } }), ['2026-01-01 08:45', null]);
  assert.deepEqual(R({ op: 'lt', to: { mode: 'rel', n: 2, unit: 'hours' } }), [null, '2026-12-07 13:30']);
});
check('intervalle : journée de fin incluse, bornes relatives, ordre corrigé', () => {
  assert.deepEqual(R({ op: 'between', from: { mode: 'abs', date: '2026-01-01' }, to: { mode: 'abs', date: '2026-03-31' } }), ['2026-01-01 00:00', '2026-03-31 23:59']);
  assert.deepEqual(R({ op: 'between', from: { mode: 'rel', n: 1, unit: 'months' }, to: { mode: 'rel', n: 0, unit: 'days' } }), ['2026-11-07 15:30', '2026-12-07 15:30']);
  assert.deepEqual(R({ op: 'between', from: { mode: 'rel', n: 0, unit: 'days' }, to: { mode: 'rel', n: 1, unit: 'days' } }), ['2026-12-06 15:30', '2026-12-07 15:30']);
});
check('date précise : toute la journée', () => {
  assert.deepEqual(R({ op: 'on', from: { mode: 'abs', date: '2026-03-12' } }), ['2026-03-12 00:00', '2026-03-12 23:59']);
  assert.deepEqual(R({ op: 'on', from: { mode: 'rel', n: 1, unit: 'days' } }), ['2026-12-06 00:00', '2026-12-06 23:59']);
});
check('période précédente', () => {
  const r = T.range({ op: 'last', n: 7, unit: 'days' }, now);
  const p = T.previous(r, now);
  assert.ok(p.end < r.start && Math.abs((p.end - p.start) - (now - r.start)) < 5);
});
check('résumés en français', () => {
  assert.equal(T.describe({ field: 'published', op: 'last', n: 7, unit: 'days' }), 'Date de publication · 7 derniers jours');
  assert.equal(T.describe({ field: 'created_at', op: 'last', n: 24, unit: 'hours' }), 'Date de création de la plate-forme · 24 dernières heures');
  assert.equal(T.describe({ field: 'created', op: 'last', n: 1, unit: 'months' }), 'Date de création originale · dernier mois');
  assert.equal(T.describe({ field: 'auto', op: 'gt', from: { mode: 'abs', date: '2026-01-01' } }, { fieldLabel: 'Date' }), 'Date · après 1er janv. 2026');
  assert.equal(T.describe({ field: 'created', op: 'lt', to: { mode: 'rel', n: 3, unit: 'months' } }), 'Date de création originale · avant il y a 3 mois');
  assert.equal(T.describe({ field: 'created', op: 'between', from: { mode: 'rel', n: 2, unit: 'hours' }, to: { mode: 'rel', n: 0, unit: 'days' } }), 'Date de création originale · d’il y a 2 heures à maintenant');
  assert.equal(T.describe({ field: 'created', op: 'on', from: { mode: 'abs', date: '2026-03-12' } }), 'Date de création originale · le 12 mars 2026');
});
check('migration des anciennes périodes', () => {
  assert.deepEqual(T.migrate({ preset: '30d' }), { field: 'auto', op: 'last', n: 30, unit: 'days' });
  assert.deepEqual(T.migrate({ preset: '1y' }), { field: 'auto', op: 'last', n: 1, unit: 'years' });
  assert.equal(T.migrate({ preset: 'custom', start: '2026-01-01', end: '2026-02-01' }).op, 'between');
  assert.equal(T.migrate(null).op, 'all');
});
check('temporalité effective d’un widget', () => {
  const dash = { field: 'auto', op: 'last', n: 7, unit: 'days' };
  assert.equal(T.effective({ params: {} }, dash), dash);
  assert.equal(T.effective({ params: { time: { mode: 'none' } } }, dash), null);
  assert.equal(T.effective({ params: { time: { mode: 'own', op: 'gt' } } }, dash).op, 'gt');
  assert.equal(T.effective({ params: {} }, { op: 'all' }), null);
});
if (failures) { console.error(`\n${failures} échec(s)`); process.exit(1); }
console.log('\nTous les tests de temporalité passent.');
