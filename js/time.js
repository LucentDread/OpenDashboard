/*
 * OpenDashboard — temporalité des tableaux de bord et des widgets.
 *
 * Modèle (comme les filtres de date d'OpenCTI) :
 *   { field: 'auto' | 'created' | 'created_at' | 'published' | …,
 *     op: 'all' | 'last' | 'between' | 'gt' | 'lt' | 'on',
 *     n, unit,          // op 'last' : les n dernières unités jusqu'à maintenant
 *     from, to }        // valeurs : { mode: 'abs', date: '2026-01-01T08:00' } (heure locale)
 *                       //        ou { mode: 'rel', n: 3, unit: 'hours' } (= maintenant − 3 h)
 * field 'auto' = la date de chaque widget.
 * Les dates relatives sont résolues en dates absolues à chaque exécution :
 * la requête envoyée à OpenCTI ne contient que des dates ISO (gte / lte).
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  if (!OD.LABELS && typeof require === 'function') require('./labels.js');
  const L = (k) => OD.LABELS.label(k);

  const UNITS = { minutes: ['minute', 'minutes'], hours: ['heure', 'heures'], days: ['jour', 'jours'], weeks: ['semaine', 'semaines'], months: ['mois', 'mois'], years: ['an', 'ans'] };
  const OPS = {
    all: 'Toutes dates',
    last: 'Dans les derniers…',
    between: 'Entre deux dates',
    gt: 'Après (supérieur à)',
    lt: 'Avant (inférieur à)',
    on: 'Le (date précise)',
  };
  // Libellés des dates : js/labels.js (mêmes noms que dans OpenCTI)
  const FIELDS = Object.fromEntries(OD.LABELS.DATE_FIELDS.map((k) => [k, L(k)]));
  // Relations : début et fin d'observation (libellés OpenCTI des relations)
  FIELDS.start_time = OD.LABELS.label('start_time', 'stix-core-relationship');
  FIELDS.stop_time = OD.LABELS.label('stop_time', 'stix-core-relationship');
  const PRESETS = [[15, 'minutes'], [1, 'hours'], [24, 'hours'], [7, 'days'], [30, 'days'], [90, 'days'], [6, 'months'], [1, 'years']];
  const ALL = { field: 'auto', op: 'all' };

  function minus(now, n, unit) {
    const d = new Date(now);
    const k = Number(n) || 0;
    if (unit === 'minutes') d.setMinutes(d.getMinutes() - k);
    else if (unit === 'hours') d.setHours(d.getHours() - k);
    else if (unit === 'days') d.setDate(d.getDate() - k);
    else if (unit === 'weeks') d.setDate(d.getDate() - 7 * k);
    else if (unit === 'months') d.setMonth(d.getMonth() - k);
    else if (unit === 'years') d.setFullYear(d.getFullYear() - k);
    return d;
  }
  // Date locale « AAAA-MM-JJ » ou « AAAA-MM-JJTHH:MM » → Date
  function parseLocal(s) {
    const m = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}))?/.exec(String(s || ''));
    if (!m) return null;
    return new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4] || 0), Number(m[5] || 0));
  }
  function resolve(v, now) {
    if (!v) return null;
    if (v.mode === 'rel') return minus(now, v.n, v.unit);
    return parseLocal(v.date);
  }
  const dayStart = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
  const dayEnd = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 59, 999);
  const isDay = (v) => v && v.mode === 'abs' && /^\d{4}-\d{2}-\d{2}$/.test(v.date || '');

  /** Intervalle { start, end } (Date ou null) d'une temporalité, ou null si aucune contrainte. */
  function range(t, now = new Date()) {
    if (!t || !t.op || t.op === 'all') return null;
    let start = null, end = null;
    if (t.op === 'last') start = minus(now, t.n, t.unit);
    else if (t.op === 'gt') start = resolve(t.from, now);
    else if (t.op === 'lt') end = resolve(t.to, now);
    else if (t.op === 'between') {
      start = resolve(t.from, now); end = resolve(t.to, now);
      if (end && isDay(t.to)) end = dayEnd(end); // « au 31 mars » inclut la journée
    } else if (t.op === 'on') {
      const d = resolve(t.from, now);
      if (d) { start = dayStart(d); end = dayEnd(d); }
    }
    if (start && end && start > end) [start, end] = [end, start];
    return start || end ? { start, end } : null;
  }

  /** Période précédente de même durée (pour l'écart des widgets Nombre). */
  function previous(r, now = new Date()) {
    if (!r || !r.start) return null;
    const end = r.end || now;
    const len = end - r.start;
    return { start: new Date(r.start - len - 1), end: new Date(r.start - 1) };
  }

  const MONTHS = ['janv.', 'févr.', 'mars', 'avr.', 'mai', 'juin', 'juil.', 'août', 'sept.', 'oct.', 'nov.', 'déc.'];
  function fmtAbs(v) {
    const d = parseLocal(v.date);
    if (!d) return '?';
    const day = `${d.getDate() === 1 ? '1er' : d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
    return isDay(v) ? day : `${day} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }
  const qty = (n, unit) => `${n} ${UNITS[unit] ? UNITS[unit][Number(n) > 1 ? 1 : 0] : unit}`;
  function fmtVal(v, prep) {
    if (!v) return '?';
    if (v.mode === 'rel') return Number(v.n) ? `${prep === 'le' ? 'il y a' : `${prep} il y a`} ${qty(v.n, v.unit)}`.trim() : prep === 'le' ? 'aujourd’hui' : `${prep} maintenant`.trim();
    return `${prep ? `${prep} ` : ''}${fmtAbs(v)}`;
  }
  function lastLabel(n, unit) {
    const f = unit === 'minutes' || unit === 'heures' || unit === 'hours' || unit === 'weeks' || unit === 'semaines';
    return Number(n) === 1 ? `${f ? 'dernière' : 'dernier'} ${UNITS[unit][0]}` : `${n} ${f ? 'dernières' : 'derniers'} ${UNITS[unit][1]}`;
  }

  /** Résumé en français : « Publication · 7 derniers jours ». */
  function describe(t, { fieldLabel } = {}) {
    if (!t || !t.op || t.op === 'all') return 'Toutes dates';
    const field = t.field === 'auto' || !t.field ? (fieldLabel || 'Date du widget') : (FIELDS[t.field] || t.field);
    let what;
    if (t.op === 'last') what = lastLabel(t.n, t.unit);
    else if (t.op === 'gt') what = fmtVal(t.from, 'après');
    else if (t.op === 'lt') what = fmtVal(t.to, 'avant');
    else if (t.op === 'on') what = t.from && t.from.mode === 'rel' ? (Number(t.from.n) ? `le jour d’il y a ${qty(t.from.n, t.from.unit)}` : 'aujourd’hui') : fmtVal(t.from, 'le');
    else if (t.op === 'between') what = `${fmtVal(t.from, 'du')} ${fmtVal(t.to, 'au')}`.replace('du il y a', 'd’il y a').replace('au il y a', 'à il y a').replace('au maintenant', 'à maintenant').replace('du maintenant', 'de maintenant');
    return `${field} · ${what}`;
  }

  /** Ancien format { preset: '30d' | 'custom', start, end } → nouveau modèle. */
  function migrate(p) {
    if (!p) return { ...ALL };
    if (p.op) return p;
    if (!p.preset || p.preset === 'all') return { ...ALL };
    if (p.preset === 'custom') {
      if (p.start && p.end) return { field: 'auto', op: 'between', from: { mode: 'abs', date: p.start.slice(0, 10) }, to: { mode: 'abs', date: p.end.slice(0, 10) } };
      if (p.start) return { field: 'auto', op: 'gt', from: { mode: 'abs', date: p.start.slice(0, 10) } };
      if (p.end) return { field: 'auto', op: 'lt', to: { mode: 'abs', date: p.end.slice(0, 10) } };
      return { ...ALL };
    }
    const m = /^(\d+)([dmy])$/.exec(p.preset);
    if (!m) return { ...ALL };
    return { field: 'auto', op: 'last', n: Number(m[1]), unit: { d: 'days', m: 'months', y: 'years' }[m[2]] };
  }

  /** Temporalité effective d'un widget : la sienne, celle du tableau, ou aucune. */
  function effective(w, dashTime) {
    const t = (w.params || {}).time;
    if (t && t.mode === 'none') return null;
    if (t && t.mode === 'own') return t;
    return dashTime && dashTime.op !== 'all' ? dashTime : null;
  }

  OD.time = { UNITS, OPS, FIELDS, PRESETS, ALL, range, previous, describe, migrate, effective, resolve, parseLocal, minus };
})(typeof window !== 'undefined' ? window : globalThis);
