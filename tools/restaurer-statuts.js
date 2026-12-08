#!/usr/bin/env node
/*
 * Remet aux rapports le statut qu'ils avaient avant les changements de statut faits
 * dans une fenêtre de temps (par défaut : aujourd'hui, depuis minuit heure locale).
 *
 * Par défaut le script N'ÉCRIT RIEN : il affiche ce qu'il ferait. Ajouter --appliquer pour écrire.
 *
 *   OPENCTI_TOKEN=xxxx node tools/restaurer-statuts.js --url http://localhost:80
 *   OPENCTI_TOKEN=xxxx node tools/restaurer-statuts.js --url http://localhost:80 --depuis 14:05 --jusqua 14:30
 *   OPENCTI_TOKEN=xxxx node tools/restaurer-statuts.js --url http://localhost:80 --depuis 14:05 --appliquer
 *
 * Options :
 *   --url <url>          adresse d'OpenCTI (ou variable OPENCTI_URL)
 *   --depuis <h>         début de la fenêtre : HH:MM (aujourd'hui) ou date ISO. Défaut : minuit.
 *   --jusqua <h>         fin de la fenêtre (même format). Défaut : maintenant.
 *   --utilisateur <nom>  ne retenir que les changements faits par cet utilisateur (nom affiché dans OpenCTI)
 *   --forcer             restaurer même si le statut a encore changé après la fenêtre
 *   --statut-initial <NOM>  statut à remettre quand l'historique n'a aucun changement de statut
 *                        avant la fenêtre (statut posé à la création, qui n'est pas historisé).
 *                        Ex. --statut-initial NEW. Sans cette option, ces rapports sont ignorés.
 *   --appliquer          écrire les statuts (sinon : simulation)
 *   --journal <fichier>  CSV de ce qui est fait (défaut : restaurer-statuts-<date>.csv)
 *
 * Comment l'ancien statut est retrouvé :
 *   L'historique d'OpenCTI 6.7 n'enregistre que le NOUVEAU statut, dans un message
 *   « replaces `NOM` in `Workflow status` ». Pour chaque rapport modifié dans la fenêtre, le
 *   script lit son historique, prend le premier changement de statut de la fenêtre, puis le
 *   changement de statut juste avant : son nouveau statut est l'ancien statut à restaurer.
 *   Si aucun changement antérieur n'existe (statut posé à la création, ou jamais changé
 *   avant), l'ancien statut est inconnu : le rapport est listé et laissé tel quel, sauf avec
 *   --statut-initial.
 *
 * Le jeton est lu dans OPENCTI_TOKEN (jamais en argument, pour qu'il ne reste pas dans
 * l'historique du shell). Node 18 ou plus.
 */
'use strict';
const fs = require('fs');

// ---------- arguments ----------
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const flag = (name) => args.includes(name);
if (flag('--help') || flag('-h')) {
  console.log(fs.readFileSync(__filename, 'utf8').split('*/')[0]);
  process.exit(0);
}
const URL_ = (opt('--url') || process.env.OPENCTI_URL || '').replace(/\/+$/, '');
const TOKEN = process.env.OPENCTI_TOKEN;
const APPLY = flag('--appliquer');
const FORCE = flag('--forcer');
const USER = opt('--utilisateur');
const INITIAL = opt('--statut-initial');
if (!URL_ || !TOKEN) {
  console.error('Usage : OPENCTI_TOKEN=… node tools/restaurer-statuts.js --url http://hôte:port [--depuis HH:MM] [--appliquer]');
  process.exit(2);
}

function parseWhen(v, fallback) {
  if (!v) return fallback;
  const m = /^(\d{1,2}):(\d{2})$/.exec(v);
  if (m) { const d = new Date(); d.setHours(+m[1], +m[2], 0, 0); return d; }
  const d = new Date(v);
  if (isNaN(d)) { console.error(`Date invalide : ${v}`); process.exit(2); }
  return d;
}
const midnight = new Date(); midnight.setHours(0, 0, 0, 0);
const SINCE = parseWhen(opt('--depuis'), midnight);
const UNTIL = parseWhen(opt('--jusqua'), new Date());
if (UNTIL <= SINCE) { console.error(`Fenêtre vide : --jusqua (${UNTIL.toLocaleString('fr-FR')}) n’est pas après --depuis (${SINCE.toLocaleString('fr-FR')}).`); process.exit(2); }
const JOURNAL = opt('--journal') || `restaurer-statuts-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv`;

// ---------- GraphQL ----------
async function gql(query, variables) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(`${URL_}/graphql`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ query, variables }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok && !body.errors) throw new Error(`HTTP ${res.status}`);
      if (body.errors && body.errors.length) throw Object.assign(new Error(body.errors.map((e) => e.message).join(' ; ')), { gql: true });
      return body.data;
    } catch (e) {
      if (e.gql || attempt >= 3) throw e;
      await new Promise((r) => setTimeout(r, 1000 * attempt));
    }
  }
}

const Q_REPORTS = `query($filters: FilterGroup, $after: ID) {
  reports(first: 500, after: $after, filters: $filters, orderBy: updated_at, orderMode: desc) {
    edges { node { id name status { id template { name } } } }
    pageInfo { hasNextPage endCursor }
  }
}`;
const Q_LOGS = `query($filters: FilterGroup, $after: ID) {
  logs(first: 100, after: $after, filters: $filters, orderBy: timestamp, orderMode: desc) {
    edges { node { timestamp user { name } context_data { message } } }
    pageInfo { hasNextPage endCursor }
  }
}`;
const Q_STATUSES = `query($filters: FilterGroup, $after: ID) {
  statuses(first: 500, after: $after, filters: $filters) {
    edges { node { id order disabled scope template { name } } }
    pageInfo { hasNextPage endCursor }
  }
}`;
const M_PATCH = `mutation($id: ID!, $input: [EditInput]!) {
  stixDomainObjectEdit(id: $id) { fieldPatch(input: $input) { id ... on StixDomainObject { status { template { name } } } } }
}`;

async function all(query, filters, field, stop) {
  const out = [];
  let after = null;
  for (;;) {
    const conn = (await gql(query, { filters, after }))[field];
    for (const e of conn.edges) out.push(e.node);
    if (stop && stop(out)) break;
    if (!conn.pageInfo.hasNextPage) break;
    after = conn.pageInfo.endCursor;
  }
  return out;
}

const fg = (filters) => ({ mode: 'and', filters, filterGroups: [] });
const STATUS_RE = /`([^`]*)` in `Workflow status`/;

/** Changements de statut d'un rapport, du plus récent au plus ancien. */
async function statusChanges(id, olderThan) {
  const logs = await all(Q_LOGS, fg([
    { key: ['context_data.id'], values: [id] },
    { key: ['event_type'], values: ['mutation', 'update'] },
  ]), 'logs', (acc) => {
    // on s'arrête dès qu'on a un changement de statut antérieur à la fenêtre
    const last = acc[acc.length - 1];
    return last && new Date(last.timestamp) < olderThan && acc.some((l) => new Date(l.timestamp) < olderThan && STATUS_RE.test(l.context_data?.message || ''));
  });
  return logs
    .map((l) => {
      const msg = l.context_data?.message || '';
      const m = STATUS_RE.exec(msg);
      if (!m || /request access/.test(msg)) return null;
      return { at: new Date(l.timestamp), name: m[1], user: l.user?.name || '' };
    })
    .filter(Boolean);
}

async function pool(items, n, fn) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; await fn(items[k], k); }
  }));
}

const csv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
const fmt = (d) => d.toLocaleString('fr-FR');

(async () => {
  console.log(`OpenCTI : ${URL_}`);
  console.log(`Fenêtre : du ${fmt(SINCE)} au ${fmt(UNTIL)}${USER ? ` · utilisateur « ${USER} »` : ''}`);
  console.log(APPLY ? 'Mode : ÉCRITURE (--appliquer)\n' : 'Mode : simulation (rien n’est écrit ; ajouter --appliquer)\n');

  // 1. statuts du workflow des rapports
  const statuses = (await all(Q_STATUSES, fg([{ key: 'type', values: ['Report'] }]), 'statuses'))
    .filter((s) => s.scope !== 'REQUEST_ACCESS');
  const byName = new Map(statuses.map((s) => [s.template?.name?.toLowerCase(), s]));
  if (!statuses.length) { console.error('Aucun statut de workflow pour les rapports : rien à restaurer.'); process.exit(1); }
  console.log(`Statuts des rapports : ${statuses.sort((a, b) => a.order - b.order).map((s) => s.template?.name).join(', ')}`);
  if (INITIAL && !byName.has(INITIAL.toLowerCase())) { console.error(`--statut-initial : « ${INITIAL} » n’est pas un statut des rapports.`); process.exit(2); }
  if (INITIAL) console.log(`Statut supposé à la création (rapports sans changement antérieur) : ${byName.get(INITIAL.toLowerCase()).template.name}`);

  // 2. rapports modifiés depuis le début de la fenêtre (tout changement met à jour updated_at)
  const reports = await all(Q_REPORTS, fg([{ key: 'updated_at', values: [SINCE.toISOString()], operator: 'gte' }]), 'reports');
  console.log(`Rapports modifiés depuis le ${fmt(SINCE)} : ${reports.length}. Lecture de leur historique…\n`);

  // 3. plan
  const plan = [];
  let done = 0;
  await pool(reports, 6, async (r) => {
    const changes = await statusChanges(r.id, SINCE);
    done++;
    if (done % 50 === 0) process.stderr.write(`  ${done}/${reports.length}\n`);
    const inWindow = changes.filter((c) => c.at >= SINCE && c.at <= UNTIL && (!USER || c.user === USER));
    if (!inWindow.length) return;
    const first = inWindow[inWindow.length - 1]; // le plus ancien de la fenêtre
    const lastInWindow = inWindow[0];
    const found = changes.find((c) => c.at < first.at);
    const before = found || (INITIAL ? { name: byName.get(INITIAL.toLowerCase()).template.name, assumed: true } : null);
    const current = r.status?.template?.name ?? null;
    const later = changes.filter((c) => c.at > lastInWindow.at);
    const row = {
      id: r.id, name: r.name, current, set: lastInWindow.name, user: lastInWindow.user, at: lastInWindow.at,
      previous: before ? before.name : null, action: '', note: '',
    };
    if (!before) { row.action = 'ignoré'; row.note = 'ancien statut inconnu (aucun changement de statut avant la fenêtre ; voir --statut-initial)'; }
    else if (later.length && !FORCE) { row.action = 'ignoré'; row.note = `statut changé de nouveau après la fenêtre (${later[0].name}, ${later[0].user}) ; --forcer pour restaurer quand même`; }
    else if (current && current.toLowerCase() === before.name.toLowerCase()) { row.action = 'déjà bon'; }
    else if (before.name === 'nothing') { row.action = 'ignoré'; row.note = 'le rapport n’avait pas de statut'; }
    else if (!byName.has(before.name.toLowerCase())) { row.action = 'ignoré'; row.note = `statut « ${before.name} » absent du workflow des rapports`; }
    else { row.action = 'à restaurer'; row.statusId = byName.get(before.name.toLowerCase()).id; if (before.assumed) row.note = 'statut initial supposé (--statut-initial)'; }
    plan.push(row);
  });
  plan.sort((a, b) => a.name.localeCompare(b.name, 'fr'));

  // 4. résumé
  const count = (a) => plan.filter((p) => p.action === a).length;
  const byTransition = new Map();
  for (const p of plan.filter((x) => x.action === 'à restaurer')) {
    const k = `${p.current ?? '—'} → ${p.previous}${p.note.startsWith('statut initial') ? ' (statut initial supposé)' : ''}`;
    byTransition.set(k, (byTransition.get(k) || 0) + 1);
  }
  const byWho = new Map();
  for (const p of plan) { const k = `${p.user || '?'} · ${p.at.toLocaleString('fr-FR').slice(0, -3)}`; byWho.set(k, (byWho.get(k) || 0) + 1); }
  console.log(`Rapports dont le statut a changé dans la fenêtre : ${plan.length}`);
  console.log('  par auteur et minute du changement (pour resserrer --depuis / --jusqua) :');
  [...byWho].sort().forEach(([k, n]) => console.log(`    ${k} : ${n}`));
  console.log(`  à restaurer : ${count('à restaurer')} · déjà bons : ${count('déjà bon')} · ignorés : ${count('ignoré')}`);
  [...byTransition].forEach(([k, n]) => console.log(`    ${k} : ${n}`));
  const ignored = plan.filter((p) => p.action === 'ignoré');
  const reasons = new Map();
  for (const p of ignored) { const k = p.note.replace(/ \(.*$/, '').replace(/« .* »/, '« … »'); reasons.set(k, (reasons.get(k) || 0) + 1); }
  [...reasons].forEach(([k, n]) => console.log(`    ignorés, ${k} : ${n}`));
  if (ignored.length) {
    console.log('\nIgnorés :');
    ignored.slice(0, 50).forEach((p) => console.log(`  - ${p.name} (${p.id}) : ${p.note}`));
    if (ignored.length > 50) console.log(`  … et ${ignored.length - 50} autres (voir le journal)`);
  }

  // 5. écriture
  if (APPLY) {
    console.log('\nÉcriture…');
    await pool(plan.filter((p) => p.action === 'à restaurer'), 4, async (p) => {
      try {
        const d = await gql(M_PATCH, { id: p.id, input: [{ key: 'x_opencti_workflow_id', value: [p.statusId] }] });
        const now = d.stixDomainObjectEdit?.fieldPatch?.status?.template?.name;
        p.action = 'restauré'; p.note = `statut actuel : ${now ?? '?'}`;
      } catch (e) { p.action = 'erreur'; p.note = e.message; }
    });
    console.log(`  restaurés : ${count('restauré')} · erreurs : ${count('erreur')}`);
  }

  // 6. journal
  const lines = [['id', 'nom', 'statut avant script', 'posé dans la fenêtre', 'par', 'à', 'statut restauré', 'action', 'note'].map(csv).join(';')]
    .concat(plan.map((p) => [p.id, p.name, p.current, p.set, p.user, p.at.toISOString(), p.previous, p.action, p.note].map(csv).join(';')));
  fs.writeFileSync(JOURNAL, '﻿' + lines.join('\n') + '\n');
  console.log(`\nJournal : ${JOURNAL}`);
  if (!APPLY && count('à restaurer')) console.log('Relancer avec --appliquer pour écrire.');
})().catch((e) => { console.error(`Erreur : ${e.message}`); process.exit(1); });
