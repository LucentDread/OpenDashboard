/*
 * OpenDashboard — page Recherche : recherche plein texte dans OpenCTI, facettes
 * par type (stixCoreObjectsDistribution), filtres (libellés, marquages, auteurs,
 * date), tri, pagination par curseur, et fiche détaillée de l'entité
 * (relations, conteneurs) avec rebonds vers l'explorateur.
 *
 * Mode « Requête en profondeur » : le constructeur de l'explorateur (requêtes
 * imbriquées) dans la page Recherche, pour juger la pertinence d'une requête sur
 * les entités trouvées, puis la transférer dans un widget (nouveau ou existant).
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  let app, h, $, $$;
  const st = {
    q: '', type: null, sort: '_score', labels: [], markings: [], authors: [], attrs: {}, since: '',
    items: [], cursor: null, total: 0, facets: [], seq: 0, entityId: null, ran: false,
    mode: 'simple', adv: { res: null, shown: 25, ran: false }, edit: null,
  };
  let SB = null; // constructeur de la recherche avancée
  const PAGE = 25;
  const L = (k) => OD.LABELS.label(k);
  const SORTS = [['_score', 'Pertinence'], ['created_at:desc', `${L('created_at')} (récent → ancien)`], ['created:desc', `${L('created')} (récent → ancien)`],
    ['name:asc', `${L('name')} (A → Z)`], ['modified:desc', `${L('modified')} (récent → ancien)`]];

  const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
  function mark(text, q) {
    const t = esc(text);
    if (!q) return t;
    const words = q.split(/\s+/).filter((w) => w.length > 1).map((w) => esc(w).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    return words.length ? t.replace(new RegExp(`(${words.join('|')})`, 'gi'), '<mark>$1</mark>') : t;
  }
  function snippet(desc, q, n = 180) {
    if (!desc) return '';
    const i = q ? desc.toLowerCase().indexOf(q.toLowerCase().split(/\s+/)[0]) : -1;
    const start = i > 60 ? i - 60 : 0;
    const s = desc.slice(start, start + n);
    return `${start ? '… ' : ''}${s}${start + n < desc.length ? ' …' : ''}`;
  }
  const html = (s) => { const span = document.createElement('span'); span.innerHTML = s; return span; };

  // Conditions DSL → FilterGroup OpenCTI (libellés/marquages/auteurs résolus en ids par le moteur)
  async function filters() {
    const conds = [];
    if (st.labels.length) conds.push({ label: st.labels });
    if (st.markings.length) conds.push({ marking: st.markings });
    if (st.authors.length) conds.push({ author: st.authors });
    // Attributs à vocabulaire (motivation, types…) : valeurs proposées par l'instance
    Object.entries(st.attrs).forEach(([field, values]) => { if (values.length) conds.push({ field, op: 'eq', value: values }); });
    if (st.since) conds.push({ field: 'created', op: 'gte', value: `${st.since}T00:00:00.000Z` });
    if (!conds.length) return null;
    return app.engine.compileWhere({ all: conds }, app.engine.newCtx(), []);
  }

  async function run({ more = false } = {}) {
    if (st.mode === 'adv') return runAdv({ more });
    const seq = ++st.seq;
    st.ran = true;
    const list = $('#s-results');
    if (!more) { list.replaceChildren(h('div', { class: 'loading', style: 'padding:14px' }, 'Recherche…')); st.items = []; st.cursor = null; }
    $('#s-error').hidden = true;
    try {
      await app.ensureReady();
      const f = await filters();
      const [orderBy, orderMode] = st.sort.split(':');
      const [page, facets] = await Promise.all([
        app.engine.search({ search: st.q, types: st.type ? [st.type] : null, filters: f, orderBy: orderBy === '_score' && !st.q ? 'created_at' : orderBy, orderMode: orderMode || 'desc', first: 25, after: more ? st.cursor : null }),
        more ? null : app.engine.searchFacets({ search: st.q, filters: f }).catch(() => null),
      ]);
      if (seq !== st.seq) return;
      st.items.push(...page.edges.map((e) => e.node));
      st.cursor = page.pageInfo.hasNextPage ? page.pageInfo.endCursor : null;
      st.total = page.pageInfo.globalCount;
      if (facets) st.facets = facets;
      renderResults();
      renderFacets();
    } catch (e) {
      if (seq !== st.seq) return;
      $('#s-error').hidden = false;
      $('#s-error').textContent = `Recherche impossible : ${e.message}`;
      list.replaceChildren();
    }
  }

  function renderFacets() {
    const all = st.facets.reduce((s, f) => s + f.count, 0);
    const chip = (key, label, n) => h('button', { type: 'button', class: 'facet', 'aria-pressed': String(st.type === key),
      onclick: () => { st.type = key; if (st.mode === 'adv') { st.adv.shown = PAGE; renderAdv(); } else run(); } }, label, h('b', {}, n.toLocaleString('fr-FR')));
    $('#s-facets').replaceChildren(
      chip(null, 'Tout', all),
      ...st.facets.map((f) => chip(f.key, app.noun(f.key, f.count).replace(/^./, (c) => c.toUpperCase()), f.count)));
  }

  function renderResults() {
    const list = $('#s-results');
    const q = st.mode === 'adv' ? ((SB && SB.draft && SB.draft.search) || '') : st.q;
    $('#s-count').textContent = st.total ? `${st.total.toLocaleString('fr-FR')} résultat${st.total > 1 ? 's' : ''}` : '';
    if (!st.items.length) {
      list.replaceChildren(h('div', { class: 'empty' }, st.mode === 'adv' ? 'Aucune entité ne correspond à cette requête.' : st.q ? `Aucun résultat pour « ${st.q} ».` : 'Aucune entité ne correspond aux filtres.'));
      return;
    }
    list.replaceChildren(...st.items.map((n) => {
      const name = n.name || n.representative?.main || n.id;
      const desc = n.description || n.representative?.secondary;
      const item = h('button', { type: 'button', class: `s-item${n.id === st.entityId ? ' on' : ''}`, 'data-id': n.id, onclick: () => openEntity(n.id, { push: true }) },
        h('span', { class: 's-top' }, h('span', { class: 'etype' }, n.entity_type), h('span', { class: 's-name' }, html(mark(name, q))),
          h('span', { class: 's-date' }, app.fmtDate(n.published || n.created || n.created_at))),
        (n.aliases || []).length ? h('span', { class: 's-alias' }, html(mark(n.aliases.join(', '), q))) : null,
        desc && desc !== name ? h('span', { class: 's-desc' }, html(mark(snippet(desc, q), q))) : null,
        h('span', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip),
          (n.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value)),
          n.createdBy ? h('span', { class: 'chip ghost' }, n.createdBy.name) : null));
      return item;
    }));
    if (st.cursor) list.append(h('button', { type: 'button', class: 'btn s-more', onclick: (e) => { e.target.disabled = true; e.target.textContent = 'Chargement…'; run({ more: true }); } }, `Afficher plus (${st.items.length} / ${st.total})`));
  }

  // ---------------------------------------------------------------------------
  // Requête en profondeur
  // ---------------------------------------------------------------------------
  // Les filtres de la recherche simple, traduits en requête du DSL (point de départ du mode avancé).
  function simpleAsQuery() {
    const conds = [];
    if (st.labels.length) conds.push({ label: st.labels.slice() });
    if (st.markings.length) conds.push({ marking: st.markings.slice() });
    if (st.authors.length) conds.push({ author: st.authors.slice() });
    Object.entries(st.attrs).forEach(([field, values]) => { if (values.length) conds.push({ field, op: 'eq', value: values.length > 1 ? values.slice() : values[0] }); });
    if (st.since) conds.push({ field: 'created', op: 'gte', value: `${st.since}T00:00:00.000Z` });
    const q = { type: st.type || 'Stix-Domain-Object', where: { all: conds } };
    if (st.q) q.search = st.q;
    return q;
  }
  const advQuery = () => app.cleanQuery(SB.draft);

  function setMode(mode, { silent = false } = {}) {
    st.mode = mode;
    app.store.set('od.search.mode', mode);
    $$('#s-mode button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.mode === mode)));
    const adv = mode === 'adv';
    $('#s-adv').hidden = !adv;
    $('#s-form').hidden = adv;
    $('#s-filters').hidden = adv;
    st.type = null;
    if (adv && !SB.draft) {
      const saved = app.store.get('od.search.draft', null);
      SB.draft = app.normalize(saved && saved.type ? saved : simpleAsQuery());
    }
    if (adv) app.renderBuilder(SB);
    if (silent) return;
    if (adv && !st.adv.ran) runAdv();
    else if (adv) renderAdv();
    else run();
  }

  function sortItems(items) {
    const [k, dir] = st.sort.split(':');
    if (k === '_score') return items;
    const m = dir === 'asc' ? 1 : -1;
    return items.slice().sort((a, b) => (k === 'name'
      ? String(a.name || '').localeCompare(String(b.name || ''), 'fr', { sensitivity: 'base' })
      : String(a[k] || '').localeCompare(String(b[k] || ''))) * m);
  }

  async function runAdv({ more = false } = {}) {
    if (more) { st.adv.shown += PAGE; renderAdv(); return; }
    const seq = ++st.seq;
    st.ran = true; st.adv.ran = true; st.type = null; st.adv.shown = PAGE;
    const btn = $('#s-adv-run');
    btn.disabled = true; btn.textContent = 'Recherche…';
    $('#s-error').hidden = true;
    $('#s-results').replaceChildren(h('div', { class: 'loading', style: 'padding:14px' }, 'Exécution de la requête…'));
    $('#s-adv-stats').replaceChildren();
    try {
      await app.ensureReady();
      const res = await app.engine.run(advQuery(), { onStep: (_s, plan) => { if (seq === st.seq) app.renderPlan(plan, $('#s-plan')); } });
      if (seq !== st.seq) return;
      st.adv.res = res;
      app.renderPlan(res.plan, $('#s-plan'));
      $('#s-adv-stats').replaceChildren(
        h('span', {}, h('b', {}, res.stats.requests), `requête${res.stats.requests > 1 ? 's' : ''} GraphQL`),
        h('span', {}, h('b', {}, res.stats.ms.toLocaleString('fr-FR')), 'ms'));
      renderAdv();
      if (!res.items.length && res.emptySubqueries && res.emptySubqueries.length) {
        $('#s-results').prepend(h('div', { class: 'note', style: 'margin-bottom:8px' },
          `Aucun résultat parce qu’une sous-requête ne trouve rien : ${res.emptySubqueries.map((d) => `« ${d} »`).join(', ')}. Ouvrez le plan d’exécution pour voir l’étape vide.`));
      }
    } catch (e) {
      if (seq !== st.seq) return;
      $('#s-error').hidden = false;
      $('#s-error').textContent = `La requête a échoué : ${e.message}. Le journal GraphQL montre la requête fautive.`;
      $('#s-results').replaceChildren();
      $('#s-count').textContent = '';
    } finally {
      if (seq === st.seq) { btn.disabled = false; btn.textContent = 'Rechercher'; }
    }
  }

  function renderAdv() {
    const res = st.adv.res;
    if (!res) return;
    const counts = new Map();
    res.items.forEach((n) => counts.set(n.entity_type, (counts.get(n.entity_type) || 0) + 1));
    st.facets = [...counts].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count);
    const all = sortItems(st.type ? res.items.filter((n) => n.entity_type === st.type) : res.items);
    st.total = all.length;
    st.items = all.slice(0, st.adv.shown);
    st.cursor = st.adv.shown < all.length ? 'more' : null;
    renderResults();
    renderFacets();
    if (res.items.length >= (app.engine.options.maxItems || Infinity)) {
      $('#s-count').textContent += ` · limité à ${app.engine.options.maxItems.toLocaleString('fr-FR')} (Réglages → éléments max. par étape)`;
    }
  }

  // Transferts vers les tableaux de bord
  function toNewWidget() {
    const q = advQuery();
    OD.dash.newWidgetFromQuery(q, app.stripTags(app.phrase(q)));
  }

  function toExistingWidget() {
    const targets = OD.dash.queryTargets().filter((d) => d.widgets.length);
    if (!targets.length) { app.toast('Aucun widget ne prend de requête : créez-en un'); return; }
    const pick = { dash: targets[0].id, widget: targets[0].widgets[0].id, slot: targets[0].widgets[0].slots[0].value };
    const dlg = h('dialog', { 'aria-label': 'Mettre la requête dans un widget' });
    const body = h('div', { class: 's-target-form' });
    const fieldOf = (label, ctl) => h('label', { class: 'field' }, h('span', {}, label), ctl);
    const render = () => {
      const d = targets.find((x) => x.id === pick.dash);
      if (!d.widgets.some((w) => w.id === pick.widget)) { pick.widget = d.widgets[0].id; pick.slot = d.widgets[0].slots[0].value; }
      const w = d.widgets.find((x) => x.id === pick.widget);
      if (!w.slots.some((x) => x.value === pick.slot)) pick.slot = w.slots[0].value;
      body.replaceChildren(
        fieldOf('Tableau de bord', app.sel(targets.map((x) => [x.id, x.title]), pick.dash, (v) => { pick.dash = v; render(); })),
        fieldOf('Widget', app.sel(d.widgets.map((x) => [x.id, `${x.title} (${x.type})`]), pick.widget, (v) => { pick.widget = v; render(); })),
        fieldOf('Action', app.sel(w.slots.map((x) => [x.value, x.label]), pick.slot, (v) => { pick.slot = v; })));
    };
    render();
    const q = advQuery();
    const sentence = h('p', { class: 'sentence' });
    sentence.innerHTML = `Requête : ${app.phrase(q)}.`;
    dlg.append(h('form', { method: 'dialog' },
      h('h3', {}, 'Mettre la requête dans un widget'),
      sentence, body,
      h('p', { class: 'muted', style: 'margin:0' }, 'L’éditeur du widget s’ouvre ensuite : rien n’est enregistré avant d’y cliquer sur « Enregistrer ».'),
      h('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn ghost', value: 'cancel', type: 'submit' }, 'Annuler'),
        h('button', { class: 'btn primary', value: 'ok', type: 'submit' }, 'Ouvrir l’éditeur du widget'))));
    document.body.append(dlg);
    dlg.addEventListener('close', () => {
      if (dlg.returnValue === 'ok') OD.dash.applyQuery(pick.dash, pick.widget, pick.slot, q);
      dlg.remove();
    });
    dlg.showModal();
  }

  // Aller-retour depuis l'éditeur de widget : « Tester dans la recherche ».
  function editSeries(query, { title, onSave, onCancel }) {
    st.edit = { onSave, onCancel };
    SB.draft = app.normalize(app.clone(query));
    $('#s-edit-title').textContent = title;
    $('#s-edit-banner').hidden = false;
    setMode('adv', { silent: true });
    st.adv.ran = false;
    app.go('recherche');
    runAdv();
  }
  function endEdit(ok) {
    const e = st.edit;
    st.edit = null;
    $('#s-edit-banner').hidden = true;
    if (e) (ok ? e.onSave(advQuery()) : e.onCancel());
  }

  // ---------------------------------------------------------------------------
  // Fiche entité
  // ---------------------------------------------------------------------------
  async function openEntity(id, { push = false } = {}) {
    if (push || !location.hash.startsWith('#recherche')) { app.go(`recherche/${encodeURIComponent(id)}`); return; }
    st.entityId = id;
    document.querySelectorAll('.s-item').forEach((n) => n.classList.toggle('on', n.dataset.id === id));
    const box = $('#s-detail');
    box.hidden = false;
    $('#s-layout').classList.add('has-detail');
    box.replaceChildren(h('div', { class: 'loading', style: 'padding:14px' }, 'Chargement de la fiche…'));
    if (window.matchMedia('(max-width: 960px)').matches) box.scrollIntoView({ block: 'start', behavior: 'smooth' });
    try {
      await app.ensureReady();
      const d = await app.engine.entityDetail(id);
      if (st.entityId !== id) return;
      box.replaceChildren(detail(d));
    } catch (e) {
      box.replaceChildren(h('div', { class: 'err-box', style: 'margin:14px' }, `Fiche indisponible : ${e.message}`));
    }
  }

  function detail({ entity: n, relationships, relCount, containers, containerCount }) {
    if (!n) return h('div', { class: 'empty' }, 'Entité introuvable.');
    const name = n.name || n.representative?.main;
    const ref = { type: n.entity_type, where: { field: 'name', op: 'eq', value: name } };
    const field = (label, value) => (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length) ? null : [h('dt', {}, label), h('dd', {}, value)]);
    // relations groupées par type et par sens
    const groups = new Map();
    relationships.forEach((r) => {
      if (!r.from || !r.to) return;
      const out = r.from.id === n.id;
      const other = out ? r.to : r.from;
      const k = `${r.relationship_type}|${out ? 'out' : 'in'}`;
      if (!groups.has(k)) groups.set(k, { type: r.relationship_type, out, list: [] });
      groups.get(k).list.push(other);
    });
    const rels = [...groups.values()].sort((a, b) => b.list.length - a.list.length);
    const ent = (o) => h('button', { type: 'button', class: 'ent', onclick: () => openEntity(o.id, { push: true }) }, o.representative?.main || o.id, h('small', {}, o.entity_type));
    const link = app.openctiLink(n.id);
    return h('div', { class: 'detail' },
      h('div', { class: 'd-head' },
        h('div', {}, h('span', { class: 'etype' }, n.entity_type), h('h3', {}, name)),
        h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Fermer la fiche', onclick: closeDetail }, '✕')),
      h('div', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip), (n.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value))),
      n.description ? h('p', { class: 'd-desc' }, n.description) : null,
      h('dl', { class: 'd-fields' },
        field(L('aliases'), (n.aliases || n.x_opencti_aliases || []).join(', ')),
        field(L('createdBy'), n.createdBy?.name),
        field(L('published'), n.published && app.fmtDate(n.published)),
        field(L('created'), n.created && app.fmtDate(n.created)),
        field(L('created_at'), n.created_at && app.fmtDate(n.created_at)),
        field(L('confidence'), n.confidence),
        ...['report_types', 'malware_types', 'tool_types', 'threat_actor_types'].map((k) => field(L(k), (n[k] || []).join(', '))),
        field(L('primary_motivation'), n.primary_motivation),
        field(L('x_mitre_id'), n.x_mitre_id),
        field('Identifiant', h('code', {}, n.standard_id || n.id))),
      h('div', { class: 'btn-row' },
        h('button', { type: 'button', class: 'btn small', onclick: () => app.exploreQuery({ type: 'Stix-Domain-Object', where: { relatedTo: ref } }) }, 'Entités liées dans l’explorateur'),
        h('button', { type: 'button', class: 'btn small', onclick: () => app.exploreQuery({ type: 'Report', where: { contains: ref } }) }, 'Rapports qui la contiennent'),
        link ? h('a', { class: 'btn small ghost', href: link, target: '_blank', rel: 'noopener' }, 'Ouvrir dans OpenCTI ↗') : null),
      h('h4', {}, `Relations (${relCount})`),
      rels.length ? h('div', { class: 'd-rels' }, rels.map((g) => h('div', { class: 'd-rel' },
        h('div', { class: 'd-rel-h' }, g.out ? `${name} — ${g.type} → …` : `… — ${g.type} → ${name}`, h('b', {}, g.list.length)),
        h('div', { class: 'ents' }, g.list.slice(0, 30).map(ent), g.list.length > 30 ? h('span', { class: 'muted' }, `+ ${g.list.length - 30}`) : null))))
        : h('p', { class: 'muted' }, 'Aucune relation.'),
      relCount > relationships.length ? h('p', { class: 'muted' }, `${relationships.length} premières relations affichées.`) : null,
      h('h4', {}, `Contenue dans (${containerCount})`),
      containers.length ? h('ul', { class: 'd-conts' }, containers.map((c) => h('li', {},
        h('button', { type: 'button', class: 'ent', onclick: () => openEntity(c.id, { push: true }) }, c.representative?.main, h('small', {}, c.entity_type)),
        h('span', { class: 'd-date' }, app.fmtDate(c.published || c.created)),
        (c.objectMarking || []).map(app.tlpChip))))
        : h('p', { class: 'muted' }, 'Dans aucun conteneur.'));
  }

  function closeDetail() {
    st.entityId = null;
    $('#s-detail').hidden = true;
    $('#s-layout').classList.remove('has-detail');
    document.querySelectorAll('.s-item.on').forEach((n) => n.classList.remove('on'));
    if (location.hash !== '#recherche') history.replaceState(null, '', '#recherche');
  }

  function show(arg) {
    if (!st.ran) run();
    if (arg) openEntity(arg);
    else if (st.entityId) closeDetail();
    setTimeout(() => { if (!arg && !window.matchMedia('(pointer: coarse)').matches) $('#s-q').focus(); }, 0);
  }

  function init(a) {
    app = a; ({ h, $, $$ } = a);
    $('#s-sort').replaceChildren(...SORTS.map(([v, l]) => h('option', { value: v }, l)));
    $('#s-adv-sort').replaceChildren(...SORTS.map(([v, l]) => h('option', { value: v }, l)));
    SB = app.makeBuilder('#s-builder', (q) => {
      $('#s-sentence').innerHTML = `Recherche : ${app.phrase(q)}.`;
      app.store.set('od.search.draft', SB.draft);
    });
    $$('#s-mode button').forEach((b) => b.addEventListener('click', () => { if (st.mode !== b.dataset.mode) setMode(b.dataset.mode); }));
    $('#s-adv-run').addEventListener('click', () => runAdv());
    $('#s-adv-sort').addEventListener('change', (e) => { st.sort = e.target.value; $('#s-sort').value = st.sort; if (st.adv.res) renderAdv(); });
    $('#s-to-new').addEventListener('click', toNewWidget);
    $('#s-to-widget').addEventListener('click', toExistingWidget);
    $('#s-to-explorer').addEventListener('click', () => app.exploreQuery(advQuery()));
    $('#s-edit-ok').addEventListener('click', () => endEdit(true));
    $('#s-edit-cancel').addEventListener('click', () => endEdit(false));
    if (app.store.get('od.search.mode', 'simple') === 'adv') setMode('adv', { silent: true });
    let timer;
    $('#s-q').addEventListener('input', (e) => { st.q = e.target.value.trim(); clearTimeout(timer); timer = setTimeout(() => { st.type = null; run(); }, 350); });
    $('#s-form').addEventListener('submit', (e) => { e.preventDefault(); clearTimeout(timer); st.q = $('#s-q').value.trim(); st.type = null; run(); });
    $('#s-sort').addEventListener('change', (e) => { st.sort = e.target.value; $('#s-adv-sort').value = st.sort; run(); });
    $('#s-since').addEventListener('change', (e) => { st.since = e.target.value; run(); });
    const pk = (key, kind, ph) => app.picker({ values: [], placeholder: ph, preload: true, load: (q) => app.engine.suggest(kind, { search: q }), onChange: (v) => { st[key] = v; run(); } });
    $('#s-labels').append(pk('labels', 'label', 'Libellés…'));
    $('#s-markings').append(pk('markings', 'marking', 'Marquages…'));
    $('#s-authors').append(pk('authors', 'author', 'Auteurs…'));
    // Autres attributs : un filtre par champ à vocabulaire, valeurs lues dans OpenCTI (ou le mock)
    const vocab = OD.LABELS.VOCAB_FIELDS;
    const attrOptions = () => [['', 'Choisir…'], ...Object.keys(vocab).filter((k) => !(k in st.attrs)).map((k) => [k, L(k)])];
    const renderAttrAdd = () => $('#s-attr-add').replaceChildren(...attrOptions().map(([v, l]) => h('option', { value: v }, l)));
    const addAttr = (field) => {
      st.attrs[field] = [];
      const block = h('div', { class: 's-attr' },
        h('div', { class: 's-attr-head' }, L(field), h('button', { type: 'button', 'aria-label': `Retirer le filtre ${L(field)}`, onclick: () => {
          const had = st.attrs[field].length; delete st.attrs[field]; block.remove(); renderAttrAdd(); if (had) run();
        } }, '✕')),
        app.picker({ values: [], placeholder: `${L(field)}…`, preload: true, load: (q) => app.engine.suggest('vocabulary', { search: q, category: vocab[field] }), onChange: (v) => { st.attrs[field] = v; run(); } }));
      $('#s-attrs').append(block);
      renderAttrAdd();
    };
    renderAttrAdd();
    $('#s-attr-add').addEventListener('change', (e) => { if (e.target.value) addAttr(e.target.value); });
    $('#s-reset').addEventListener('click', () => {
      Object.assign(st, { q: '', type: null, labels: [], markings: [], authors: [], attrs: {}, since: '' });
      $('#s-attrs').replaceChildren(); renderAttrAdd();
      $('#s-q').value = ''; $('#s-since').value = '';
      ['#s-labels', '#s-markings', '#s-authors'].forEach((s) => $(s).replaceChildren());
      $('#s-labels').append(pk('labels', 'label', 'Libellés…'));
      $('#s-markings').append(pk('markings', 'marking', 'Marquages…'));
      $('#s-authors').append(pk('authors', 'author', 'Auteurs…'));
      run();
    });
  }

  OD.search = { init, show, openEntity, run, editSeries, simpleAsQuery: () => simpleAsQuery() };
})(typeof window !== 'undefined' ? window : globalThis);
