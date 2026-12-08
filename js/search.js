/*
 * OpenDashboard — page Recherche : recherche plein texte dans OpenCTI, facettes
 * par type (stixCoreObjectsDistribution), filtres (libellés, marquages, auteurs,
 * date), tri, pagination par curseur, et fiche détaillée de l'entité
 * (relations, conteneurs) avec rebonds vers l'explorateur.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  let app, h, $;
  const st = {
    q: '', type: null, sort: '_score', labels: [], markings: [], statuses: [], authors: [], attrs: {}, modes: {}, named: {}, since: '', text: '',
    items: [], cursor: null, total: 0, facets: [], seq: 0, entityId: null, ran: false,
  };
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
  // Contenu principal (HTML saisi dans OpenCTI) → texte brut : rien n'est interprété ni exécuté.
  function htmlToText(s) {
    const doc = new DOMParser().parseFromString(`<body>${String(s).replace(/<\/(p|h[1-6]|li|div|tr)>|<br\s*\/?>/gi, '$&\n')}</body>`, 'text/html');
    return (doc.body.textContent || '').replace(/\n{3,}/g, '\n\n').trim();
  }
  const html = (s) => { const span = document.createElement('span'); span.innerHTML = s; return span; };

  // Conditions DSL → FilterGroup OpenCTI (libellés/marquages/auteurs résolus en ids par le moteur)
  async function filters() {
    const conds = [];
    const m = (k) => (st.modes[k] ? { mode: 'and' } : {});
    // Libellés, marquages, statuts, auteurs : nom (est / commence par / contient / finit par) et critères
    for (const [kind, nm] of Object.entries(st.named)) {
      const names = (nm.names || []).filter(Boolean);
      const props = Object.fromEntries(Object.entries(nm.props || {}).filter(([, v]) => v !== undefined && !(Array.isArray(v) && !v.length)));
      if (!names.length && !Object.keys(props).length) continue;
      const c = { [kind]: names };
      if (nm.match && nm.match !== 'eq') c.match = nm.match;
      if (Object.keys(props).length) c.props = props;
      if (nm.mode === 'and' && names.length > 1) c.mode = 'and';
      if (nm.negate) c.negate = true;
      conds.push(c);
    }
    // Attributs à vocabulaire (motivation, types…) : valeurs proposées par l'instance
    Object.entries(st.attrs).forEach(([field, values]) => { if (values.length) conds.push({ field, op: 'eq', value: values, ...m(`attr:${field}`) }); });
    // Description et contenu principal : recherche plein texte (contains → search dans le moteur)
    if (st.text) conds.push({ any: [{ field: 'description', op: 'contains', value: st.text }, { field: 'content', op: 'contains', value: st.text }] });
    if (st.since) conds.push({ field: 'created', op: 'gte', value: `${st.since}T00:00:00.000Z` });
    if (!conds.length) return null;
    return app.engine.compileWhere({ all: conds }, app.engine.newCtx(), []);
  }

  async function run({ more = false } = {}) {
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
      onclick: () => { st.type = key; run(); } }, label, h('b', {}, n.toLocaleString('fr-FR')));
    $('#s-facets').replaceChildren(
      chip(null, 'Tout', all),
      ...st.facets.map((f) => chip(f.key, app.noun(f.key, f.count).replace(/^./, (c) => c.toUpperCase()), f.count)));
  }

  function renderResults() {
    const list = $('#s-results');
    $('#s-count').textContent = st.total ? `${st.total.toLocaleString('fr-FR')} résultat${st.total > 1 ? 's' : ''}` : '';
    if (!st.items.length) {
      list.replaceChildren(h('div', { class: 'empty' }, st.q ? `Aucun résultat pour « ${st.q} ».` : 'Aucune entité ne correspond aux filtres.'));
      return;
    }
    list.replaceChildren(...st.items.map((n) => {
      const name = n.name || n.representative?.main || n.id;
      const desc = n.description || n.representative?.secondary;
      const item = h('button', { type: 'button', class: `s-item${n.id === st.entityId ? ' on' : ''}`, 'data-id': n.id, onclick: () => openEntity(n.id, { push: true }) },
        h('span', { class: 's-top' }, h('span', { class: 'etype' }, n.entity_type), h('span', { class: 's-name' }, html(mark(name, st.q))),
          h('span', { class: 's-date' }, app.fmtDate(n.published || n.created || n.created_at))),
        (n.aliases || []).length ? h('span', { class: 's-alias' }, html(mark(n.aliases.join(', '), st.q))) : null,
        desc && desc !== name ? h('span', { class: 's-desc' }, html(mark(snippet(desc, st.q), st.q))) : null,
        h('span', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip), app.statusChip(n.status),
          (n.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value)),
          n.createdBy ? h('span', { class: 'chip ghost' }, n.createdBy.name) : null));
      return item;
    }));
    if (st.cursor) list.append(h('button', { type: 'button', class: 'btn s-more', onclick: (e) => { e.target.disabled = true; e.target.textContent = 'Chargement…'; run({ more: true }); } }, `Afficher plus (${st.items.length} / ${st.total})`));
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
      h('div', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip), app.statusChip(n.status), (n.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value))),
      n.description ? h('p', { class: 'd-desc' }, n.description) : null,
      n.content ? h('details', { class: 'd-content' }, h('summary', {}, L('content')), h('div', { class: 'd-text' }, htmlToText(n.content))) : null,
      h('dl', { class: 'd-fields' },
        field(L('aliases'), (n.aliases || n.x_opencti_aliases || []).join(', ')),
        field(L('createdBy'), n.createdBy?.name),
        field(L('status'), n.status?.template?.name),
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
    app = a; ({ h, $ } = a);
    $('#s-sort').replaceChildren(...SORTS.map(([v, l]) => h('option', { value: v }, l)));
    let timer;
    $('#s-q').addEventListener('input', (e) => { st.q = e.target.value.trim(); clearTimeout(timer); timer = setTimeout(() => { st.type = null; run(); }, 350); });
    $('#s-form').addEventListener('submit', (e) => { e.preventDefault(); clearTimeout(timer); st.q = $('#s-q').value.trim(); st.type = null; run(); });
    $('#s-sort').addEventListener('change', (e) => { st.sort = e.target.value; run(); });
    $('#s-since').addEventListener('change', (e) => { st.since = e.target.value; run(); });
    let textTimer;
    $('#s-text').addEventListener('input', (e) => { clearTimeout(textTimer); textTimer = setTimeout(() => { st.text = e.target.value.trim(); run(); }, 400); });
    // Bascule OU / ET (libellés, marquages, attributs à plusieurs valeurs)
    const modeFor = (k) => ({ get: () => !!st.modes[k], set: (all) => { st.modes[k] = all; run(); } });
    const TITLES = { label: 'Libellés', marking: 'Marquages', status: 'Statuts', author: 'Auteurs' };
    const pk = (kind) => {
      st.named[kind] = { names: [], match: 'eq', props: {} };
      const nm = st.named[kind];
      let timer2;
      const changed = () => { clearTimeout(timer2); timer2 = setTimeout(run, 250); };
      return h('div', { class: 's-named' },
        h('div', { class: 's-attr-head' }, TITLES[kind],
          h('label', { class: 'check s-neg' }, h('input', { type: 'checkbox', onchange: (e) => { nm.negate = e.target.checked; run(); } }), 'exclure')),
        app.namedEditor(kind, nm, changed, { modeToggle: kind === 'label' || kind === 'marking', negated: () => !!nm.negate }));
    };
    const mountNamed = () => {
      $('#s-labels').replaceChildren(pk('label'));
      $('#s-markings').replaceChildren(pk('marking'));
      $('#s-statuses').replaceChildren(pk('status'));
      $('#s-authors').replaceChildren(pk('author'));
    };
    mountNamed();
    // Autres attributs : un filtre par champ à vocabulaire, valeurs lues dans OpenCTI (ou le mock)
    const vocab = OD.LABELS.VOCAB_FIELDS;
    const attrOptions = () => [['', 'Choisir…'], ...Object.keys(vocab).filter((k) => !(k in st.attrs)).map((k) => [k, L(k)]).sort((a, b) => a[1].localeCompare(b[1], 'fr', { sensitivity: 'base' }))];
    const renderAttrAdd = () => $('#s-attr-add').replaceChildren(...attrOptions().map(([v, l]) => h('option', { value: v }, l)));
    const addAttr = (field) => {
      st.attrs[field] = [];
      const block = h('div', { class: 's-attr' },
        h('div', { class: 's-attr-head' }, L(field), h('button', { type: 'button', 'aria-label': `Retirer le filtre ${L(field)}`, onclick: () => {
          const had = st.attrs[field].length; delete st.attrs[field]; block.remove(); renderAttrAdd(); if (had) run();
        } }, '✕')),
        app.picker({ values: [], placeholder: `${L(field)}…`, preload: true, load: (q) => app.engine.suggest('vocabulary', { search: q, category: vocab[field] }), onChange: (v) => { st.attrs[field] = v; run(); }, mode: modeFor(`attr:${field}`) }));
      $('#s-attrs').append(block);
      renderAttrAdd();
    };
    renderAttrAdd();
    $('#s-attr-add').addEventListener('change', (e) => { if (e.target.value) addAttr(e.target.value); });
    $('#s-reset').addEventListener('click', () => {
      Object.assign(st, { q: '', type: null, labels: [], markings: [], statuses: [], authors: [], attrs: {}, modes: {}, named: {}, since: '', text: '' });
      $('#s-attrs').replaceChildren(); renderAttrAdd();
      $('#s-q').value = ''; $('#s-since').value = ''; $('#s-text').value = '';
      mountNamed();
      run();
    });
  }

  OD.search = { init, show, openEntity, run };
})(typeof window !== 'undefined' ? window : globalThis);
