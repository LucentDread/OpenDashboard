/*
 * OpenDashboard — page Recherche : recherche plein texte dans OpenCTI, puis filtres
 * ajoutés un à un depuis un menu cherchable (type d'entité, libellés, marquages,
 * statuts, auteurs, texte, date, attributs à vocabulaire), tri, pagination par
 * curseur, et fiche détaillée de l'entité (relations, conteneurs) avec rebonds
 * vers l'explorateur. Le nombre de résultats par type (stixCoreObjectsDistribution)
 * alimente le filtre « Type d'entité ».
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  let app, h, $;
  const st = {
    q: '', types: [], sort: '_score', attrs: {}, modes: {}, named: {}, since: '', text: '', active: [], links: {}, linkNeg: {},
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
    // Lié à / contenu dans : entités choisies par leur nom
    const ref = (names, type) => ({ type, where: { field: 'name', op: 'eq', value: names } });
    if (st.links.related?.length) conds.push({ relatedTo: ref(st.links.related, 'Stix-Core-Object'), direction: 'both', ...(st.linkNeg.related ? { negate: true } : {}) });
    if (st.links.container?.length) conds.push({ containedIn: ref(st.links.container, 'Container'), ...(st.linkNeg.container ? { negate: true } : {}) });
    // Description et contenu principal : recherche plein texte (contains → search dans le moteur)
    if (st.text) conds.push({ any: [{ field: 'description', op: 'contains', value: st.text }, { field: 'content', op: 'contains', value: st.text }] });
    if (st.since) conds.push({ field: 'created', op: 'gte', value: `${st.since}T00:00:00.000Z` });
    if (!conds.length) return null;
    // Requête sans type : les mêmes filtres servent à la liste (types choisis) et au décompte par type.
    return app.engine.compileQuery({ search: st.q || undefined, where: { all: conds } }, app.engine.newCtx());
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
        app.engine.search({ search: st.q, types: st.types.length ? st.types : null, filters: f, orderBy: orderBy === '_score' && !st.q ? 'created_at' : orderBy, orderMode: orderMode || 'desc', first: 25, after: more ? st.cursor : null }),
        more ? null : app.engine.searchFacets({ search: st.q, filters: f }).catch(() => null),
      ]);
      if (seq !== st.seq) return;
      st.items.push(...page.edges.map((e) => e.node));
      st.cursor = page.pageInfo.hasNextPage ? page.pageInfo.endCursor : null;
      st.total = page.pageInfo.globalCount;
      if (facets) st.facets = facets;
      renderResults();
    } catch (e) {
      if (seq !== st.seq) return;
      $('#s-error').hidden = false;
      $('#s-error').textContent = `Recherche impossible : ${e.message}`;
      list.replaceChildren();
    }
  }

  function renderResults() {
    const list = $('#s-results');
    $('#s-count').textContent = st.total ? `${st.total.toLocaleString('fr-FR')} résultat${st.total > 1 ? 's' : ''}` : '';
    if (!st.items.length) {
      list.replaceChildren(h('div', { class: 'empty' }, st.q ? `Aucun résultat pour « ${st.q} »${st.active.length ? ' avec ces filtres' : ''}.` : 'Aucune entité ne correspond aux filtres.'));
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

  function detail(d) {
    if (d.isRelation) return relationDetail(d);
    return entityDetail(d);
  }

  /** Bloc « Contenue dans » : conteneurs qui citent l'entité ou la relation. */
  const containersBlock = (containers, containerCount, title = 'Contenue dans') => [
    h('h4', {}, `${title} (${containerCount})`),
    containers.length ? h('ul', { class: 'd-conts' }, containers.map((c) => h('li', {},
      h('button', { type: 'button', class: 'ent', onclick: () => openEntity(c.id, { push: true }) }, c.representative?.main, h('small', {}, c.entity_type)),
      h('span', { class: 'd-date' }, app.fmtDate(c.published || c.created)),
      (c.objectMarking || []).map(app.tlpChip))))
      : h('p', { class: 'muted' }, 'Dans aucun conteneur.')];

  /**
   * Fiche d'une relation, comme sa vue d'ensemble dans OpenCTI : source → type → cible,
   * période d'observation, confiance, description, auteur, marquages, libellés, phases de
   * kill chain, dates ; relations qui la visent ; conteneurs qui la citent.
   */
  function relationDetail({ entity: r, relationships, relCount, containers, containerCount }) {
    const RL = (k) => OD.LABELS.label(k, 'stix-core-relationship');
    const field = (label, value) => (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length) ? null : [h('dt', {}, label), h('dd', {}, value)]);
    const end = (x, role) => h('div', { class: 'd-end' },
      h('span', { class: 'd-end-role' }, role),
      x ? h('button', { type: 'button', class: 'ent', onclick: () => openEntity(x.id, { push: true }) },
        x.representative?.main || x.id, h('small', {}, x.relationship_type ? `relation ${x.relationship_type}` : x.entity_type))
        : h('span', { class: 'muted' }, 'Accès restreint'));
    const link = app.openctiLink(r.id);
    const others = relationships.filter((x) => x.id !== r.id);
    return h('div', { class: 'detail' },
      h('div', { class: 'd-head' },
        h('div', {}, h('span', { class: 'etype' }, 'Relation'), h('h3', {}, r.relationship_type)),
        h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Fermer la fiche', onclick: closeDetail }, '✕')),
      h('div', { class: 'd-ends' }, end(r.from, L('from')), h('span', { class: 'd-arrow', 'aria-hidden': 'true' }, `— ${r.relationship_type} →`), end(r.to, L('to'))),
      h('div', { class: 'chips' }, (r.objectMarking || []).map(app.tlpChip), (r.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value))),
      r.description ? h('p', { class: 'd-desc' }, r.description) : null,
      h('dl', { class: 'd-fields' },
        field(L('relationship_type'), r.relationship_type),
        field(RL('start_time'), r.start_time && app.fmtDate(r.start_time)),
        field(RL('stop_time'), r.stop_time && app.fmtDate(r.stop_time)),
        field(L('confidence'), r.confidence),
        field(L('createdBy'), r.createdBy?.name),
        field(RL('killChainPhases'), (r.killChainPhases || []).map((k) => k.phase_name).join(', ')),
        field(L('created'), r.created && app.fmtDate(r.created)),
        field(L('modified'), r.modified && app.fmtDate(r.modified)),
        field(L('created_at'), r.created_at && app.fmtDate(r.created_at)),
        field(L('updated_at'), r.updated_at && app.fmtDate(r.updated_at)),
        field('Identifiant', h('code', {}, r.standard_id || r.id))),
      h('div', { class: 'btn-row' },
        h('button', { type: 'button', class: 'btn small', onclick: () => app.exploreQuery({ type: 'stix-core-relationship', where: { all: [{ relationshipType: [r.relationship_type] }, ...(r.from?.entity_type ? [{ from: { type: r.from.entity_type } }] : []), ...(r.to?.entity_type ? [{ to: { type: r.to.entity_type } }] : [])] } }) }, 'Relations du même type dans l’explorateur'),
        h('button', { type: 'button', class: 'btn small', onclick: () => app.exploreQuery({ type: 'Report', where: { contains: { type: 'stix-core-relationship', where: { ids: [r.id] } } } }) }, 'Rapports qui la citent'),
        link ? h('a', { class: 'btn small ghost', href: link, target: '_blank', rel: 'noopener' }, 'Ouvrir dans OpenCTI ↗') : null),
      others.length ? [h('h4', {}, `Relations vers cette relation (${relCount})`),
        h('div', { class: 'ents' }, others.slice(0, 30).map((x) => {
          const o = x.from?.id === r.id ? x.to : x.from;
          return h('button', { type: 'button', class: 'ent', onclick: () => openEntity(x.id, { push: true }) }, `${x.relationship_type} · ${o?.representative?.main || '?'}`, h('small', {}, x.from?.id === r.id ? 'sortante' : 'entrante'));
        }))] : null,
      ...containersBlock(containers, containerCount));
  }

  function entityDetail({ entity: n, relationships, relCount, containers, containerCount }) {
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
      groups.get(k).list.push({ ...other, relId: r.id });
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
        h('div', { class: 'ents' }, g.list.slice(0, 30).map((o) => h('span', { class: 'ent-pair' }, ent(o),
          h('button', { type: 'button', class: 'ent-rel', title: 'Fiche de la relation', 'aria-label': `Fiche de la relation ${g.type} avec ${o.representative?.main || o.id}`, onclick: () => openEntity(o.relId, { push: true }) }, '⇄'))), g.list.length > 30 ? h('span', { class: 'muted' }, `+ ${g.list.length - 30}`) : null))))
        : h('p', { class: 'muted' }, 'Aucune relation.'),
      relCount > relationships.length ? h('p', { class: 'muted' }, `${relationships.length} premières relations affichées.`) : null,
      ...containersBlock(containers, containerCount));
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

  // ---------------------------------------------------------------------------
  // Filtres : la page démarre avec la seule recherche textuelle ; chaque filtre
  // s'ajoute depuis un menu cherchable, puis se retire d'un clic (✕).
  // ---------------------------------------------------------------------------
  const fold = (x) => OD.match.fold(String(x || ''));
  const NAMED_TITLES = { label: 'Libellé', marking: 'Marquage', status: 'Statut', author: 'Auteur' };
  const typeName = (k) => app.noun(k, 2).replace(/^./, (c) => c.toUpperCase());
  const typeKeys = new Map(); // libellé affiché → type OpenCTI

  function kinds() {
    const vocab = OD.LABELS.VOCAB_FIELDS;
    return [
      { key: 'type', title: 'Type d’entité', hint: 'rapports, modes opératoires, pays, observables…', group: 'Fréquents' },
      { key: 'label', title: 'Libellé', hint: 'est, commence par, contient… ou couleur', group: 'Fréquents' },
      { key: 'marking', title: 'Marquage', hint: 'TLP, PAP… ou type, niveau', group: 'Fréquents' },
      { key: 'author', title: 'Auteur', hint: 'organisation, personne ou système qui a créé l’entité', group: 'Fréquents' },
      { key: 'status', title: 'Statut', hint: 'NEW, IN_PROGRESS…', group: 'Fréquents' },
      { key: 'related', title: 'Lié à une entité', hint: 'secteur, pays, mode opératoire, malware… (par une relation)', group: 'Fréquents' },
      { key: 'container', title: 'Contenu dans un rapport', hint: 'rapport, groupement… qui cite l’entité', group: 'Fréquents' },
      { key: 'text', title: 'Texte de la description ou du contenu', hint: 'mot ou expression', group: 'Fréquents' },
      { key: 'since', title: 'Date de création originale', hint: 'depuis le…', group: 'Fréquents' },
      ...Object.keys(vocab).map((k) => ({ key: `attr:${k}`, title: L(k), hint: 'vocabulaire OpenCTI', group: 'Autres attributs' }))
        .sort((a, b) => a.title.localeCompare(b.title, 'fr', { sensitivity: 'base' })),
    ];
  }

  /** Valeurs du filtre « Type d'entité » : les types présents dans les résultats (avec leur nombre), sinon tous. */
  function typeOptions(q) {
    const list = st.facets.length ? st.facets.map((f) => [f.key, f.count]) : app.TYPES.map(([k]) => [k, null]);
    return list.map(([k, n]) => { const label = typeName(k); typeKeys.set(label, k); return { value: label, label, hint: n == null ? null : n.toLocaleString('fr-FR') }; })
      .filter((o) => !q || fold(o.label).includes(fold(q)) || fold(typeKeys.get(o.value)).includes(fold(q)))
      .sort((a, b) => a.label.localeCompare(b.label, 'fr', { sensitivity: 'base' }));
  }

  function filterCard(k) {
    const kind = k.key;
    const card = h('div', { class: 's-filter', 'data-filter': kind });
    let hasValue = () => false;
    let clear = () => {};
    let neg = null;
    let body;
    if (kind === 'type') {
      body = app.picker({ values: [], placeholder: 'choisir des types…', load: async (q) => typeOptions(q),
        onChange: (v) => { st.types = v.map((x) => typeKeys.get(x) || x); run(); } });
      hasValue = () => st.types.length > 0; clear = () => { st.types = []; };
    } else if (NAMED_TITLES[kind]) {
      st.named[kind] = { names: [], match: 'eq', props: {} };
      const nm = st.named[kind];
      let timer;
      const changed = () => { clearTimeout(timer); timer = setTimeout(run, 250); };
      neg = h('label', { class: 'check s-neg' }, h('input', { type: 'checkbox', onchange: (e) => { nm.negate = e.target.checked; run(); } }), 'exclure');
      body = app.namedEditor(kind, nm, changed, { modeToggle: kind === 'label' || kind === 'marking', negated: () => !!nm.negate });
      hasValue = () => (nm.names || []).length > 0 || Object.keys(nm.props || {}).length > 0;
      clear = () => { delete st.named[kind]; };
    } else if (kind === 'related' || kind === 'container') {
      // Entités choisies par leur nom (toute entité pour « lié à », conteneurs pour « contenu dans »)
      const types = kind === 'container' ? ['Container'] : null;
      st.links[kind] = [];
      neg = h('label', { class: 'check s-neg' }, h('input', { type: 'checkbox', onchange: (e) => { st.linkNeg[kind] = e.target.checked; if (st.links[kind].length) run(); } }), 'exclure');
      body = app.picker({ values: [], placeholder: kind === 'container' ? 'chercher un rapport…' : 'chercher un secteur, un pays, un mode opératoire…',
        load: (q) => app.engine.suggest('entity', { search: q, types }), onChange: (v) => { st.links[kind] = v; run(); } });
      hasValue = () => st.links[kind]?.length > 0; clear = () => { delete st.links[kind]; delete st.linkNeg[kind]; };
    } else if (kind === 'text') {
      let timer;
      body = h('input', { type: 'text', placeholder: 'mot ou expression', autocomplete: 'off', 'aria-label': k.title, title: 'Un mot (ou son début), ou une expression exacte',
        oninput: (e) => { clearTimeout(timer); timer = setTimeout(() => { st.text = e.target.value.trim(); run(); }, 400); } });
      hasValue = () => !!st.text; clear = () => { st.text = ''; };
    } else if (kind === 'since') {
      body = h('label', { class: 'check' }, 'depuis le', h('input', { type: 'date', 'aria-label': 'Date de création originale depuis le', onchange: (e) => { st.since = e.target.value; run(); } }));
      hasValue = () => !!st.since; clear = () => { st.since = ''; };
    } else {
      const field = kind.slice(5);
      st.attrs[field] = [];
      body = app.picker({ values: [], placeholder: `${k.title}…`, preload: true, load: (q) => app.engine.suggest('vocabulary', { search: q, category: OD.LABELS.VOCAB_FIELDS[field] }),
        onChange: (v) => { st.attrs[field] = v; run(); }, mode: { get: () => !!st.modes[kind], set: (all) => { st.modes[kind] = all; run(); } } });
      hasValue = () => st.attrs[field]?.length > 0; clear = () => { delete st.attrs[field]; delete st.modes[kind]; };
    }
    const remove = () => {
      const had = hasValue();
      clear();
      st.active = st.active.filter((x) => x !== kind);
      card.remove();
      syncReset();
      if (had) run();
    };
    card.append(h('div', { class: 's-attr-head' }, k.title, h('span', { class: 'btn-row', style: 'gap:6px' }, neg,
      h('button', { type: 'button', 'aria-label': `Retirer le filtre ${k.title}`, title: 'Retirer ce filtre', onclick: remove }, '✕'))), body);
    card._remove = remove;
    return card;
  }

  function addFilter(key) {
    if (st.active.includes(key)) return;
    const k = kinds().find((x) => x.key === key);
    if (!k) return;
    st.active.push(key);
    const card = filterCard(k);
    $('#s-filters').append(card);
    syncReset();
    // On enchaîne directement sur la saisie de la valeur
    setTimeout(() => { const el = card.querySelector('.picker input') || card.querySelector('input[type="text"], input[type="date"]'); if (el) el.focus(); }, 0);
  }

  function syncReset() { $('#s-reset').hidden = !st.active.length; }

  /** Bouton « + Ajouter un filtre » : un menu dont on filtre les entrées en tapant. */
  function addMenu() {
    const root = h('div', { class: 's-add' });
    const input = h('input', { type: 'text', placeholder: 'Chercher un filtre (type, libellé, motivation…)', autocomplete: 'off', 'aria-label': 'Chercher un filtre' });
    const list = h('div', { class: 's-add-list', role: 'listbox' });
    const panel = h('div', { class: 's-add-panel', hidden: true }, input, list);
    const btn = h('button', { type: 'button', class: 'btn small', 'aria-haspopup': 'listbox', onclick: () => (panel.hidden ? open() : close()) }, '+ Ajouter un filtre');
    let items = [], cur = 0;
    function draw() {
      const q = fold(input.value.trim());
      items = kinds().filter((k) => !st.active.includes(k.key) && (!q || fold(`${k.title} ${k.hint}`).includes(q)));
      cur = Math.min(cur, Math.max(0, items.length - 1));
      const out = [];
      let g = null;
      items.forEach((k, i) => {
        if (k.group !== g) { g = k.group; out.push(h('div', { class: 's-add-g' }, g)); }
        out.push(h('button', { type: 'button', role: 'option', class: i === cur ? 'on' : '', onclick: () => pick(k.key) }, h('span', {}, k.title), h('small', {}, k.hint)));
      });
      list.replaceChildren(...(out.length ? out : [h('div', { class: 'muted', style: 'padding:6px 8px' }, 'Aucun filtre correspondant.')]));
    }
    function open() { panel.hidden = false; input.value = ''; cur = 0; draw(); input.focus(); }
    function close() { panel.hidden = true; }
    function pick(key) { close(); addFilter(key); }
    list.addEventListener('mousedown', (e) => e.preventDefault());
    input.addEventListener('input', () => { cur = 0; draw(); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); cur = (cur + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % Math.max(1, items.length); draw(); list.querySelector('.on')?.scrollIntoView({ block: 'nearest' }); }
      else if (e.key === 'Enter') { e.preventDefault(); if (items[cur]) pick(items[cur].key); }
      else if (e.key === 'Escape') { e.preventDefault(); close(); btn.focus(); }
    });
    document.addEventListener('click', (e) => { if (!root.contains(e.target)) close(); });
    root.append(btn, panel);
    return root;
  }

  function init(a) {
    app = a; ({ h, $ } = a);
    $('#s-sort').replaceChildren(...SORTS.map(([v, l]) => h('option', { value: v }, l)));
    let timer;
    $('#s-q').addEventListener('input', (e) => { st.q = e.target.value.trim(); clearTimeout(timer); timer = setTimeout(run, 350); });
    $('#s-form').addEventListener('submit', (e) => { e.preventDefault(); clearTimeout(timer); st.q = $('#s-q').value.trim(); run(); });
    $('#s-sort').addEventListener('change', (e) => { st.sort = e.target.value; run(); });
    $('#s-add').replaceWith(Object.assign(addMenu(), { id: 's-add' }));
    $('#s-reset').addEventListener('click', () => {
      Object.assign(st, { q: '', types: [], attrs: {}, modes: {}, named: {}, since: '', text: '', active: [], links: {}, linkNeg: {} });
      $('#s-filters').replaceChildren();
      $('#s-q').value = '';
      syncReset();
      run();
    });
  }

  OD.search = { init, show, openEntity, run, addFilter };

})(typeof window !== 'undefined' ? window : globalThis);
