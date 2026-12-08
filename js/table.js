/*
 * OpenDashboard — tableau d'entités (widget Liste, résultats de l'explorateur).
 *
 * - colonnes au choix, dans l'ordre voulu (catalogue COLUMNS) ;
 * - toutes les entités de la requête, ajoutées au DOM par paquets au fil du
 *   défilement (les données sont déjà en mémoire : seul le rendu est progressif,
 *   ce qui garde la page légère même avec des milliers de lignes) ;
 * - tri par clic sur l'en-tête ;
 * - cases à cocher et ouverture de la sélection dans OpenCTI
 *   (Données → Entités, filtrée sur ces identifiants) pour les modifications en masse.
 *
 * L'état (tri, sélection, nombre de lignes rendues, défilement) est gardé par
 * clé : un widget redessiné (redimensionnement) le retrouve.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  const L = (k) => OD.LABELS.label(k);
  const CHUNK = 60;
  // Taille d'un lot d'identifiants par lien : l'URL grossit d'environ 45 caractères par
  // entité, et un nginx par défaut refuse les lignes de requête de plus de 8 Ko.
  const BATCH = 150;

  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const nameOf = (n) => n.name || n.representative?.main || n.id;
  const chip = (h, l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value);

  // key → { cell(n, app) : contenu, sort(n) : valeur de tri, cls : classe de la cellule }
  const COLUMNS = {
    name: {
      cls: 'name', sort: (n) => nameOf(n).toLowerCase(),
      cell: (n, app) => [nameOf(n), n.aliases && n.aliases.length ? app.h('small', {}, n.aliases.join(', ')) : n.x_mitre_id ? app.h('small', {}, n.x_mitre_id) : null],
    },
    entity_type: { sort: (n) => n.entity_type, cell: (n, app) => app.h('span', { class: 'etype' }, n.entity_type) },
    createdBy: { sort: (n) => (n.createdBy?.name || '').toLowerCase(), cell: (n) => n.createdBy?.name || '—' },
    objectLabel: {
      sort: (n) => (n.objectLabel || []).map((l) => l.value).sort().join(','),
      cell: (n, app) => app.h('div', { class: 'chips' }, (n.objectLabel || []).map((l) => chip(app.h, l))),
    },
    objectMarking: {
      sort: (n) => (n.objectMarking || []).map((m) => m.definition).sort().join(','),
      cell: (n, app) => app.h('div', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip)),
    },
    status: { sort: (n) => n.status?.template?.name || '', cell: (n, app) => app.statusChip(n.status) || '—' },
    confidence: { cls: 'num', sort: (n) => (n.confidence ?? -1), cell: (n) => (n.confidence ?? '—') },
    description: {
      cls: 'desc', sort: (n) => (n.description || '').toLowerCase(),
      cell: (n) => { const d = n.description || ''; return d ? (d.length > 160 ? `${d.slice(0, 159)}…` : d) : '—'; },
    },
    aliases: { sort: (n) => asList(n.aliases || n.x_opencti_aliases).join(', '), cell: (n) => asList(n.aliases || n.x_opencti_aliases).join(', ') || '—' },
    x_mitre_id: { sort: (n) => n.x_mitre_id || '', cell: (n) => n.x_mitre_id || '—' },
  };
  ['report_types', 'malware_types', 'tool_types', 'threat_actor_types'].forEach((k) => {
    COLUMNS[k] = { sort: (n) => asList(n[k]).join(','), cell: (n) => asList(n[k]).join(', ') || '—' };
  });
  ['primary_motivation', 'resource_level'].forEach((k) => { COLUMNS[k] = { sort: (n) => n[k] || '', cell: (n) => n[k] || '—' }; });
  OD.LABELS.DATE_FIELDS.forEach((k) => {
    COLUMNS[k] = { cls: 'date', sort: (n) => n[k] || '', cell: (n, app) => app.fmtDate(n[k]) };
  });
  const COLUMN_KEYS = ['name', 'entity_type', 'createdBy', 'objectLabel', 'objectMarking', 'status', 'confidence',
    'created', 'published', 'created_at', 'updated_at', 'modified', 'first_seen', 'last_seen',
    'description', 'aliases', 'x_mitre_id', 'report_types', 'malware_types', 'tool_types', 'threat_actor_types', 'primary_motivation', 'resource_level'];

  /** Colonnes par défaut : celles du tableau historique, plus le statut s'il y en a. */
  function defaultColumns(items, { dateField = 'created', compact = false } = {}) {
    const withStatus = items.some((n) => n.status);
    if (compact) return ['name', 'entity_type', 'objectMarking', ...(withStatus ? ['status'] : [])];
    return ['name', 'entity_type', 'createdBy', 'objectLabel', 'objectMarking', ...(withStatus ? ['status'] : []), dateField];
  }

  const states = new Map();
  function stateOf(key) {
    if (!key) return { sort: null, selected: new Set(), shown: CHUNK, scroll: 0 };
    if (!states.has(key)) states.set(key, { sort: null, selected: new Set(), shown: CHUNK, scroll: 0, sig: null });
    return states.get(key);
  }

  /** Liens « Données → Entités » d'OpenCTI filtrés sur ces identifiants, par lots. */
  function openctiLinks(app, ids) {
    const out = [];
    for (let i = 0; i < ids.length; i += BATCH) {
      const part = ids.slice(i, i + BATCH);
      const filters = { mode: 'and', filters: [{ key: 'ids', values: part, operator: 'eq', mode: 'or' }], filterGroups: [] };
      const url = app.openctiUrl(`/dashboard/data/entities?filters=${encodeURIComponent(JSON.stringify(filters))}`);
      if (url) out.push({ url, from: i + 1, to: i + part.length });
    }
    return out;
  }

  /**
   * items : entités ; columns : clés (défaut : defaultColumns) ; stateKey : clé de l'état gardé ;
   * onOpen(n) : clic sur une ligne ; selectable : cases à cocher (défaut true).
   */
  function render({ app, items, columns, stateKey, onOpen, selectable = true, emptyText = 'Aucune entité ne correspond.' }) {
    const { h } = app;
    if (!items.length) return h('div', { class: 'empty' }, emptyText);
    const cols = (columns && columns.length ? columns : defaultColumns(items)).filter((k) => COLUMNS[k]);
    const st = stateOf(stateKey);
    // Nouvelles données (autre requête, rafraîchissement) : on garde la sélection des entités encore présentes.
    const sig = `${items.length}:${items[0].id}:${items[items.length - 1].id}`;
    if (st.sig !== sig) {
      const ids = new Set(items.map((n) => n.id));
      st.selected = new Set([...st.selected].filter((id) => ids.has(id)));
      if (st.sig !== null) { st.shown = CHUNK; st.scroll = 0; }
      st.sig = sig;
    }

    let rows = items;
    if (st.sort && COLUMNS[st.sort.key]) {
      const f = COLUMNS[st.sort.key].sort;
      const dir = st.sort.dir === 'asc' ? 1 : -1;
      rows = items.slice().sort((a, b) => {
        const x = f(a), y = f(b);
        return (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), 'fr')) * dir;
      });
    }

    const wrap = h('div', { class: 'dtable' });
    const scroll = h('div', { class: 'dtable-scroll' });
    const tbody = h('tbody', {});
    const bar = h('div', { class: 'dtable-bar' });
    let rendered = 0;

    const allBox = selectable ? h('input', { type: 'checkbox', 'aria-label': 'Tout sélectionner' }) : null;
    const syncAllBox = () => {
      if (!allBox) return;
      const n = st.selected.size;
      allBox.checked = n > 0 && n === items.length;
      allBox.indeterminate = n > 0 && n < items.length;
    };
    if (allBox) {
      allBox.addEventListener('change', () => {
        if (allBox.checked) items.forEach((n) => st.selected.add(n.id)); else st.selected.clear();
        tbody.querySelectorAll('input[type=checkbox]').forEach((b) => { b.checked = allBox.checked; b.closest('tr').classList.toggle('sel', allBox.checked); });
        renderBar();
      });
    }

    const head = h('tr', {},
      selectable ? h('th', { class: 'ck' }, allBox) : null,
      cols.map((k) => {
        const on = st.sort && st.sort.key === k;
        const th = h('th', { class: `sortable${on ? ' on' : ''}`, scope: 'col', 'aria-sort': on ? (st.sort.dir === 'asc' ? 'ascending' : 'descending') : 'none' },
          h('button', { type: 'button', title: 'Trier' }, L(k), on ? h('span', { class: 'arrow' }, st.sort.dir === 'asc' ? '▲' : '▼') : null));
        th.firstChild.addEventListener('click', () => {
          st.sort = !on ? { key: k, dir: COLUMNS[k].cls === 'date' || k === 'confidence' ? 'desc' : 'asc' } : st.sort.dir === 'asc' ? { key: k, dir: 'desc' } : null;
          st.scroll = 0;
          wrap.replaceWith(render({ app, items, columns, stateKey, onOpen, selectable, emptyText }));
        });
        return th;
      }));

    function row(n) {
      const box = selectable ? h('input', { type: 'checkbox', 'aria-label': `Sélectionner ${nameOf(n)}`, checked: st.selected.has(n.id) }) : null;
      const tr = h('tr', { class: `${onOpen ? 'link' : ''}${st.selected.has(n.id) ? ' sel' : ''}` },
        selectable ? h('td', { class: 'ck' }, box) : null,
        cols.map((k) => h('td', { class: COLUMNS[k].cls || null }, COLUMNS[k].cell(n, app))));
      if (box) {
        box.addEventListener('click', (e) => e.stopPropagation());
        box.addEventListener('change', () => {
          if (box.checked) st.selected.add(n.id); else st.selected.delete(n.id);
          tr.classList.toggle('sel', box.checked);
          syncAllBox(); renderBar();
        });
      }
      if (onOpen) tr.addEventListener('click', (e) => { if (!e.target.closest('a,button,input')) onOpen(n); });
      return tr;
    }

    const sentinel = h('tr', { class: 'dtable-more' }, h('td', { colspan: String(cols.length + (selectable ? 1 : 0)) }, 'Chargement des lignes suivantes…'));
    function more(target) {
      const end = Math.min(rows.length, Math.max(target, rendered + 1));
      const frag = document.createDocumentFragment();
      for (; rendered < end; rendered++) frag.append(row(rows[rendered]));
      sentinel.before(frag);
      st.shown = Math.max(st.shown, rendered);
      if (rendered >= rows.length) sentinel.remove();
      renderBar();
    }
    tbody.append(sentinel);
    more(Math.max(CHUNK, st.shown));

    if (rendered < rows.length && typeof IntersectionObserver !== 'undefined') {
      const io = new IntersectionObserver((entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        more(rendered + CHUNK);
        if (rendered >= rows.length) io.disconnect();
      }, { root: scroll, rootMargin: '200px 0px' });
      io.observe(sentinel);
    }
    scroll.addEventListener('scroll', () => { st.scroll = scroll.scrollTop; }, { passive: true });
    requestAnimationFrame(() => { if (st.scroll) scroll.scrollTop = st.scroll; });

    function renderBar() {
      const n = st.selected.size;
      const count = h('span', { class: 'dtable-count' },
        `${items.length.toLocaleString('fr-FR')} entité${items.length > 1 ? 's' : ''}`,
        rendered < rows.length ? ` · ${rendered.toLocaleString('fr-FR')} affichée${rendered > 1 ? 's' : ''}` : '');
      if (!selectable || !n) { bar.replaceChildren(count); return; }
      const ids = items.filter((x) => st.selected.has(x.id)).map((x) => x.id);
      const links = openctiLinks(app, ids);
      const actions = links.length
        ? links.slice(0, 8).map((l) => h('a', { class: 'btn small primary', href: l.url, target: '_blank', rel: 'noopener',
          title: 'Données → Entités dans OpenCTI, filtrée sur la sélection : cochez-y les lignes pour les modifier en masse' },
        links.length > 1 ? `OpenCTI ${l.from}–${l.to} ↗` : 'Ouvrir dans OpenCTI ↗'))
        : [h('button', { type: 'button', class: 'btn small', disabled: 'disabled', title: 'Disponible avec une instance OpenCTI (Réglages)' }, 'Ouvrir dans OpenCTI ↗')];
      bar.replaceChildren(...[count,
        h('span', { class: 'dtable-sel' }, `${n.toLocaleString('fr-FR')} sélectionnée${n > 1 ? 's' : ''}`),
        ...actions,
        links.length > 8 ? h('span', { class: 'muted' }, `+ ${links.length - 8} lots`) : null,
        h('button', { type: 'button', class: 'btn small ghost', onclick: () => { st.selected.clear(); wrap.replaceWith(render({ app, items, columns, stateKey, onOpen, selectable, emptyText })); } }, 'Effacer'),
      ].filter(Boolean));
    }
    syncAllBox();
    renderBar();

    scroll.append(h('table', {}, h('thead', {}, head), tbody));
    wrap.append(scroll, bar);
    return wrap;
  }

  OD.table = { COLUMNS, COLUMN_KEYS, BATCH, defaultColumns, render, openctiLinks, _states: states };
})(typeof window !== 'undefined' ? window : globalThis);
