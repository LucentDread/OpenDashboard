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
  // Début / fin d'observation : libellés OpenCTI des relations (seules à les porter, avec les événements)
  const L = (k) => OD.LABELS.label(k, ['start_time', 'stop_time'].includes(k) ? 'stix-core-relationship' : null);
  const CHUNK = 60;
  // Taille d'un lot d'identifiants par lien : l'URL grossit d'environ 45 caractères par
  // entité (≈ 7 Ko pour 150). OpenCTI (Node) refuse au-delà de 16 Ko de ligne de requête +
  // en-têtes, cookies compris ; un reverse proxy éventuel devant lui peut être plus strict.
  const BATCH = 150;
  const cap = (x) => (x ? x.charAt(0).toUpperCase() + x.slice(1) : x);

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
  // Attributs propres à certains types (voir OD.fields) : texte, liste, booléen ou nombre.
  const val = (n, k) => (OD.fields ? OD.fields.value(n, k) : n[k]);
  const txt = (v) => (typeof v === 'boolean' ? (v ? 'Oui' : 'Non') : asList(v).join(', '));
  const TYPED_COLUMNS = ['observable_value', 'report_types', 'context', 'note_types', 'severity', 'priority', 'response_types',
    'primary_motivation', 'secondary_motivations', 'resource_level', 'threat_actor_types', 'sophistication', 'roles',
    'malware_types', 'is_family', 'architecture_execution_envs', 'implementation_languages', 'capabilities', 'tool_types', 'tool_version',
    'killChainPhases', 'x_mitre_platforms', 'x_opencti_cvss_base_severity', 'x_opencti_cvss_v4_base_severity', 'x_opencti_cisa_kev', 'x_opencti_cwe',
    'pattern_type', 'indicator_types', 'x_opencti_main_observable_type', 'x_opencti_detection',
    'infrastructure_types', 'incident_type', 'source', 'channel_types', 'narrative_types', 'event_types',
    'x_opencti_organization_type', 'x_opencti_reliability',
    'vendor', 'version', 'x_opencti_product', 'cpe', 'languages', 'mime_type', 'rir', 'account_type', 'issuer', 'is_self_signed', 'signature_algorithm'];
  TYPED_COLUMNS.forEach((k) => { COLUMNS[k] = { sort: (n) => txt(val(n, k)).toLowerCase(), cell: (n) => txt(val(n, k)) || '—' }; });
  ['likelihood', 'x_opencti_score', 'x_opencti_cvss_base_score'].forEach((k) => {
    COLUMNS[k] = { cls: 'num', sort: (n) => (n[k] ?? -1), cell: (n) => (n[k] ?? '—') };
  });
  // Relations : type, source, cible (nom affiché de chaque extrémité, ou « relation <type> »)
  const endName = (x) => (!x ? '—' : x.representative?.main || (x.relationship_type ? `relation ${x.relationship_type}` : x.id));
  COLUMNS.relationship_type = { sort: (n) => n.relationship_type || '', cell: (n, app) => app.h('span', { class: 'etype' }, n.relationship_type || '—') };
  for (const end of ['from', 'to']) {
    COLUMNS[end] = {
      cls: 'name', sort: (n) => endName(n[end]).toLowerCase(),
      cell: (n, app) => [endName(n[end]), n[end]?.entity_type ? app.h('small', {}, n[end].entity_type) : null],
    };
  }
  [...OD.LABELS.DATE_FIELDS, 'start_time', 'stop_time'].forEach((k) => {
    COLUMNS[k] = { cls: 'date', sort: (n) => n[k] || '', cell: (n, app) => app.fmtDate(n[k]) };
  });
  const COLUMN_KEYS = ['name', 'entity_type', 'createdBy', 'objectLabel', 'objectMarking', 'status', 'confidence',
    'created', 'published', 'created_at', 'updated_at', 'modified', 'first_seen', 'last_seen',
    'description', 'aliases', 'x_mitre_id', ...TYPED_COLUMNS, 'likelihood', 'x_opencti_score', 'x_opencti_cvss_base_score',
    'relationship_type', 'from', 'to', 'start_time', 'stop_time'];
  const isRelation = (n) => !!n.relationship_type && !!(n.from || n.to);

  /** Colonnes par défaut : celles du tableau historique, plus le statut s'il y en a. */
  function defaultColumns(items, { dateField = 'created', compact = false } = {}) {
    const withStatus = items.some((n) => n.status);
    // Relations : mêmes colonnes que la page Relations d'OpenCTI
    if (items.length && items.every(isRelation)) {
      return compact ? ['from', 'relationship_type', 'to']
        : ['from', 'relationship_type', 'to', 'start_time', 'stop_time', 'confidence', 'createdBy', 'objectMarking', dateField === 'created' ? 'created_at' : dateField];
    }
    if (compact) return ['name', 'entity_type', 'objectMarking', ...(withStatus ? ['status'] : [])];
    return ['name', 'entity_type', 'createdBy', 'objectLabel', 'objectMarking', ...(withStatus ? ['status'] : []), dateField];
  }

  const states = new Map();
  function stateOf(key) {
    if (!key) return { sort: null, selected: new Set(), shown: CHUNK, scroll: 0 };
    if (!states.has(key)) states.set(key, { sort: null, selected: new Set(), shown: CHUNK, scroll: 0, sig: null });
    return states.get(key);
  }

  /**
   * Page de liste OpenCTI 6.7 de chaque type : c'est là que les actions en masse propres au
   * type sont proposées (statut, rapports…). Types absents → Données → Entités (générique).
   */
  const TYPE_PAGES = {
    'Report': 'analyses/reports', 'Grouping': 'analyses/groupings', 'Note': 'analyses/notes',
    'Malware-Analysis': 'analyses/malware_analyses',
    'Case-Incident': 'cases/incidents', 'Case-Rfi': 'cases/rfis', 'Case-Rft': 'cases/rfts',
    'Task': 'cases/tasks', 'Feedback': 'cases/feedbacks',
    'Incident': 'events/incidents', 'Observed-Data': 'events/observed_data',
    'Indicator': 'observations/indicators', 'Infrastructure': 'observations/infrastructures',
    'Campaign': 'threats/campaigns', 'Intrusion-Set': 'threats/intrusion_sets',
    'Threat-Actor-Group': 'threats/threat_actors_group', 'Threat-Actor-Individual': 'threats/threat_actors_individual',
    'Channel': 'arsenal/channels', 'Malware': 'arsenal/malwares', 'Tool': 'arsenal/tools', 'Vulnerability': 'arsenal/vulnerabilities',
    'Attack-Pattern': 'techniques/attack_patterns', 'Course-Of-Action': 'techniques/courses_of_action',
    'Data-Component': 'techniques/data_components', 'Data-Source': 'techniques/data_sources', 'Narrative': 'techniques/narratives',
    'Event': 'entities/events', 'Individual': 'entities/individuals', 'Organization': 'entities/organizations',
    'Sector': 'entities/sectors', 'Security-Platform': 'entities/security_platforms', 'System': 'entities/systems',
    'Administrative-Area': 'locations/administrative_areas', 'City': 'locations/cities', 'Country': 'locations/countries',
    'Position': 'locations/positions', 'Region': 'locations/regions',
  };
  // Observables : une seule page de liste, filtrable (Observations → Observables).
  for (const t of ['Software', 'IPv4-Addr', 'IPv6-Addr', 'Domain-Name', 'Hostname', 'Url', 'StixFile', 'Email-Addr', 'Email-Message', 'Autonomous-System', 'Mac-Addr', 'Windows-Registry-Key', 'Directory', 'Process', 'Network-Traffic', 'User-Account', 'User-Agent', 'Mutex', 'X509-Certificate', 'Cryptocurrency-Wallet', 'Cryptographic-Key', 'Bank-Account', 'Credential', 'Payment-Card', 'Phone-Number', 'Text', 'Tracking-Number', 'Media-Content', 'Persona']) TYPE_PAGES[t] = 'observations/observables';
  TYPE_PAGES.Artifact = 'observations/artifacts';
  const GENERIC_PAGE = 'data/entities';
  const REL_PAGE = 'data/relationships'; // Données → Relations

  /**
   * Liens vers les pages de liste OpenCTI filtrées sur ces entités : un groupe par page
   * (type), découpé en lots de BATCH identifiants. → [{ url, type, page, count, from, to }]
   * type = null pour la page générique (types sans page dédiée, mélangés).
   */
  function openctiLinks(app, items) {
    // Un lien par page de liste (les observables de tous types partagent la leur).
    const groups = new Map(); // page → { ids, types }
    for (const it of items) {
      const page = isRelation(it) ? REL_PAGE : (it.entity_type && TYPE_PAGES[it.entity_type]) || GENERIC_PAGE;
      if (!groups.has(page)) groups.set(page, { ids: [], types: new Set() });
      groups.get(page).ids.push(it.id);
      groups.get(page).types.add(it.entity_type);
    }
    const out = [];
    for (const [page, { ids, types }] of groups) {
      const type = page !== GENERIC_PAGE && page !== REL_PAGE && types.size === 1 ? [...types][0] : null;
      for (let i = 0; i < ids.length; i += BATCH) {
        const part = ids.slice(i, i + BATCH);
        // Clé internal_id, PAS ids : la page de liste affiche bien un filtre ids, mais la barre
        // d'actions en masse d'OpenCTI 6.7 (DataTableToolBar.submitTask) le retire du filtre de
        // la tâche quand on « sélectionne tout » → la tâche visait TOUTES les entités du type.
        // internal_id fait partie des clés jamais nettoyées (notCleanableFilterKeys) et c'est
        // celle qu'emploie le serveur pour les exclusions de tâche (buildQueryFilters).
        const filters = { mode: 'and', filters: [{ key: 'internal_id', values: part, operator: 'eq', mode: 'or' }], filterGroups: [] };
        const url = app.openctiUrl(`/dashboard/${page}?filters=${encodeURIComponent(JSON.stringify(filters))}`);
        if (url) out.push({ url, type: type || null, page, count: ids.length, from: i + 1, to: i + part.length });
      }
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
      const rels = items.length > 0 && items.every(isRelation);
      const n = st.selected.size;
      const count = h('span', { class: 'dtable-count' },
        `${items.length.toLocaleString('fr-FR')} ${rels ? 'relation' : 'entité'}${items.length > 1 ? 's' : ''}`,
        rendered < rows.length ? ` · ${rendered.toLocaleString('fr-FR')} affichée${rendered > 1 ? 's' : ''}` : '');
      if (!selectable || !n) { bar.replaceChildren(count); return; }
      const links = openctiLinks(app, items.filter((x) => st.selected.has(x.id)));
      const single = links.length === 1;
      const label = (l) => {
        const what = l.type ? cap(app.noun ? app.noun(l.type, l.count) : l.type) : l.page === 'observations/observables' ? 'Observables' : l.page === REL_PAGE ? 'Relations' : 'Autres entités';
        const range = l.count > BATCH ? ` ${l.from}–${l.to}` : '';
        return single ? `Ouvrir dans OpenCTI ↗` : `${what}${range} (${(l.to - l.from + 1).toLocaleString('fr-FR')}) ↗`;
      };
      const tip = (l) => l.type
        ? `Page « ${cap(app.noun ? app.noun(l.type) : l.type)} » d’OpenCTI filtrée sur la sélection : actions en masse propres à ce type (statut…)`
        : l.page === 'observations/observables' ? 'Observations → Observables dans OpenCTI, filtrée sur la sélection'
          : l.page === REL_PAGE ? 'Données → Relations dans OpenCTI, filtrée sur la sélection'
          : 'Données → Entités dans OpenCTI (types sans page dédiée), filtrée sur la sélection';
      const actions = links.length
        ? links.slice(0, 8).map((l) => h('a', { class: 'btn small primary', href: l.url, target: '_blank', rel: 'noopener', title: tip(l) }, label(l)))
        : [h('button', { type: 'button', class: 'btn small', disabled: 'disabled', title: 'Disponible avec une instance OpenCTI (Réglages)' }, 'Ouvrir dans OpenCTI ↗')];
      bar.replaceChildren(...[count,
        h('span', { class: 'dtable-sel' }, `${n.toLocaleString('fr-FR')} sélectionnée${n > 1 ? 's' : ''}`),
        ...actions,
        links.length > 8 ? h('span', { class: 'muted' }, `+ ${links.length - 8} liens`) : null,
        h('button', { type: 'button', class: 'btn small ghost', onclick: () => { st.selected.clear(); wrap.replaceWith(render({ app, items, columns, stateKey, onOpen, selectable, emptyText })); } }, 'Effacer'),
      ].filter(Boolean));
    }
    syncAllBox();
    renderBar();

    scroll.append(h('table', {}, h('thead', {}, head), tbody));
    wrap.append(scroll, bar);
    return wrap;
  }

  OD.table = { COLUMNS, COLUMN_KEYS, BATCH, TYPE_PAGES, defaultColumns, render, openctiLinks, _states: states };
})(typeof window !== 'undefined' ? window : globalThis);
