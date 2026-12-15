/*
 * OpenDashboard — socle de l'interface : constructeur de requêtes (explorateur),
 * journal GraphQL, réglages et routage. Les tableaux de bord (js/dash.js) et la
 * recherche (js/search.js) s'appuient sur OD.app. graphql-js (vendor/) ne sert qu'au mock.
 */
(function () {
  'use strict';
  const OD = window.OD;
  // graphql-js (mock uniquement) : copie locale dans vendor/, aucun accès réseau.
  const GRAPHQL_LOCAL = 'vendor/graphql-16.9.0.min.js';
  function loadGraphql() {
    if (window.graphql && window.graphql.buildSchema) return Promise.resolve(window.graphql);
    return new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = GRAPHQL_LOCAL;
      s.onload = () => (window.graphql ? resolve(window.graphql) : reject(new Error('graphql absent')));
      s.onerror = () => reject(new Error(`${GRAPHQL_LOCAL} introuvable`));
      document.head.append(s);
    });
  }

  // ---------------------------------------------------------------------------
  // Utilitaires
  // ---------------------------------------------------------------------------
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  function h(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k === 'style') e.setAttribute('style', v);
      else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'value') e.value = v;
      else if (k === 'checked') e.checked = !!v;
      else e.setAttribute(k, v === true ? '' : v);
    }
    kids.flat(Infinity).forEach((c) => { if (c !== null && c !== undefined && c !== false) e.append(c.nodeType ? c : String(c)); });
    return e;
  }
  const store = {
    get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* stockage indisponible */ } },
    del(k) { try { localStorage.removeItem(k); } catch { /* idem */ } },
  };
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const asList = OD.dsl.asList;
  const fmtDate = (d) => (d ? new Date(d).toLocaleDateString('fr-FR', { year: 'numeric', month: 'short', day: '2-digit' }) : '—');
  const parseList = (s) => String(s || '').split(',').map((x) => x.trim()).filter(Boolean);
  let toastTimer;
  function toast(msg) {
    let t = $('.toast');
    if (!t) { t = h('div', { class: 'toast', role: 'status' }); document.body.append(t); }
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 2600);
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast('Copié dans le presse-papiers'); return true; } catch { /* repli ci-dessous */ }
    // navigator.clipboard n'existe qu'en contexte sécurisé (https, localhost) : page en http
    // ouverte depuis un autre poste → ancienne méthode, toujours prise en charge.
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
    document.body.append(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    ta.remove();
    toast(ok ? 'Copié dans le presse-papiers' : 'Copie refusée par le navigateur : sélectionnez le texte manuellement');
    return ok;
  }

  // ---------------------------------------------------------------------------
  // Vocabulaire OpenCTI
  // ---------------------------------------------------------------------------
  const RAW_TYPES = [
    ['Intrusion-Set', 'Modes opératoires (Intrusion-Set)'],
    ['Threat-Actor-Group', 'Acteurs de la menace (groupe)'],
    ['Campaign', 'Campagnes'],
    ['Malware', 'Malwares'],
    ['Tool', 'Outils'],
    ['Attack-Pattern', 'Techniques (Attack-Pattern)'],
    ['Threat-Actor-Individual', 'Acteurs de la menace (individu)'],
    ['Vulnerability', 'Vulnérabilités'],
    ['Indicator', 'Indicateurs'],
    ['Infrastructure', 'Infrastructures'],
    ['Incident', 'Incidents'],
    ['Course-Of-Action', 'Contre-mesures'],
    ['Channel', 'Canaux'],
    ['Narrative', 'Narratifs'],
    ['Event', 'Événements'],
    ['Report', 'Rapports'],
    ['Grouping', 'Groupings'],
    ['Note', 'Notes'],
    ['Case-Incident', 'Cas (incident)'],
    ['Opinion', 'Opinions'],
    ['Observed-Data', 'Données observées'],
    ['Case-Rfi', 'Demandes d’information'],
    ['Case-Rft', 'Demandes de retrait'],
    ['Feedback', 'Commentaires'],
    ['Task', 'Tâches'],
    ['Language', 'Langues'],
    ['Data-Component', 'Composants de données'],
    ['Data-Source', 'Sources de données'],
    ['Malware-Analysis', 'Analyses de code malveillant'],
    ['System', 'Systèmes'],
    ['SecurityPlatform', 'Plateformes de sécurité'],
    ['Position', 'Positions'],
    ['Administrative-Area', 'Zones'],
    ['Location', 'Tous lieux'],
    ['Container', 'Tous conteneurs'],
    ['Country', 'Pays'],
    ['Region', 'Régions'],
    ['City', 'Villes'],
    ['Sector', 'Secteurs'],
    ['Organization', 'Organisations'],
    ['Individual', 'Individus'],
    ['Identity', 'Identités'],
    ['Stix-Domain-Object', 'Toutes entités (SDO)'],
    // Observables
    ['Software', 'Logiciels (observable)'],
    ['IPv4-Addr', 'Adresses IPv4 (observable)'],
    ['IPv6-Addr', 'Adresses IPv6 (observable)'],
    ['Domain-Name', 'Noms de domaine (observable)'],
    ['Hostname', 'Noms d’hôte (observable)'],
    ['Url', 'URL (observable)'],
    ['StixFile', 'Fichiers (observable)'],
    ['Email-Addr', 'Adresses e-mail (observable)'],
    ['Autonomous-System', 'Systèmes autonomes (observable)'],
    ['Mac-Addr', 'Adresses MAC (observable)'],
    ['Windows-Registry-Key', 'Clés de registre (observable)'],
    ['User-Account', 'Comptes utilisateur (observable)'],
    ['Cryptocurrency-Wallet', 'Portefeuilles de cryptomonnaie (observable)'],
    ['X509-Certificate', 'Certificats X.509 (observable)'],
    ['Artifact', 'Artefacts (observable)'],
    ['Bank-Account', 'Comptes bancaires (observable)'],
    ['Credential', 'Informations d’identification (observable)'],
    ['Cryptographic-Key', 'Clés cryptographiques (observable)'],
    ['Directory', 'Dossiers (observable)'],
    ['Email-Message', 'Mails (observable)'],
    ['Email-Mime-Part-Type', 'Mails - Parties MIME (observable)'],
    ['Media-Content', 'Contenus média (observable)'],
    ['Mutex', 'Mutex (observable)'],
    ['Network-Traffic', 'Trafic réseau (observable)'],
    ['Payment-Card', 'Cartes de paiement (observable)'],
    ['Persona', 'Personas (observable)'],
    ['Phone-Number', 'Numéros de téléphone (observable)'],
    ['Process', 'Processus (observable)'],
    ['Text', 'Textes (observable)'],
    ['Tracking-Number', 'Numéros de suivi (observable)'],
    ['User-Agent', 'User agents (observable)'],
    ['Windows-Registry-Value-Type', 'Clés de reg. Windows - Valeurs (observable)'],
    ['Stix-Cyber-Observable', 'Tous observables'],
    ['Stix-Core-Object', 'Toutes entités et observables'],
  ];
  // Ordre alphabétique (français), observables regroupés à la fin (groupe « Observables » des listes).
  const collator = new Intl.Collator('fr', { sensitivity: 'base', numeric: true });
  const OBS_TYPES = new Set(OD.types ? OD.types.expandTypes(['Stix-Cyber-Observable']).concat('Stix-Cyber-Observable', 'Stix-Core-Object') : []);
  const byGroupThenAlpha = (list) => list.slice().sort((a, b) => (a[2] ? 1 : 0) - (b[2] ? 1 : 0) || collator.compare(a[1], b[1]));
  const TYPES = byGroupThenAlpha(RAW_TYPES.map(([v, l]) => (OBS_TYPES.has(v) || / \(observable\)$/.test(l) ? [v, l, 'Observables'] : [v, l])));
  const noun = (t, n = 2) => OD.phrase.noun(t, n === 1 ? 1 : 2);
  const phrase = (q) => OD.phrase.query(q, { html: true });
  // Relations elles-mêmes (page Relations d'OpenCTI) : type de requête à part, en fin de liste.
  const REL = OD.rel.TYPE;
  const isRel = (t) => t === REL;
  const QUERY_TYPES = [...TYPES, [REL, 'Toutes les relations', 'Relations']];
  const typeLabel = (t) => QUERY_TYPES.find(([v]) => v === t)?.[1] || t;
  const CONTAINER_TYPES = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task', 'Container'];
  // Libellés : js/labels.js (mêmes noms que dans OpenCTI)
  const L = OD.LABELS.label;
  const FIELDS = ['name', 'alias', 'description', 'content', 'confidence', 'created', 'published', 'created_at', 'updated_at', 'modified',
    'first_seen', 'last_seen', 'primary_motivation', 'report_types', 'x_mitre_id', 'malware_types', 'resource_level', 'tool_types',
    'threat_actor_types', 'context', 'entity_type'].map((k) => [k, L(k)]);
  const OBS_FIELDS = ['value', 'x_opencti_score', 'vendor', 'version', 'cpe'];
  FIELDS.push(...OBS_FIELDS.map((k) => [k, L(k), 'Observables']));
  FIELDS.splice(0, FIELDS.length, ...byGroupThenAlpha(FIELDS));
  // Champs à valeurs ouvertes (vocabulaires OpenCTI) → catégorie de vocabulaire
  const VOCAB_FIELDS = OD.LABELS.VOCAB_FIELDS;
  const DATE_KEYS = new Set(['created', 'published', 'created_at', 'modified', 'updated_at', 'first_seen', 'last_seen']);
  const OPS = [
    ['eq', 'est'], ['not_eq', 'n’est pas'], ['contains', 'contient'], ['not_contains', 'ne contient pas'],
    ['starts_with', 'commence par'], ['ends_with', 'finit par'], ['gt', '>'], ['gte', '≥'], ['lt', '<'], ['lte', '≤'],
    ['nil', 'est vide'], ['not_nil', 'est renseigné'],
  ];
  const OP_LABEL = Object.fromEntries(OPS);
  // Description et contenu principal : recherche plein texte uniquement (voir OD.text dans engine.js).
  const TEXT_OPS = [['contains', 'contient le texte'], ['not_contains', 'ne contient pas le texte'], ['nil', 'est vide'], ['not_nil', 'est renseigné']];
  const isText = (f) => OD.text.TEXT_FIELDS.has(f);
  // Opérateurs de recherche textuelle : saisie d'un terme par ligne.
  const TERM_OPS = new Set(['contains', 'not_contains', 'starts_with', 'ends_with', 'not_starts_with', 'not_ends_with', 'search']);
  const DATE_OPS = { gt: 'après le', gte: 'à partir du', lt: 'avant le', lte: 'jusqu’au' };
  // Opérateurs selon la nature du champ (filterKeysSchema d'OpenCTI)
  const NUM_OPS = [['eq', '='], ['not_eq', '≠'], ['gt', '>'], ['gte', '≥'], ['lt', '<'], ['lte', '≤'], ['nil', 'est vide'], ['not_nil', 'est renseigné']];
  const DATE_FIELD_OPS = [['gte', 'à partir du'], ['gt', 'après le'], ['lte', 'jusqu’au'], ['lt', 'avant le'], ['eq', 'le'], ['nil', 'est vide'], ['not_nil', 'est renseignée']];
  const BOOL_OPS = [['eq', 'est'], ['nil', 'est vide'], ['not_nil', 'est renseigné']];
  const VOCAB_OPS = [['eq', 'est'], ['not_eq', 'n’est pas'], ['nil', 'est vide'], ['not_nil', 'est renseigné']];
  const DEFAULT_OP = { date: 'gte', integer: 'gte', float: 'gte', boolean: 'eq', vocabulary: 'eq', text: 'contains', string: 'contains' };
  /** Nature d'un champ pour ce type : date, integer, float, boolean, vocabulary, text, string. */
  function kindOf(field, ctxType) {
    if (DATE_KEYS.has(field)) return 'date';
    if (isText(field)) return 'text';
    if (VOCAB_FIELDS[field]) return 'vocabulary';
    return OD.fields.kind(field, [ctxType]) || 'string';
  }
  const opsFor = (kind) => ({ date: DATE_FIELD_OPS, integer: NUM_OPS, float: NUM_OPS, boolean: BOOL_OPS, vocabulary: VOCAB_OPS, text: TEXT_OPS }[kind] || OPS);
  /**
   * Champs proposés pour un type : les attributs usuels (FIELDS) puis tous les autres attributs
   * filtrables d'OpenCTI pour ce type (filterKeysSchema), sous « Autres attributs ».
   * Les références (libellés, auteur, marquages…) ont leurs propres conditions.
   */
  function fieldsFor(ctxType, current) {
    const fk = OD.fields.filterable([ctxType]).filter((f) => f.kind !== 'ref');
    const keys = new Set(fk.map((f) => f.key));
    let base;
    if (isRel(ctxType)) base = fk.map((f) => [f.key, f.label]);
    else {
      const usual = new Set(FIELDS.map(([k]) => k));
      base = FIELDS.filter(([k]) => ['name', 'alias', 'entity_type'].includes(k) || keys.has(k) || !OD.filterKeys || OD.fields.applies(k, [ctxType]));
      const extra = fk.filter((f) => !usual.has(f.key)).map((f) => [f.key, f.label, 'Autres attributs (OpenCTI)']);
      base = [...base, ...byGroupThenAlpha(extra)];
    }
    if (current && !base.some(([k]) => k === current)) base.push([current, L(current, ctxType), 'Hors schéma pour ce type']);
    return base;
  }
  /** Types de relation connus (table des relations de l'instance ou embarquée). */
  function relationTypes() {
    const set = new Set(['related-to', 'revoked-by']);
    Object.values(relMap.mapping || {}).forEach((l) => l.forEach((r) => set.add(r)));
    return [...set].sort();
  }

  // Table des relations : copie embarquée (OpenCTI 6.7.7) en attendant celle de l'instance.
  let relMap = { mapping: (OD.relationsMapping || {}).mapping || {}, source: 'embarquée' };
  function loadRelMap() {
    engine.relationsMapping().then((m) => { relMap = m; if (draft) renderBuilder(); }).catch(() => {});
  }

  // ---------------------------------------------------------------------------
  // Réglages et transport
  // ---------------------------------------------------------------------------
  const settings = Object.assign(
    { mode: 'mock', url: '', token: '', remember: false, strategy: 'regardingOf', pageSize: 500, maxItems: 5000 },
    window.OD_CONFIG || {}, // valeurs par défaut du déploiement (config.js)
    store.get('od.settings', {}),
  );
  // Défini par tools/serve.js quand il relaie /graphql (servi avec config.js).
  const relay = window.OD_RELAY || null;
  const transport = new OD.Transport();
  const engine = new OD.Engine(transport);
  let mockPromise = null;

  function applySettings() {
    transport.configure({ mode: settings.mode, url: settings.url, token: settings.token, relay: !!relay });
    Object.assign(engine.options, {
      relatedStrategy: settings.strategy,
      pageSize: Number(settings.pageSize) || 500,
      maxItems: Number(settings.maxItems) || 5000,
    });
    renderSource();
  }

  function saveSettings() {
    const persisted = { ...settings };
    if (!settings.remember) persisted.token = '';
    store.set('od.settings', persisted);
  }

  async function ensureReady() {
    if (settings.mode !== 'mock') return;
    if (!mockPromise) {
      setSource('busy', 'Chargement du mock…');
      mockPromise = (async () => {
        const graphql = await loadGraphql();
        const server = OD.createMockServer(graphql, OD.mockData.build());
        transport.configure({ mock: server });
        return server;
      })();
      mockPromise.then(renderSource, (e) => {
        mockPromise = null;
        setSource('err', 'Mock indisponible');
        toast(`Impossible de charger graphql-js : ${e.message}`);
      });
    }
    await mockPromise;
  }

  function setSource(state, label) {
    $('#source-dot').className = `dot ${state}`;
    $('#source-label').textContent = label;
  }

  function renderSource() {
    if (settings.mode === 'mock') {
      if (!mockPromise) return setSource('', 'Mock');
      mockPromise.then((s) => setSource('ok', `Mock 6.7.7 · ${s.stats.entities} entités · ${s.stats.relationships} relations`)).catch(() => {});
    } else if (relay) {
      setSource('ok', `OpenCTI · relais ${location.host} → ${relay.target}`);
    } else if (!settings.url && /^https?:$/.test(location.protocol)) {
      setSource('ok', `OpenCTI · ${location.host}`);
    } else {
      let host = settings.url;
      try { host = new URL(settings.url).host; } catch { /* URL incomplète */ }
      setSource(settings.url ? 'ok' : 'err', settings.url ? `OpenCTI · ${host}` : 'OpenCTI · URL manquante');
    }
  }

  // ---------------------------------------------------------------------------
  // Routage par onglets
  // ---------------------------------------------------------------------------
  const TABS = ['tableau', 'recherche', 'explorateur', 'journal', 'reglages'];
  function route() {
    const [head, ...rest] = location.hash.slice(1).split('/');
    const tab = TABS.includes(head) ? head : 'tableau';
    const arg = rest.length ? decodeURIComponent(rest.join('/')) : null;
    $$('[data-view]').forEach((s) => { s.hidden = s.dataset.view !== tab; });
    $$('.tabs a').forEach((a) => { if (a.dataset.tab === tab) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
    if (tab === 'journal') renderLog();
    if (tab === 'tableau') OD.dash.show(arg);
    if (tab === 'recherche') OD.search.show(arg);
  }
  function go(tab) { if (location.hash !== `#${tab}`) location.hash = tab; else route(); window.scrollTo({ top: 0 }); }

  // ---------------------------------------------------------------------------
  // Constructeur de requêtes
  // ---------------------------------------------------------------------------
  let draft = null;       // requête en cours d'édition (DSL)
  let lastRun = null;     // dernier résultat de l'explorateur

  const isGroup = (c) => c && (Array.isArray(c.all) || Array.isArray(c.any));
  function normalize(q) {
    if (!q.where) q.where = { all: [] };
    else if (!isGroup(q.where)) q.where = { all: [q.where] };
    return q;
  }

  function cleanCond(c) {
    if (isGroup(c)) {
      const key = c.all ? 'all' : 'any';
      const kids = c[key].map(cleanCond).filter(Boolean);
      if (!kids.length) return null;
      if (kids.length === 1) return kids[0];
      return { [key]: kids };
    }
    const out = clone(c);
    if (out.relatedTo) out.relatedTo = cleanQuery(out.relatedTo);
    if (out.containedIn) out.containedIn = cleanQuery(out.containedIn);
    if (out.contains) out.contains = cleanQuery(out.contains);
    for (const k of ['from', 'to', 'fromOrTo']) if (out[k]) out[k] = cleanQuery(out[k]);
    if (out.relationshipType !== undefined && !asList(out.relationshipType).length) return null;
    if (out.killChainPhase !== undefined && !asList(out.killChainPhase).length) return null;
    if (out.citesRelation) {
      const r = { ...out.citesRelation };
      if (r.from) r.from = cleanQuery(r.from);
      if (r.to) r.to = cleanQuery(r.to);
      if (!asList(r.relationship).length) delete r.relationship;
      out.citesRelation = r;
    }
    if ('relationship' in out && !asList(out.relationship).length) delete out.relationship;
    if (out.negate === false) delete out.negate;
    if (out.field && !['nil', 'not_nil'].includes(out.op) && !asList(out.value).filter((v) => v !== '').length) return null;
    // Objet nommé sans nom ni critère : condition vide. Avec seulement des critères (couleur…) : gardée.
    const hasProps = out.props && Object.values(out.props).some((v) => (Array.isArray(v) ? v.length : v && v.value !== '' && v.value != null));
    for (const k of ['label', 'author', 'marking', 'status']) {
      if (out[k] !== undefined && !asList(out[k]).length && !hasProps) return null;
    }
    return out;
  }

  function cleanQuery(q) {
    const out = { type: q.type };
    if (q.search && q.search.trim()) out.search = q.search.trim();
    const w = q.where ? cleanCond(q.where) : null;
    if (w) out.where = w;
    return out;
  }

  // options : [valeur, libellé] ou [valeur, libellé, groupe] → les options d'un même groupe vont dans un <optgroup>.
  function sel(options, current, onchange, attrs = {}) {
    const opt = ([v, l]) => h('option', { value: v, selected: v === current ? 'selected' : null }, l);
    const out = [];
    let grp = null;
    for (const o of options) {
      if (!o[2]) { grp = null; out.push(opt(o)); continue; }
      if (!grp || grp.label !== o[2]) { grp = h('optgroup', { label: o[2] }); out.push(grp); }
      grp.append(opt(o));
    }
    return h('select', { ...attrs, onchange: (e) => onchange(e.target.value) }, out);
  }

  // Sélecteur multi-valeurs alimenté par la base (libellés, marquages, vocabulaires…)
  // mode : { get() → true si « tous », set(bool) } → bascule « au moins une / toutes les valeurs » dès 2 valeurs.
  function picker({ values, load, onChange, placeholder, freeText = false, single = false, preload = false, validate = null, mode = null, preferTyped = false }) {
    const missing = new Set();
    let selected = asList(values).filter((v) => v !== '' && v !== null && v !== undefined);
    const colors = new Map();
    let opts = [], loading = false, error = null, timer = null, reqId = 0;
    const root = h('div', { class: 'picker' });
    const input = h('input', { type: 'text', autocomplete: 'off', 'aria-label': placeholder, 'aria-autocomplete': 'list' });
    // Les puces vivent dans leur propre conteneur : le champ n'est jamais retiré du DOM (sinon il perd le focus).
    const chipsEl = h('span', { class: 'picker-chips' });
    const copyBtn = h('button', { type: 'button', class: 'picker-copy', title: 'Copier les valeurs (une par ligne) — collez-les dans un autre champ', 'aria-label': 'Copier les valeurs',
      onclick: (e) => { e.stopPropagation(); copy(selected.join('\n')); } }, '⧉');
    const box = h('div', { class: 'picker-box', onclick: () => input.focus() }, chipsEl, input, copyBtn);
    // Coller plusieurs lignes (ou des valeurs séparées par des tabulations / points-virgules) : une valeur par ligne.
    input.addEventListener('paste', (e) => {
      const text = (e.clipboardData || window.clipboardData)?.getData('text') || '';
      const parts = text.split(/\r?\n|\t|;/).map((x) => x.trim()).filter(Boolean);
      if (parts.length < 2 || single) return;
      e.preventDefault();
      const add = parts.filter((v) => !selected.includes(v));
      selected = [...selected, ...add];
      input.value = '';
      emit();
      toast(`${add.length} valeur${add.length > 1 ? 's' : ''} ajoutée${add.length > 1 ? 's' : ''}${add.length < parts.length ? ` (${parts.length - add.length} déjà présente${parts.length - add.length > 1 ? 's' : ''})` : ''}`);
    });
    const list = h('div', { class: 'picker-list', role: 'listbox', hidden: true });
    // Cliquer dans la liste ne doit pas retirer le focus du champ.
    list.addEventListener('mousedown', (e) => e.preventDefault());
    const modeBox = h('div', { class: 'terms-mode picker-mode', hidden: true });
    function renderMode() {
      if (!mode) return;
      const n = selected.length;
      modeBox.hidden = n < 2;
      if (n < 2) return;
      if (mode.negated && mode.negated()) { modeBox.replaceChildren(h('span', { class: 'muted' }, `aucune des ${n} valeurs`)); return; }
      const all = !!mode.get();
      modeBox.replaceChildren(h('div', { class: 'seg', role: 'group', 'aria-label': 'Combinaison des valeurs' },
        h('button', { type: 'button', 'aria-pressed': String(!all), onclick: (e) => { e.stopPropagation(); mode.set(false); renderMode(); input.focus(); } }, `au moins une (OU)`),
        h('button', { type: 'button', 'aria-pressed': String(all), onclick: (e) => { e.stopPropagation(); mode.set(true); renderMode(); input.focus(); } }, `toutes (ET)`)));
    }
    root.append(box, list, modeBox);
    root._renderMode = renderMode;

    const emit = () => { onChange(selected.slice()); renderChips(); renderList(); renderMode(); check(); };
    // Signale les valeurs qui n'existent pas en base (ex. nom inconnu pour le type choisi)
    async function check() {
      if (!validate) return;
      try {
        await ensureReady();
        const res = await validate(selected.slice());
        missing.clear(); res.forEach((v) => missing.add(v));
        renderChips();
      } catch { /* ignorer : simple aide à la saisie */ }
    }
    function toggle(v, { fromList = false } = {}) {
      if (selected.includes(v)) selected = selected.filter((x) => x !== v);
      else selected = single ? [v] : [...selected, v];
      if (single) close();
      emit();
      // Après un choix dans la liste : la liste reste ouverte et la recherche saisie est conservée,
      // pour cocher d'autres valeurs du même résultat.
      // Motif saisi (commence par…) : le texte devient une bulle, on vide le champ.
      if (fromList && !single && preferTyped && v === input.value.trim()) { input.value = ''; refresh(); }
      if (fromList && !single) input.focus();
    }
    function renderChips() {
      chipsEl.replaceChildren(...selected.map((v) => h('span', { class: `pchip${missing.has(v) ? ' missing' : ''}`, title: missing.has(v) && validate ? validate.message(v) : null },
        colors.get(v) ? h('i', { style: `background:${colors.get(v)}` }) : null, missing.has(v) ? '⚠ ' : null, v,
        h('button', { type: 'button', 'aria-label': `Retirer ${v}`, onclick: (e) => { e.stopPropagation(); toggle(v); } }, '✕'))));
      input.placeholder = selected.length ? '' : placeholder;
      copyBtn.hidden = !selected.length;
    }
    function renderList() {
      const typed = input.value.trim();
      const items = opts.map((o) => h('button', {
        type: 'button', role: 'option', 'aria-selected': String(selected.includes(o.value)),
        onclick: (e) => { e.stopPropagation(); toggle(o.value, { fromList: true }); },
      }, h('span', { class: 'pcheck' }, selected.includes(o.value) ? '✓' : ''),
      o.color ? h('i', { style: `background:${o.color}` }) : null,
      h('span', { class: 'plabel' }, o.label), o.hint ? h('small', {}, o.hint) : null));
      if (freeText && typed && !opts.some((o) => o.value === typed)) {
        // Motif (commence par, contient…) : le texte saisi passe en premier
        items[preferTyped ? 'unshift' : 'push'](h('button', { type: 'button', class: 'pfree', onclick: (e) => { e.stopPropagation(); toggle(typed, { fromList: true }); } }, `Utiliser « ${typed} »`));
      }
      if (!items.length) items.push(h('div', { class: 'pempty' }, loading ? 'Chargement…' : error ? `Erreur : ${error}` : 'Aucune valeur correspondante en base.'));
      list.replaceChildren(...items);
    }
    async function refresh() {
      const id = ++reqId;
      loading = true; error = null; renderList();
      try {
        await ensureReady();
        const r = await load(input.value.trim());
        if (id !== reqId) return;
        opts = r;
        r.forEach((o) => o.color && colors.set(o.value, o.color));
        renderChips();
      } catch (e) { if (id === reqId) { opts = []; error = e.message; } }
      loading = false;
      if (id === reqId) renderList();
    }
    function open() { if (!list.hidden) return; closePickers(root); list.hidden = false; root.classList.add('open'); refresh(); }
    // En quittant le champ, le texte de recherche s'efface : seules les bulles restent,
    // et on peut ajouter une valeur sans d'abord effacer l'ancienne saisie.
    function close() {
      list.hidden = true; root.classList.remove('open');
      if (input.value) { input.value = ''; renderChips(); opts = []; }
    }
    root._close = close;
    // Le focus passe à un autre champ (Tab…) : on referme. Les clics dans la liste ne retirent pas le focus.
    // Échap ferme la liste, pas la fenêtre (dialogue de l'éditeur de widget) qui la contient.
    root.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !list.hidden) { e.preventDefault(); e.stopPropagation(); close(); input.blur(); } });
    root.addEventListener('focusout', (e) => {
      const to = e.relatedTarget;
      if (to && !root.contains(to)) close();
      // Tab vers le bouton « copier » : on quitte aussi la saisie
      else if (to === copyBtn && input.value) { input.value = ''; renderChips(); close(); }
    });
    input.addEventListener('focus', open);
    input.addEventListener('click', open);
    input.addEventListener('input', () => { list.hidden = false; clearTimeout(timer); timer = setTimeout(refresh, 180); });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        const typed = input.value.trim();
        const match = opts.find((o) => o.value.toLowerCase() === typed.toLowerCase()) || (typed && !(preferTyped && freeText) ? opts[0] : null);
        if (match) toggle(match.value, { fromList: true }); else if (freeText && typed) toggle(typed, { fromList: true });
      } else if (e.key === 'Backspace' && !input.value && selected.length) toggle(selected[selected.length - 1]);
    });
    renderChips();
    renderMode();
    check();
    if (preload && selected.length) {
      Promise.resolve().then(ensureReady).then(() => load('')).then((r) => { r.forEach((o) => o.color && colors.set(o.value, o.color)); renderChips(); }).catch(() => {});
    }
    return root;
  }
  function closePickers(except) { $$('.picker.open').forEach((p) => { if (p !== except && p._close) p._close(); }); }
  document.addEventListener('click', (e) => { if (!e.target.closest('.picker')) closePickers(); });

  const setValue = (c) => (arr) => { c.value = arr.length > 1 ? arr : (arr[0] || ''); if (arr.length < 2) delete c.mode; syncDraft(); };
  // Bascule OU / ET d'une condition à plusieurs valeurs (c.mode = 'and').
  const modeOf = (c) => ({ get: () => c.mode === 'and', set: (all) => { if (all) c.mode = 'and'; else delete c.mode; syncDraft(); }, negated: () => !!c.negate || String(c.op || '').startsWith('not_') });
  const MULTI_DYN = new Set(['label', 'marking']);

  function valueEditor(c, ctxType) {
    if (['nil', 'not_nil'].includes(c.op)) return null;
    const kind = kindOf(c.field, ctxType);
    if (kind === 'boolean') {
      if (!['true', 'false'].includes(String(c.value))) { c.value = 'true'; Promise.resolve().then(syncDraft); }
      return sel([['true', 'Oui'], ['false', 'Non']], String(c.value), (v) => { c.value = v; syncDraft(); }, { 'aria-label': 'Valeur' });
    }
    if (kind === 'integer' || kind === 'float') {
      return h('input', {
        type: 'number', step: kind === 'float' ? 'any' : 1, value: asList(c.value)[0] ?? '', 'aria-label': 'Valeur', class: 'num',
        oninput: (e) => { c.value = e.target.value === '' ? '' : Number(e.target.value); syncDraft(); },
      });
    }
    if (kind === 'date') {
      return h('input', {
        type: 'date', value: String(asList(c.value)[0] || '').slice(0, 10), 'aria-label': 'Date',
        oninput: (e) => { c.value = e.target.value ? `${e.target.value}T00:00:00.000Z` : ''; syncDraft(); },
      });
    }
    const exact = ['eq', 'not_eq', undefined].includes(c.op);
    const vocab = kind === 'vocabulary' ? OD.fields.vocab(c.field, [ctxType]) || VOCAB_FIELDS[c.field] : null;
    if (exact && vocab) {
      return picker({ values: c.value, onChange: setValue(c), placeholder: 'choisir dans le vocabulaire…', freeText: true, mode: modeOf(c),
        load: (q) => engine.suggest('vocabulary', { search: q, category: vocab }) });
    }
    if (exact && (c.field === 'name' || c.field === 'alias')) {
      let validate = null;
      if (c.field === 'name') {
        validate = async (vals) => {
          const out = [];
          for (const v of vals) {
            const found = await engine.suggest('entity', { search: v, types: [ctxType] });
            if (!found.some((o) => String(o.value).toLowerCase() === String(v).toLowerCase())) out.push(v);
          }
          return out;
        };
        const f = OD.phrase.nounOf(ctxType).g === 'f';
        validate.message = (v) => `${f ? 'Aucune' : 'Aucun'} ${noun(ctxType, 1)} ${f ? 'nommée' : 'nommé'} « ${v} » en base : changez le type de ce bloc ou le nom.`;
      }
      return picker({ values: c.value, onChange: setValue(c), placeholder: `chercher parmi les ${noun(ctxType)}…`, freeText: true, validate, mode: c.field === 'alias' ? modeOf(c) : null,
        load: (q) => engine.suggest('entity', { search: q, types: [ctxType] }) });
    }
    if (exact && c.field === 'entity_type') {
      return picker({ values: c.value, onChange: setValue(c), placeholder: 'type…',
        load: async (q) => TYPES.filter(([v, l]) => !q || `${v} ${l}`.toLowerCase().includes(q.toLowerCase())).map(([v, l]) => ({ value: v, label: v, hint: l })) });
    }
    if (isText(c.field) || TERM_OPS.has(c.op)) return termsEditor(c);
    return h('input', {
      type: 'text', value: asList(c.value).join(', '), placeholder: 'valeur (plusieurs : séparées par des virgules)', 'aria-label': 'Valeur',
      oninput: (e) => { const l = parseList(e.target.value); c.value = l.length > 1 ? l : (l[0] || ''); syncDraft(); },
    });
  }

  /**
   * Recherche textuelle : un terme par ligne (pas de découpage aux virgules, une expression
   * peut en contenir). Plusieurs termes : « au moins un » (défaut) ou « tous » (c.mode = 'and') ;
   * pour « ne contient pas » : aucun des termes.
   */
  function termsEditor(c) {
    const lines = () => asList(c.value).map(String);
    const neg = String(c.op || '').startsWith('not_');
    const modeBox = h('div', { class: 'terms-mode' });
    const drawMode = () => {
      const n = lines().filter((v) => v.trim()).length;
      modeBox.hidden = n < 2;
      if (neg) { modeBox.replaceChildren(h('span', { class: 'muted' }, `aucun des ${n} termes`)); return; }
      const all = c.mode === 'and';
      modeBox.replaceChildren(h('div', { class: 'seg', role: 'group', 'aria-label': 'Combinaison des termes' },
        h('button', { type: 'button', 'aria-pressed': String(!all), onclick: () => { delete c.mode; drawMode(); syncDraft(); } }, `au moins un des ${n} termes`),
        h('button', { type: 'button', 'aria-pressed': String(all), onclick: () => { c.mode = 'and'; drawMode(); syncDraft(); } }, `tous les termes`)));
    };
    const ta = h('textarea', {
      class: 'terms', rows: Math.max(2, Math.min(8, lines().length + 1)), spellcheck: 'false', 'aria-label': 'Termes recherchés, un par ligne',
      placeholder: isText(c.field) ? 'un terme par ligne : mot (ou début de mot), ou expression exacte' : 'un terme par ligne',
      oninput: (e) => {
        const l = e.target.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        c.value = l.length > 1 ? l : (l[0] || '');
        if (l.length < 2) delete c.mode;
        e.target.rows = Math.max(2, Math.min(8, e.target.value.split('\n').length + 1));
        drawMode(); syncDraft();
      },
    });
    ta.value = lines().join('\n');
    drawMode();
    return h('div', { class: 'terms-ed' }, ta, modeBox);
  }

  // Sélecteur de relation : uniquement les relations permises entre les deux types, avec le sens.
  function relationSelect(c, srcType, tgtType) {
    const { out, in: inn } = OD.types.possibleRelations(relMap.mapping, srcType, tgtType);
    const S = noun(srcType, 1), T = noun(tgtType, 1);
    const rels = asList(c.relationship);
    const dir = c.direction || 'both';
    const current = rels.length === 0 ? `*|${dir}` : rels.length === 1 ? `${rels[0]}|${dir}` : `${rels.join(',')}|${dir}`;
    const groups = [
      ['Tout type de relation', [['*|both', 'Toute relation, peu importe le sens'], ['*|out', `Toute relation ${S} → ${T}`], ['*|in', `Toute relation ${T} → ${S}`]]],
      [`Sortantes : ${S} → ${T}`, out.map((r) => [`${r}|out`, `${S} —${r}→ ${T}`])],
      [`Entrantes : ${T} → ${S}`, inn.map((r) => [`${r}|in`, `${T} —${r}→ ${S}`])],
      ['Peu importe le sens', [...new Set([...out, ...inn, 'related-to'])].sort().map((r) => [`${r}|both`, `${r} (dans un sens ou l’autre)`])],
    ];
    const known = groups.some(([, opts]) => opts.some(([v]) => v === current));
    const select = h('select', {
      'aria-label': 'Relation', class: 'rel-select',
      onchange: (e) => {
        const [r, d] = e.target.value.split('|');
        c.relationship = r === '*' ? [] : r.split(',');
        c.direction = d;
        if (d === 'both') delete c.direction;
        syncDraft();
      },
    },
    known ? null : h('option', { value: current, selected: 'selected' }, `${rels.join(', ')} (${dir}) — hors schéma`),
    groups.map(([label, opts]) => h('optgroup', { label },
      opts.length ? opts.map(([v, l]) => h('option', { value: v, selected: v === current ? 'selected' : null }, l))
        : h('option', { disabled: true, value: '' }, 'aucune relation prévue par le schéma'))));
    return select;
  }

  function renderBuilder() {
    const root = $('#builder');
    root.replaceChildren(renderQueryBox(draft, { nested: false, verb: 'Chercher' }));
    syncDraft();
  }

  function syncDraft() {
    const q = cleanQuery(draft);
    $('#sentence').innerHTML = `Recherche : ${phrase(q)}.`;
    if (document.activeElement !== $('#json')) $('#json').value = JSON.stringify(q, null, 2);
    store.set('od.draft', draft);
  }

  function renderQueryBox(q, { nested, verb, help, allowRel = !nested }) {
    normalize(q);
    const types = nested === 'container' ? TYPES.filter(([v]) => CONTAINER_TYPES.includes(v)) : allowRel ? QUERY_TYPES : TYPES;
    return h('div', { class: `qbox${nested ? ' nested' : ''}` },
      help ? h('div', { class: 'qhelp' }, help) : null,
      h('div', { class: 'qhead' },
        h('span', { class: 'verb' }, verb),
        sel(types, q.type, (v) => {
          // Entités ↔ relations : les conditions ne s'appliquent pas aux deux.
          if (isRel(v) !== isRel(q.type) && groupList(q.where).length) { q.where = { all: [] }; toast('Conditions retirées : elles ne s’appliquent pas à ce type de résultat'); }
          q.type = v; renderBuilder();
        }, { 'aria-label': 'Type d’entité' }),
        h('input', { type: 'text', value: q.search || '', placeholder: 'mot-clé (facultatif)', 'aria-label': 'Recherche plein texte', oninput: (e) => { q.search = e.target.value; syncDraft(); } })),
      renderGroup(q.where, true, q.type, { groups: [] }));
  }

  // ---------------------------------------------------------------------------
  // Déplacement des conditions (glisser-déposer et menu « Déplacer »), à l'intérieur
  // d'un même bloc de requête : une condition porte sur le type de ce bloc.
  // qctx = { groups: [{ g, list, label }] } : groupes de ce bloc, dans l'ordre d'affichage.
  // ---------------------------------------------------------------------------
  let dragging = null; // { list, i, item, qctx }
  const groupList = (g) => g.all || g.any;
  /** list est-elle la liste du groupe item ou d'un de ses sous-groupes (même bloc) ? */
  function inside(item, list) {
    if (!isGroup(item)) return false;
    const l = groupList(item);
    return l === list || l.some((c) => inside(c, list));
  }
  function moveCond(from, i, to, j) {
    const item = from[i];
    if (inside(item, to)) { toast('Un groupe ne peut pas être déplacé dans lui-même'); return false; }
    from.splice(i, 1);
    if (from === to && j > i) j--;
    to.splice(Math.max(0, Math.min(j, to.length)), 0, item);
    // Le groupe d'origine vidé par ce déplacement disparaît (pas les groupes vides créés exprès).
    if (!from.length && from !== to) {
      const parent = parentOfList(draft, from);
      if (parent) parent.splice(parent.findIndex((c) => isGroup(c) && groupList(c) === from), 1);
    }
    renderBuilder();
    return true;
  }
  /** Liste qui contient le groupe dont la liste est `list` (recherche dans toute la requête). */
  function parentOfList(q, list) {
    const walk = (l) => {
      for (const c of l) {
        if (isGroup(c)) { if (groupList(c) === list) return l; const r = walk(groupList(c)); if (r) return r; }
        for (const k of ['relatedTo', 'containedIn', 'contains', 'from', 'to', 'fromOrTo']) {
          if (c[k] && c[k].where && isGroup(c[k].where)) { const r = walk(groupList(c[k].where)); if (r) return r; }
        }
      }
      return null;
    };
    return isGroup(q.where) ? walk(groupList(q.where)) : null;
  }
  function clearDropMarks() { $$('.drop-before, .drop-after, .drop-into').forEach((e) => e.classList.remove('drop-before', 'drop-after', 'drop-into')); }

  /** Poignée, menu Déplacer et cibles de dépôt d'une condition rendue. */
  function decorateCond(el, list, i, qctx, parentList) {
    const row = el.querySelector('.cond-row');
    const handle = h('span', { class: 'cond-drag', draggable: 'true', title: 'Glisser pour déplacer (dans ce bloc)', 'aria-hidden': 'true' }, '⠿');
    handle.addEventListener('dragstart', (e) => {
      dragging = { list, i, item: list[i], qctx };
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', 'condition');
      e.dataTransfer.setDragImage(el, 16, 16);
      requestAnimationFrame(() => el.classList.add('dragging'));
    });
    handle.addEventListener('dragend', () => { dragging = null; el.classList.remove('dragging'); clearDropMarks(); });
    el.addEventListener('dragover', (e) => {
      // Le premier élément concerné (le plus profond) décide ; ses ancêtres ne font rien.
      if (!dragging || dragging.qctx !== qctx || e.odHandled) return;
      e.odHandled = true;
      if (dragging.item === list[i] || inside(dragging.item, list)) { clearDropMarks(); return; }
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const after = e.clientY > r.top + r.height / 2;
      clearDropMarks();
      el.classList.add(after ? 'drop-after' : 'drop-before');
    });
    el.addEventListener('drop', (e) => {
      if (!dragging || dragging.qctx !== qctx || !el.matches('.drop-before, .drop-after')) return;
      e.preventDefault(); e.stopPropagation();
      const after = el.classList.contains('drop-after');
      const d = dragging; dragging = null; clearDropMarks();
      moveCond(d.list, d.i, list, i + (after ? 1 : 0));
    });
    row.prepend(handle);
    const dup = h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Dupliquer la condition en dessous', title: 'Dupliquer en dessous',
      onclick: () => { list.splice(i + 1, 0, clone(list[i])); renderBuilder(); } }, '⧉');
    const x = row.querySelector('.x');
    const acts = h('span', { class: 'cond-acts' }, dup, moveMenu(list, i, qctx, parentList));
    x.before(acts); acts.append(x);
  }

  function moveMenu(list, i, qctx, parentList) {
    const wrap = h('div', { class: 'addmenu' });
    const btn = h('button', { type: 'button', class: 'btn small ghost', 'aria-expanded': 'false', 'aria-label': 'Déplacer la condition', title: 'Déplacer' }, '⇅');
    const menu = h('div', { class: 'addmenu-list right', role: 'menu', hidden: true });
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = menu.hidden; closeMenus();
      // construit à l'ouverture : tous les groupes du bloc sont alors connus
      if (open) menu.replaceChildren(...moveActions(list, i, qctx, parentList).map(([title, sub, fn]) => h('button', { type: 'button', role: 'menuitem', onclick: () => { closeMenus(); fn(); } }, h('b', {}, title), sub ? h('small', {}, sub) : null)));
      menu.hidden = !open; btn.setAttribute('aria-expanded', String(open));
    });
    wrap.append(btn, menu);
    return wrap;
  }
  function moveActions(list, i, qctx, parentList) {
    const item = list[i];
    const acts = [];
    if (i > 0) acts.push(['Monter', '', () => moveCond(list, i, list, i - 1)]);
    if (i < list.length - 1) acts.push(['Descendre', '', () => moveCond(list, i, list, i + 2)]);
    if (parentList) {
      const at = parentList.findIndex((c) => isGroup(c) && groupList(c) === list);
      acts.push(['Sortir du groupe', 'Juste après lui', () => moveCond(list, i, parentList, at + 1)]);
    }
    for (const t of qctx.groups) {
      if (t.list === list || inside(item, t.list)) continue;
      acts.push([`Vers ${t.label}`, `${t.list.length} condition${t.list.length > 1 ? 's' : ''}`, () => moveCond(list, i, t.list, t.list.length)]);
    }
    acts.push(['Nouveau groupe', 'Mettre cette condition dans un groupe « au moins une »', () => { list.splice(i, 1, { any: [item] }); renderBuilder(); }]);
    return acts;
  }

  function renderGroup(g, isRoot, ctxType, qctx, parentList) {
    const key = g.all ? 'all' : 'any';
    const list = g[key];
    const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Combinaison' },
      h('button', { type: 'button', 'aria-pressed': String(key === 'all'), onclick: () => { if (key !== 'all') { g.all = g.any; delete g.any; renderBuilder(); } } }, 'Toutes'),
      h('button', { type: 'button', 'aria-pressed': String(key === 'any'), onclick: () => { if (key !== 'any') { g.any = g.all; delete g.all; renderBuilder(); } } }, 'Au moins une'));
    const n = qctx.groups.length;
    qctx.groups.push({ g, list, label: isRoot ? 'le niveau principal' : `le groupe ${n} (${key === 'all' ? 'toutes' : 'au moins une'})` });
    const kids = h('div', { class: `children${key === 'any' ? ' or' : ''}` },
      list.map((c, i) => {
        const el = renderCond(c, list, i, ctxType, qctx);
        decorateCond(el, list, i, qctx, isRoot ? null : parentList);
        return el;
      }));
    const box = h('div', { class: 'group' },
      h('div', { class: 'group-bar' },
        list.length > 1 || !isRoot ? seg : null,
        h('span', { class: 'hint' }, list.length ? (key === 'all' ? 'des conditions suivantes' : 'des conditions suivantes') : (isRoot ? (isRel(ctxType) ? 'Aucune condition : toutes les relations.' : 'Aucune condition : toutes les entités du type.') : 'Groupe vide.')),
        addMenu(list, ctxType)),
      list.length ? kids : null);
    // Dépôt sur le groupe lui-même (vide ou barre du groupe) : à la fin de sa liste.
    box.addEventListener('dragover', (e) => {
      if (!dragging || dragging.qctx !== qctx || e.odHandled) return;
      e.odHandled = true;
      if (inside(dragging.item, list) || (dragging.list === list && dragging.i === list.length - 1)) { clearDropMarks(); return; }
      e.preventDefault();
      clearDropMarks(); box.classList.add('drop-into');
    });
    box.addEventListener('dragleave', (e) => { if (!box.contains(e.relatedTarget)) box.classList.remove('drop-into'); });
    box.addEventListener('drop', (e) => {
      if (!dragging || dragging.qctx !== qctx || !box.classList.contains('drop-into')) return;
      e.preventDefault(); e.stopPropagation();
      const d = dragging; dragging = null; clearDropMarks();
      moveCond(d.list, d.i, list, list.length);
    });
    return box;
  }

  const ADD_ITEMS = [
    ['Attribut', 'Nom, alias, date, confiance…', () => ({ field: 'name', op: 'contains', value: '' })],
    ['Libellé', 'Porte un ou plusieurs libellés', () => ({ label: [] })],
    ['Auteur', 'Créé par une organisation', () => ({ author: [] })],
    ['Marquage', 'TLP ou autre marquage', () => ({ marking: [] })],
    ['Statut', 'Étape du workflow (NEW, IN_PROGRESS…)', () => ({ status: [] })],
    ['Lié à…', 'A une relation avec le résultat d’une sous-requête', () => ({ relatedTo: { type: 'Malware', where: { all: [{ field: 'name', op: 'eq', value: '' }] } }, relationship: [] })],
    ['Contenu dans…', 'Figure dans un rapport / conteneur filtré', () => ({ containedIn: { type: 'Report', where: { all: [{ field: 'name', op: 'contains', value: '' }] } } })],
    ['Contient…', 'Conteneur qui contient le résultat d’une sous-requête', () => ({ contains: { type: 'Intrusion-Set', where: { all: [] } } })],
    ['Cite une relation…', 'Conteneur qui cite une relation (ex. mode opératoire → cible → pays)', () => ({ citesRelation: { relationship: ['targets'], from: { type: 'Intrusion-Set', where: { all: [] } }, to: { type: 'Country', where: { all: [{ field: 'name', op: 'eq', value: '' }] } } } })],
    ['Groupe de conditions', 'Imbriquer des « toutes » / « au moins une »', () => ({ any: [] })],
  ];

  // Conditions sur les relations elles-mêmes
  const REL_ADD_ITEMS = [
    ['Type de relation', 'uses, targets, indicates…', () => ({ relationshipType: [] })],
    ['Source', 'L’entité d’où part la relation', () => ({ from: { type: 'Intrusion-Set', where: { all: [] } } })],
    ['Cible', 'L’entité vers laquelle pointe la relation', () => ({ to: { type: 'Malware', where: { all: [] } } })],
    ['Source ou cible', 'Une des deux extrémités', () => ({ fromOrTo: { type: 'Country', where: { all: [] } } })],
    ['Attribut', 'Début / fin d’observation, confiance, description…', () => ({ field: 'start_time', op: 'gte', value: '' })],
    ['Libellé', 'Porte un ou plusieurs libellés', () => ({ label: [] })],
    ['Auteur', 'Créée par une organisation', () => ({ author: [] })],
    ['Marquage', 'TLP ou autre marquage', () => ({ marking: [] })],
    ['Phase de kill chain', 'initial-access, persistence…', () => ({ killChainPhase: [] })],
    ['Contenu dans…', 'Citée dans un rapport / conteneur filtré', () => ({ containedIn: { type: 'Report', where: { all: [] } } })],
    ['Groupe de conditions', 'Imbriquer des « toutes » / « au moins une »', () => ({ any: [] })],
  ];
  const KCP_ITEM = ['Phase de kill chain', 'initial-access, persistence…', () => ({ killChainPhase: [] })];
  function addItems(ctxType) {
    if (isRel(ctxType)) return REL_ADD_ITEMS;
    const items = ADD_ITEMS.slice();
    if (OD.fields.filterable([ctxType]).some((f) => f.key === 'killChainPhases')) items.splice(5, 0, KCP_ITEM);
    return items;
  }

  function addMenu(list, ctxType) {
    const wrap = h('div', { class: 'addmenu' });
    const btn = h('button', { type: 'button', class: 'btn small', 'aria-expanded': 'false' }, '+ Condition');
    const menu = h('div', { class: 'addmenu-list', role: 'menu', hidden: true },
      addItems(ctxType).map(([title, sub, make]) => h('button', {
        type: 'button', role: 'menuitem',
        onclick: () => { list.push(make()); closeMenus(); renderBuilder(); },
      }, h('b', {}, title), h('small', {}, sub))));
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = menu.hidden;
      closeMenus();
      menu.hidden = !open;
      btn.setAttribute('aria-expanded', String(open));
    });
    wrap.append(btn, menu);
    return wrap;
  }
  function closeMenus() { $$('.addmenu-list').forEach((m) => { m.hidden = true; }); $$('.addmenu > .btn').forEach((b) => b.setAttribute('aria-expanded', 'false')); }
  document.addEventListener('click', (e) => { if (!e.target.closest('.addmenu')) closeMenus(); });

  function removeBtn(list, i) {
    return h('button', { type: 'button', class: 'btn small ghost x', 'aria-label': 'Supprimer la condition', onclick: () => { list.splice(i, 1); renderBuilder(); } }, '✕');
  }

  // ---------------------------------------------------------------------------
  // Objets nommés (libellés, marquages, statuts, auteurs) : opérateur sur le nom + critères
  // ---------------------------------------------------------------------------
  const MATCH_OPS = [['eq', 'est'], ['starts_with', 'commence par'], ['contains', 'contient'], ['ends_with', 'finit par']];
  const NAMED_UI = {
    label: { one: 'libellé', the: 'le libellé', many: 'libellés', ph: 'choisir des libellés…' },
    marking: { one: 'marquage', the: 'le marquage', many: 'marquages', ph: 'choisir des marquages…' },
    status: { one: 'statut', the: 'le statut', many: 'statuts', ph: 'choisir des statuts…' },
    author: { one: 'auteur', the: 'l’auteur', many: 'auteurs', ph: 'choisir des auteurs…' },
  };
  const AUTHOR_TYPES = [['Organization', 'Organisation'], ['Individual', 'Individu'], ['System', 'Système']];
  const MATCH_PH = { starts_with: 'début du nom (un par bulle)…', contains: 'texte contenu dans le nom…', ends_with: 'fin du nom…' };

  /** Valeurs distinctes d'une propriété (couleur, type) parmi les objets nommés de l'instance. */
  async function propOptions(kind, prop, q) {
    if (kind === 'author' && prop === 'type') return AUTHOR_TYPES.map(([v, l]) => ({ value: v, label: l, hint: v }));
    const N = OD.match.NAMED[kind];
    const objs = await engine.namedObjects(kind);
    const by = new Map();
    for (const n of objs) {
      const v = prop === 'color' ? OD.match.normColor(n.color ?? n.x_opencti_color) : n.definition_type;
      if (!v || v === '#') continue;
      if (!by.has(v)) by.set(v, []);
      by.get(v).push(n[N.field]);
    }
    const qq = (q || '').toLowerCase();
    return [...by].filter(([v, names]) => !qq || v.toLowerCase().includes(qq) || names.some((x) => String(x).toLowerCase().includes(qq)))
      .sort((a, b) => a[0].localeCompare(b[0], 'fr', { sensitivity: 'base' }))
      .map(([v, names]) => ({ value: v, label: v, color: prop === 'color' ? v : null, hint: names.slice(0, 3).join(', ') + (names.length > 3 ? ` +${names.length - 3}` : '') }));
  }

  /**
   * Critères sur l'objet nommé : couleur, type de marquage, niveau de marquage, type d'auteur.
   * props est modifié en place ; onChange() après chaque modification.
   */
  function propsEditor(kind, props, onChange) {
    const N = OD.match.NAMED[kind];
    const rows = [];
    const lab = (t) => h('span', { class: 'props-lab' }, t);
    const set = (k, v) => { if (v === undefined || (Array.isArray(v) && !v.length)) delete props[k]; else props[k] = v; onChange(); };
    if (N.props.includes('type')) {
      rows.push(h('div', { class: 'props-row' }, lab(kind === 'author' ? 'type d’auteur' : 'type'),
        picker({ values: props.type || [], placeholder: kind === 'author' ? 'organisation, individu…' : 'TLP, PAP…', preload: true, freeText: kind !== 'author', load: (q) => propOptions(kind, 'type', q), onChange: (arr) => set('type', arr) })));
    }
    if (N.props.includes('color')) {
      rows.push(h('div', { class: 'props-row' }, lab('couleur'),
        picker({ values: props.color || [], placeholder: 'couleur (#rrggbb)…', preload: true, freeText: true, load: (q) => propOptions(kind, 'color', q), onChange: (arr) => set('color', arr.map(OD.match.normColor)) })));
    }
    if (N.props.includes('level')) {
      const lv = props.level || { op: 'gte', value: '' };
      const num = h('input', { type: 'number', min: 0, step: 1, value: lv.value ?? '', placeholder: '—', 'aria-label': 'Niveau du marquage', class: 'props-num',
        oninput: (e) => { const v = e.target.value; set('level', v === '' ? undefined : { op: lv.op, value: Number(v) }); } });
      rows.push(h('div', { class: 'props-row' }, lab('niveau'),
        sel([['gte', '≥'], ['lte', '≤'], ['eq', '=']], lv.op, (v) => { lv.op = v; if (props.level) set('level', { ...props.level, op: v }); }, { 'aria-label': 'Comparaison du niveau', class: 'props-op' }),
        num, h('small', { class: 'muted' }, 'ordre du marquage (x_opencti_order) : TLP:CLEAR = 1 … TLP:RED = 4')));
    }
    return h('div', { class: 'props-ed' }, rows);
  }

  /**
   * Éditeur partagé : explorateur, Recherche, valeurs affichées des widgets.
   * m = { names: [], match: 'eq', props: {}, mode } (modifié en place) ; onChange(m).
   * opts : { modeToggle, matchOps, defaultMatch, withProps, compact }
   */
  function namedEditor(kind, m, onChange, opts = {}) {
    const U = NAMED_UI[kind] || { one: 'valeur', many: 'valeurs', ph: 'valeurs…' };
    m.props = m.props || {};
    const box = h('div', { class: 'named-ed' });
    const prev = h('div', { class: 'named-prev muted', hidden: true });
    let seq = 0;
    // Aperçu : objets de l'instance qui correspondent (motif ou critères)
    const preview = () => {
      const match = m.match || opts.defaultMatch || 'eq';
      const names = (m.names || []).filter(Boolean);
      const hasProps = Object.keys(m.props || {}).length > 0;
      if (!NAMED_UI[kind] || kind === 'author' || opts.withProps === false || (match === 'eq' && !hasProps) || (!names.length && !hasProps)) { prev.hidden = true; return; }
      const id = ++seq;
      prev.hidden = false; prev.textContent = '…';
      const U2 = NAMED_UI[kind];
      engine.resolveNamed(kind, names, match, undefined, m.props).then(async (ids) => {
        const objs = await engine.namedObjects(kind);
        if (id !== seq) return;
        const N = OD.match.NAMED[kind];
        const found = objs.filter((n) => ids.includes(n.id)).map((n) => n[N.field]);
        prev.textContent = found.length ? `${found.length} ${found.length > 1 ? U2.many : U2.one} : ${found.slice(0, 12).join(', ')}${found.length > 12 ? '…' : ''}` : `Aucun ${U2.one} ne correspond.`;
      }).catch(() => { prev.hidden = true; });
    };
    const fire = () => { onChange(m); preview(); };
    const load = (q) => (NAMED_UI[kind] ? engine.suggest(kind, { search: q }) : Promise.resolve([]));
    const draw = () => {
      const match = m.match || opts.defaultMatch || 'eq';
      const exact = match === 'eq';
      const mode = opts.modeToggle ? { get: () => m.mode === 'and', set: (all) => { if (all) m.mode = 'and'; else delete m.mode; fire(); }, negated: opts.negated || null } : null;
      const pk = picker({ values: m.names || [], placeholder: exact ? U.ph : MATCH_PH[match] || U.ph, preload: kind !== 'author' && exact, freeText: !exact || !!opts.freeText, preferTyped: !exact,
        load, mode, onChange: (arr) => { m.names = arr; if (arr.length < 2) delete m.mode; fire(); } });
      const opSel = sel(opts.matchOps || MATCH_OPS, match, (v) => { m.match = v; fire(); draw(); }, { 'aria-label': `Comparaison du nom (${U.one})`, class: 'named-op' });
      const parts = [h('div', { class: 'named-line' }, opSel, pk)];
      if (opts.withProps !== false && NAMED_UI[kind]) {
        const has = Object.keys(m.props).length > 0;
        const det = h('details', { class: 'named-props', open: has ? 'open' : null },
          h('summary', {}, has ? `Critères sur ${U.the} (${OD.match.NAMED[kind].props.filter((k) => m.props[k] !== undefined).length})` : `+ critères sur ${U.the} (${kind === 'author' ? 'type' : kind === 'marking' ? 'type, couleur, niveau' : 'couleur'})`),
          propsEditor(kind, m.props, fire));
        parts.push(det);
      }
      parts.push(prev);
      box.replaceChildren(...parts);
      preview();
    };
    draw();
    return box;
  }
  /** Condition du DSL ↔ modèle de namedEditor */
  function namedModel(c, key) {
    return { names: asList(c[key]).filter((v) => v !== ''), match: c.match || 'eq', props: c.props ? clone(c.props) : {}, mode: c.mode };
  }
  function applyNamed(c, key, m) {
    c[key] = m.names || [];
    if (m.match && m.match !== 'eq') c.match = m.match; else delete c.match;
    const props = Object.fromEntries(Object.entries(m.props || {}).filter(([, v]) => v !== undefined && !(Array.isArray(v) && !v.length)));
    if (Object.keys(props).length) c.props = props; else delete c.props;
    if (m.mode === 'and' && c[key].length > 1) c.mode = 'and'; else delete c.mode;
  }

  function negateBox(c, label) {
    return h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!c.negate, onchange: (e) => { c.negate = e.target.checked; syncDraft(); } }), label);
  }

  function renderCond(c, list, i, ctxType, qctx) {
    if (isGroup(c)) {
      return h('div', { class: 'cond' }, h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, 'groupe'), removeBtn(list, i)), renderGroup(c, false, ctxType, qctx, list));
    }
    if (c.field) {
      const editor = valueEditor(c, ctxType);
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' },
          h('span', { class: 'cond-kind' }, 'attribut'),
          sel(fieldsFor(ctxType, c.field), c.field, (v) => {
            const was = kindOf(c.field, ctxType); c.field = v;
            const k = kindOf(v, ctxType);
            if (was !== k || k === 'vocabulary') c.value = '';
            if (was !== k || !opsFor(k).some(([o]) => o === c.op)) c.op = DEFAULT_OP[k] || 'contains';
            delete c.mode;
            renderBuilder();
          }, { 'aria-label': 'Champ' }),
          sel(opsFor(kindOf(c.field, ctxType)), isText(c.field) && c.op === 'search' ? 'contains' : c.op || 'eq', (v) => { c.op = v; if (!TERM_OPS.has(v)) delete c.mode; renderBuilder(); }, { 'aria-label': 'Opérateur' }),
          removeBtn(list, i)),
        editor);
    }
    const DYN = {
      label: ['libellé', 'choisir des libellés…', (q) => engine.suggest('label', { search: q })],
      author: ['auteur', 'choisir des auteurs…', (q) => engine.suggest('author', { search: q })],
      marking: ['marquage', 'choisir des marquages…', (q) => engine.suggest('marking', { search: q })],
      status: ['statut', 'choisir des statuts…', (q) => engine.suggest('status', { search: q })],
    };
    for (const [key, [kind]] of Object.entries(DYN)) {
      if (c[key] !== undefined) {
        const m = namedModel(c, key);
        return h('div', { class: 'cond' },
          h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, kind), negateBox(c, 'exclure'), removeBtn(list, i)),
          // Libellés et marquages : une entité en porte plusieurs → « toutes (ET) » a un sens.
          namedEditor(key, m, () => { applyNamed(c, key, m); syncDraft(); }, { modeToggle: MULTI_DYN.has(key), negated: () => !!c.negate || c.op === 'not_eq' }));
      }
    }
    if (c.relatedTo) {
      normalize(c.relatedTo);
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' },
          h('span', { class: 'cond-kind' }, 'lié à'),
          relationSelect(c, ctxType, c.relatedTo.type),
          negateBox(c, 'exclure'),
          removeBtn(list, i)),
        h('div', { class: 'rel-src muted' }, `Relations proposées d’après la table ${relMap.source === 'instance' ? 'de l’instance' : 'embarquée (OpenCTI 6.7.7)'}.`),
        renderQueryBox(c.relatedTo, { nested: true, verb: 'avec des', help: `Ce bloc décrit l’entité à l’autre bout de la relation (le « X »), pas les ${noun(ctxType)} recherchés.` }));
    }
    if (c.containedIn) {
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, 'contenu dans'), negateBox(c, 'exclure (absent de ces conteneurs)'), removeBtn(list, i)),
        renderQueryBox(c.containedIn, { nested: 'container', verb: 'dans des', help: 'Ce bloc décrit les conteneurs (rapports…) dans lesquels l’entité doit figurer.' }));
    }
    if (c.contains) {
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, 'contient'), negateBox(c, 'exclure'), removeBtn(list, i)),
        renderQueryBox(c.contains, { nested: true, verb: 'contenant des', allowRel: true, help: 'Ce bloc décrit ce que le conteneur doit contenir (le « X »), pas le résultat.' }));
    }
    if (c.citesRelation) {
      const r = c.citesRelation;
      r.from = r.from || { type: 'Stix-Domain-Object', where: { all: [] } };
      r.to = r.to || { type: 'Country', where: { all: [] } };
      const { out } = OD.types.possibleRelations(relMap.mapping, r.from.type, r.to.type);
      const cur = asList(r.relationship)[0] || '';
      const opts = [['', 'toute relation'], ...out.map((x) => [x, x])];
      if (cur && !out.includes(cur)) opts.push([cur, `${cur} (hors schéma)`]);
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' },
          h('span', { class: 'cond-kind' }, 'cite une relation'),
          sel(opts, cur, (v) => { r.relationship = v ? [v] : []; syncDraft(); }, { 'aria-label': 'Relation citée', class: 'rel-select' }),
          negateBox(c, 'exclure'), removeBtn(list, i)),
        h('div', { class: 'rel-src muted' }, 'Le conteneur (rapport…) doit citer la relation elle-même, pas seulement ses deux extrémités. Relations proposées pour les types source et cible choisis.'),
        renderQueryBox(r.from, { nested: true, verb: 'de', help: 'Source de la relation (ex. le mode opératoire).' }),
        renderQueryBox(r.to, { nested: true, verb: 'vers', help: 'Cible de la relation (ex. le pays).' }));
    }
    if (c.relationshipType !== undefined) {
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, L('relationship_type').toLowerCase()), negateBox(c, 'exclure'), removeBtn(list, i)),
        picker({ values: c.relationshipType, placeholder: 'uses, targets…', freeText: true,
          onChange: (arr) => { c.relationshipType = arr; syncDraft(); },
          load: async (q) => relationTypes().filter((r) => !q || r.includes(q.toLowerCase())).map((r) => ({ value: r, label: r })) }));
    }
    if (c.killChainPhase !== undefined) {
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, 'phase de kill chain'), negateBox(c, 'exclure'), removeBtn(list, i)),
        picker({ values: c.killChainPhase, placeholder: 'choisir des phases…', preload: true,
          onChange: (arr) => { c.killChainPhase = arr; syncDraft(); },
          load: (q) => engine.suggest('killChainPhase', { search: q }) }));
    }
    for (const [end, kind, verb, help] of [
      ['from', 'source', 'depuis des', 'Ce bloc décrit l’entité d’où part la relation.'],
      ['to', 'cible', 'vers des', 'Ce bloc décrit l’entité vers laquelle pointe la relation.'],
      ['fromOrTo', 'source ou cible', 'impliquant des', 'Ce bloc décrit l’une des deux extrémités de la relation.']]) {
      if (!c[end]) continue;
      return h('div', { class: 'cond' },
        h('div', { class: 'cond-row' }, h('span', { class: 'cond-kind' }, kind), negateBox(c, 'exclure'), removeBtn(list, i)),
        renderQueryBox(c[end], { nested: true, verb, help, allowRel: true }));
    }
    if (c.ids) {
      return h('div', { class: 'cond' }, h('div', { class: 'cond-row' },
        h('span', { class: 'cond-kind' }, 'ids'),
        h('input', { type: 'text', value: asList(c.ids).join(', '), 'aria-label': 'Identifiants', oninput: (e) => { c.ids = parseList(e.target.value); syncDraft(); } }),
        negateBox(c, 'exclure'), removeBtn(list, i)));
    }
    return h('div', { class: 'cond' }, h('div', { class: 'cond-row' }, h('code', {}, JSON.stringify(c)), removeBtn(list, i)));
  }

  // Phrase en français décrivant la requête
  const esc = (s) => String(s).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));


  // ---------------------------------------------------------------------------
  // Exécution dans l'explorateur
  // ---------------------------------------------------------------------------
  function renderPlan(plan) {
    const ICO = { sub: '↳', lookup: '⌕', rel: '⇄', count: '#', final: '■' };
    $('#plan').replaceChildren(...plan.map((s) => h('li', { class: `${s.status}${s.kind === 'final' ? ' final' : ''}` },
      h('span', { class: 'ico' }, s.status === 'running' ? '…' : ICO[s.kind] || '·'),
      h('span', { style: `padding-left:${s.depth * 14}px` }, s.label,
        s.warn ? h('span', { class: 'warn' }, `⚠ ${s.warn}`) : null,
        s.sample && s.sample.length ? h('span', { class: 'sample' }, s.sample.filter(Boolean).join(' · ') + (s.count > s.sample.length ? ' …' : '')) : null),
      h('span', { class: 'n' }, s.count === null ? '' : s.count.toLocaleString('fr-FR')))));
  }

  async function runExplorer() {
    const q = cleanQuery(draft);
    const btn = $('#run');
    btn.disabled = true; btn.textContent = 'Exécution…';
    $('#run-error').hidden = true;
    $('#run-stats').replaceChildren();
    $('#results').replaceChildren(h('div', { class: 'empty' }, 'Exécution en cours…'));
    try {
      await ensureReady();
      const res = await engine.run(q, { onStep: (_s, plan) => renderPlan(plan) });
      lastRun = { query: q, ...res };
      renderPlan(res.plan);
      $('#run-stats').replaceChildren(
        h('span', {}, h('b', {}, res.items.length.toLocaleString('fr-FR')), 'résultats'),
        h('span', {}, h('b', {}, res.stats.requests), 'requêtes'),
        h('span', {}, h('b', {}, res.stats.ms.toLocaleString('fr-FR')), 'ms'));
      $('#final-filters').textContent = JSON.stringify(res.filters, null, 2);
      $('#result-count').textContent = `(${res.items.length})`;
      $('#results').replaceChildren(OD.table.render({ app, items: res.items, stateKey: 'explorer', onOpen: (n) => OD.dash.openEntity(n) }));
      if (!res.items.length && res.emptySubqueries.length) {
        $('#results').prepend(h('div', { class: 'note', style: 'margin:12px' },
          `Aucun résultat parce qu’une sous-requête ne trouve rien : ${res.emptySubqueries.map((d) => `« ${d} »`).join(', ')}. `,
          'Vérifiez le type choisi dans ce bloc : il décrit l’entité à l’autre bout de la relation ou du conteneur, pas le résultat (ex. QuartzLoader est un malware, pas un mode opératoire).'));
      }
      $('#save-widget').disabled = false;
    } catch (e) {
      $('#run-error').hidden = false;
      $('#run-error').textContent = `La requête a échoué : ${e.message}. Le journal GraphQL montre la requête fautive.`;
      $('#results').replaceChildren(h('div', { class: 'empty' }, 'Pas de résultat.'));
    } finally {
      btn.disabled = false; btn.textContent = 'Exécuter';
    }
  }

  function tlpChip(m) {
    const d = (m.definition || '').toUpperCase();
    const cls = d.includes('RED') ? 'red' : d.includes('AMBER') ? 'amber' : d.includes('GREEN') ? 'green' : d.includes('CLEAR') || d.includes('WHITE') ? 'clear' : null;
    return cls ? h('span', { class: `tlp ${cls}` }, d) : h('span', { class: 'chip' }, m.definition);
  }

  // Statut du workflow, en pastille de la couleur du modèle (comme dans OpenCTI).
  function statusChip(status) {
    const t = status && status.template;
    if (!t) return null;
    return h('span', { class: 'chip status', style: t.color ? `--st:${t.color}` : null, title: L('status') }, t.name);
  }

  function resultsTable(items, limit, compact) {
    if (!items.length) return h('div', { class: 'empty' }, 'Aucune entité ne correspond.');
    const rows = items.slice(0, limit);
    const showPublished = items.some((n) => n.published);
    const showStatus = items.some((n) => n.status);
    const table = h('table', {},
      h('thead', {}, h('tr', {},
        h('th', {}, L('name')), h('th', {}, L('entity_type')),
        compact ? null : h('th', {}, L('createdBy')),
        compact ? null : h('th', {}, L('objectLabel')),
        h('th', {}, L('objectMarking')),
        showStatus ? h('th', {}, L('status')) : null,
        compact ? null : h('th', {}, L(showPublished ? 'published' : 'created')))),
      h('tbody', {}, rows.map((n) => h('tr', {},
        h('td', { class: 'name' }, n.name || n.representative?.main,
          n.aliases && n.aliases.length ? h('small', {}, n.aliases.join(', ')) : n.x_mitre_id ? h('small', {}, n.x_mitre_id) : null),
        h('td', {}, h('span', { class: 'etype' }, n.entity_type)),
        compact ? null : h('td', {}, n.createdBy?.name || '—'),
        compact ? null : h('td', {}, h('div', { class: 'chips' }, (n.objectLabel || []).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value)))),
        h('td', {}, h('div', { class: 'chips' }, (n.objectMarking || []).map(tlpChip))),
        showStatus ? h('td', {}, statusChip(n.status) || '—') : null,
        compact ? null : h('td', { class: 'date' }, fmtDate(showPublished ? n.published || n.created : n.created || n.created_at))))));
    const wrap = h('div', {}, table);
    if (items.length > limit) wrap.append(h('div', { class: 'empty' }, `… et ${items.length - limit} autre(s)`));
    return wrap;
  }

  const stripTags = (s) => { const d = document.createElement('div'); d.innerHTML = s; return d.textContent; };

  // ---------------------------------------------------------------------------
  // Journal GraphQL
  // ---------------------------------------------------------------------------
  let logScheduled = false;
  transport.onLog(() => {
    $('#log-count').textContent = transport.log.length;
    if (logScheduled || $('[data-view="journal"]').hidden) return;
    logScheduled = true;
    requestAnimationFrame(() => { logScheduled = false; renderLog(); });
  });

  function renderLog() {
    const box = $('#log');
    $('#log-count').textContent = transport.log.length;
    if (!transport.log.length) { box.replaceChildren(h('div', { class: 'empty' }, 'Aucune requête pour l’instant.')); return; }
    const open = new Set($$('details[open]', box).map((d) => d.dataset.id));
    box.replaceChildren(...transport.log.slice(0, 120).map((e) => {
      const payload = JSON.stringify({ query: e.query, variables: e.variables }, null, 2);
      const d = h('details', { 'data-id': e.id, open: open.has(String(e.id)) ? 'open' : null },
        h('summary', {},
          h('span', { class: 'num' }, `#${e.id}`),
          h('span', { class: 'lbl' }, e.label || 'Requête'),
          h('span', { class: `status ${e.status}` }, e.status === 'ok' ? 'OK' : e.status === 'error' ? 'ERREUR' : '…'),
          h('span', { class: 'ms' }, e.ms !== undefined ? `${e.ms} ms` : '')),
        h('div', { class: 'body' },
          e.error ? h('div', { class: 'err-box' }, e.error) : null,
          h('div', { class: 'btn-row' },
            h('button', { type: 'button', class: 'btn small', onclick: () => copy(payload) }, 'Copier (JSON)'),
            h('button', { type: 'button', class: 'btn small', onclick: () => copy(curl(e)) }, 'Copier en curl')),
          h('h4', {}, 'Requête'), h('pre', {}, e.query),
          h('h4', {}, 'Variables'), h('pre', {}, JSON.stringify(e.variables, null, 2)),
          e.response ? [h('h4', {}, 'Réponse (extrait)'), h('pre', {}, truncate(JSON.stringify(e.response, null, 2), 4000))] : null));
      return d;
    }));
  }
  const truncate = (s, n) => (s.length > n ? `${s.slice(0, n)}\n… (${s.length - n} caractères de plus)` : s);
  function curl(e) {
    const url = ((relay && relay.target) || settings.url || 'https://opencti.exemple.fr').replace(/\/+$/, '') + '/graphql';
    const body = JSON.stringify({ query: e.query.replace(/\s+/g, ' '), variables: e.variables }).replace(/'/g, "'\\''");
    return `curl -s '${url}' -H 'Content-Type: application/json' -H "Authorization: Bearer $OPENCTI_TOKEN" --data '${body}'`;
  }

  // ---------------------------------------------------------------------------
  // Réglages
  // ---------------------------------------------------------------------------
  function fillSettings() {
    $(`#mode-${settings.mode === 'live' ? 'live' : 'mock'}`).checked = true;
    $('#set-url').value = settings.url;
    $('#set-token').value = settings.token;
    $('#set-remember').checked = settings.remember;
    $('#set-strategy').value = settings.strategy;
    $('#set-page').value = settings.pageSize;
    $('#set-max').value = settings.maxItems;
    $('#live-note').hidden = settings.mode !== 'live' || !!relay;
    const rn = $('#relay-note');
    rn.hidden = !relay;
    if (relay) rn.textContent = `Page servie par le relais tools/serve.js : les requêtes passent par ${location.host} vers ${relay.target}. Le champ URL est ignoré pour les requêtes (il sert seulement aux liens « Ouvrir dans OpenCTI »).`;
  }
  function readSettings() {
    settings.mode = $('#mode-live').checked ? 'live' : 'mock';
    settings.url = $('#set-url').value.trim();
    settings.token = $('#set-token').value.trim();
    settings.remember = $('#set-remember').checked;
    settings.strategy = $('#set-strategy').value;
    settings.pageSize = Number($('#set-page').value) || 500;
    settings.maxItems = Number($('#set-max').value) || 5000;
  }

  // ---------------------------------------------------------------------------
  // Initialisation
  // ---------------------------------------------------------------------------
  function loadExample(id) {
    const ex = OD.examples.find((e) => e.id === id);
    if (!ex) return;
    draft = normalize(clone(ex.query));
    renderBuilder();
  }

  function init() {
    // Exemples
    $('#example-select').replaceChildren(
      h('option', { value: '' }, 'Exemples de requêtes…'),
      ...OD.examples.map((e) => h('option', { value: e.id }, e.title)));
    $('#example-select').addEventListener('change', (e) => { if (e.target.value) { loadExample(e.target.value); runExplorer(); } });

    const saved = store.get('od.draft', null);
    if (saved && saved.type) { draft = normalize(saved); renderBuilder(); }
    else { $('#example-select').value = OD.examples[0].id; loadExample(OD.examples[0].id); }

    $('#run').addEventListener('click', runExplorer);
    $('#json-apply').addEventListener('click', () => {
      try {
        const q = JSON.parse($('#json').value);
        if (!q.type) throw new Error('le champ "type" est obligatoire');
        draft = normalize(q);
        $('#json-error').hidden = true;
        renderBuilder();
        toast('JSON appliqué');
      } catch (e) { $('#json-error').hidden = false; $('#json-error').textContent = `JSON invalide : ${e.message}`; }
    });
    $('#json-copy').addEventListener('click', () => copy($('#json').value));

    // Enregistrer le résultat de l'explorateur comme widget, ou valider l'édition d'une série
    $('#save-widget').addEventListener('click', () => {
      if (!lastRun) return;
      if (seriesEdit) { const e = seriesEdit; seriesEdit = null; renderEditBanner(); e.onSave(clone(lastRun.query)); return; }
      OD.dash.newWidgetFromQuery(clone(lastRun.query), stripTags(phrase(lastRun.query)));
    });
    $('#edit-cancel').addEventListener('click', () => { const e = seriesEdit; seriesEdit = null; renderEditBanner(); if (e) e.onCancel(); });

    // Journal
    $('#log-clear').addEventListener('click', () => { transport.log.length = 0; renderLog(); });

    // Réglages
    fillSettings();
    $$('input[name="mode"]').forEach((r) => r.addEventListener('change', () => { $('#live-note').hidden = !$('#mode-live').checked; }));
    $('#settings-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const before = settings.mode;
      readSettings(); saveSettings(); applySettings();
      engine.resetCaches(); ensureReady().then(loadRelMap).catch(() => {});
      toast('Réglages enregistrés');
      if (before !== settings.mode) { ensureReady().catch(() => {}); OD.dash.refreshAll(); } else OD.dash.reload(); // jeton changé : tableaux de cet utilisateur
    });
    $('#test-conn').addEventListener('click', async () => {
      readSettings(); applySettings();
      const out = $('#conn-result');
      out.textContent = 'Test…';
      try {
        await ensureReady();
        const d = await transport.request('query ODAbout { about { version } }', {}, 'Test de connexion');
        out.textContent = `Connecté · OpenCTI ${d.about.version}`;
      } catch (e) {
        out.textContent = `Échec : ${e.message}${settings.mode === 'live' && !/CORS/.test(e.message) ? ' (vérifiez l’URL et le jeton)' : ''}`;
      }
    });
    $('#source-pill').addEventListener('click', () => go('reglages'));

    OD.dash.init(app);
    OD.search.init(app);
    window.addEventListener('hashchange', route);
    applySettings();
    route();
    ensureReady().then(() => { loadRelMap(); runExplorer(); }).catch(() => {});
  }

  // Bandeau d'édition : l'explorateur sert aussi à modifier la requête d'une série de widget.
  let seriesEdit = null;
  function editSeries(query, { title, onSave, onCancel }) {
    seriesEdit = { title, onSave, onCancel };
    draft = normalize(clone(query));
    $('#example-select').value = '';
    renderBuilder();
    renderEditBanner();
    go('explorateur');
    runExplorer();
  }
  function renderEditBanner() {
    $('#edit-banner').hidden = !seriesEdit;
    if (seriesEdit) $('#edit-title').textContent = seriesEdit.title;
    $('#save-widget').textContent = seriesEdit ? 'Valider la requête du widget' : 'Enregistrer comme widget';
  }

  /**
   * Adresse de la page d'une entité dans l'interface OpenCTI (null en mode mock).
   * /dashboard/id/<id> est la route d'OpenCTI qui redirige vers la bonne page selon le type.
   * URL vide : même serveur que la page (reverse proxy devant OpenCTI, ou tools/serve.js qui redirige /dashboard).
   */
  function openctiUrl(path) {
    if (settings.mode !== 'live') return null;
    return `${(settings.url || '').replace(/\/+$/, '')}${path}`;
  }
  function openctiLink(id) {
    return id ? openctiUrl(`/dashboard/id/${encodeURIComponent(id)}`) : null;
  }

  const app = {
    openctiLink, openctiUrl,
    h, $, $$, store, clone, toast, copy, picker, sel, namedEditor, propsEditor, MATCH_OPS, engine, transport, ensureReady, settings, noun, phrase, stripTags, esc,
    resultsTable, tlpChip, statusChip, fmtDate, go, TYPES, QUERY_TYPES, typeLabel, isRel, FIELDS, VOCAB_FIELDS, DATE_KEYS, editSeries, relMap: () => relMap,
    currentQuery: () => (draft ? cleanQuery(draft) : null), cleanQuery,
    exploreQuery: (q) => { seriesEdit = null; renderEditBanner(); draft = normalize(clone(q)); $('#example-select').value = ''; renderBuilder(); go('explorateur'); runExplorer(); },
  };
  OD.app = app;
  OD.app.init = init;
})();
