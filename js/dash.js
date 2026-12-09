/*
 * OpenDashboard — tableaux de bord multiples et personnalisables.
 *
 * Stockage : tools/serve.js (/api/dashboards), sous le compte OpenCTI de l'utilisateur (jeton),
 * jamais dans le navigateur. Dashboard = { id, title, description, time: Temporalité (js/time.js),
 * widgets: [Widget], origin? } ; à l'affichage s'ajoutent owner, mine, readOnly, public et rev.
 * Un tableau public est le même objet pour tous : lecture seule pour les autres utilisateurs.
 * Mise en page : grille de 12 colonnes, lignes de 72 px. En mode « mise en page »,
 * chaque widget se déplace par sa poignée et se redimensionne par son coin.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  const WG = () => OD.widgets;
  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const ROW = 72, GAP = 14;
  let app, h, $, $$;
  const state = { items: [], activeId: null, me: null, mode: 'loading', error: null, loaded: false, loading: null };
  let layoutMode = false;
  let current = null;           // tableau affiché
  const observers = new Map();  // id widget → ResizeObserver
  const cache = new Map();      // id widget → { data, key }

  // ---------------------------------------------------------------------------
  // Stockage : sur le serveur (tools/serve.js, /api/dashboards), jamais dans le navigateur.
  // Chaque utilisateur est identifié par son jeton OpenCTI. Un tableau public est le même objet
  // que celui de son auteur : ses modifications s'y appliquent aussitôt pour tous.
  // Sans serveur (fichier ouvert directement, autre hébergement) ou sans jeton accepté :
  // tableaux en mémoire, perdus à la fermeture (l'export JSON reste possible).
  // ---------------------------------------------------------------------------
  const uid = (p) => `${p}${Date.now().toString(36)}${Math.floor(Math.random() * 1e5).toString(36)}`;
  const LEGACY_KEYS = ['od.dashboards', 'od.dashboard'];
  async function api(method, path = '', body) {
    let res;
    try {
      res = await fetch(`api/dashboards${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', ...(app.settings.token ? { Authorization: `Bearer ${app.settings.token}` } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (e) { throw Object.assign(new Error('serveur OpenDashboard injoignable'), { offline: true }); }
    const data = await res.json().catch(() => null);
    if (!data) throw Object.assign(new Error(res.status === 404 ? 'page non servie par tools/serve.js' : `HTTP ${res.status}`), { status: res.status, offline: res.status === 404 });
    if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status, item: data.item });
    return data;
  }
  /** Ce qui s'enregistre : la définition du tableau, sans les informations d'affichage. */
  const strip = (d) => { const { id, owner, mine, readOnly, rev, public: _p, ...rest } = app.clone(d); return rest; };
  function migrateDash(d) {
    d.widgets = (d.widgets || []).map(WG().migrate);
    d.time = OD.time.migrate(d.time || d.period); delete d.period;
    return d;
  }
  /** Entrée du serveur → tableau affiché. */
  function fromItem(it) {
    const d = migrateDash(app.clone(it.dashboard));
    const mine = !!state.me && it.owner.id === state.me.id;
    return Object.assign(d, { id: it.id, owner: it.owner, public: !!it.public, mine, readOnly: !mine, rev: it.updated_at });
  }
  const mineItems = () => state.items.filter((d) => d.mine);
  const examples = () => app.clone(OD.defaultDashboards).items.map((x) => ({ ...migrateDash(x), origin: `example:${x.id}` }));
  const byId = (id) => state.items.find((d) => d.id === id);

  /** Charge les tableaux de l'utilisateur et les tableaux publics des autres. */
  async function loadDashboards() {
    if (state.loading) return state.loading;
    state.loading = (async () => {
      try {
        const r = await api('GET');
        state.me = r.me; state.mode = 'server'; state.error = null;
        state.items = r.items.map(fromItem);
        if (!state.activeId) state.activeId = r.me.prefs && r.me.prefs.activeId;
        await adoptLegacy(r.me.firstVisit);
      } catch (e) {
        // Mémoire seule : exemples, ou tableaux de l'ancien stockage local (lus, jamais réécrits)
        state.mode = 'memory'; state.error = e.status === 401 ? 'jeton' : e.message; state.me = { id: 'memory', name: 'vous' };
        if (!state.items.some((d) => d.mine)) {
          const legacy = readLegacy();
          state.items = (legacy.length ? legacy : examples()).map((d) => ({ ...d, id: d.id || uid('d'), mine: true, readOnly: false, public: false }));
        }
      }
      state.loaded = true;
    })().finally(() => { state.loading = null; });
    return state.loading;
  }

  function readLegacy() {
    const s = app.store.get('od.dashboards', null);
    return s && Array.isArray(s.items) ? s.items.map((d) => migrateDash(app.clone(d))) : [];
  }
  /**
   * Première connexion au serveur : exemples, et reprise des tableaux de l'ancien stockage local
   * du navigateur (sauf les exemples non modifiés). Un tableau local qui avait été publié
   * remplace sa publication (c'est désormais le même objet). L'ancien stockage est ensuite effacé.
   */
  async function adoptLegacy(firstVisit) {
    const legacy = readLegacy();
    const ex = new Map(examples().map((x) => [x.origin.slice(8), JSON.stringify(strip(x))]));
    const todo = [];
    if (firstVisit) examples().forEach((x) => { if (!legacy.some((d) => d.id === x.origin.slice(8))) todo.push({ dashboard: x }); });
    legacy.forEach((d) => {
      const exId = ex.has(d.id) ? d.id : null;
      const body = strip({ ...d, ...(exId ? { origin: `example:${exId}` } : {}) }); delete body.pub; delete body.updated;
      if (exId && !firstVisit && mineItems().some((x) => x.origin === `example:${exId}`)) return;
      const pub = d.pub && mineItems().find((x) => x.id === d.pub.id);
      if (pub) todo.push({ id: pub.id, dashboard: body }); else todo.push({ dashboard: body });
    });
    if (!todo.length) { LEGACY_KEYS.forEach((k) => app.store.del(k)); return; }
    for (const t of todo) {
      const it = t.id ? await api('PUT', `/${t.id}`, { dashboard: t.dashboard }) : await api('POST', '', { dashboard: t.dashboard });
      const d = fromItem(it);
      const i = state.items.findIndex((x) => x.id === d.id);
      if (i >= 0) state.items[i] = d; else state.items.push(d);
    }
    LEGACY_KEYS.forEach((k) => app.store.del(k));
    if (legacy.length) app.toast(`Tableaux de ce navigateur enregistrés sur le serveur, sous votre compte OpenCTI (${legacy.length})`);
  }

  // Enregistrement automatique (regroupé par tableau, 600 ms après la dernière modification)
  const pending = new Map(); // id → timer
  const saving = { n: 0, error: null };
  function save(d = current) {
    if (!d || d.readOnly) return;
    if (state.mode !== 'server') { renderSaveState(); return; }
    clearTimeout(pending.get(d.id));
    pending.set(d.id, setTimeout(() => flush(d), 600));
    renderSaveState();
  }
  // Un seul envoi à la fois par tableau : le suivant part avec la version (rev) renvoyée par le précédent,
  // sinon deux enregistrements rapprochés passeraient pour une modification concurrente.
  const inflight = new Map(); // id → Promise
  function flush(d) {
    pending.delete(d.id);
    const prev = inflight.get(d.id) || Promise.resolve();
    const run = prev.then(() => send(d));
    inflight.set(d.id, run);
    run.finally(() => { if (inflight.get(d.id) === run) inflight.delete(d.id); });
    return run;
  }
  async function send(d) {
    if (!state.items.includes(d)) return; // supprimé ou remplacé entre-temps
    saving.n++; renderSaveState();
    try {
      const it = await api('PUT', `/${d.id}`, { dashboard: strip(d), rev: d.rev });
      d.rev = it.updated_at; saving.error = null;
    } catch (e) {
      if (e.status === 409 && e.item) {
        // Modifié ailleurs : on recharge la version la plus récente
        const fresh = fromItem(e.item);
        state.items[state.items.indexOf(d)] = fresh;
        if (current === d) { current = fresh; renderAll(); }
        app.toast(`« ${d.title} » a été modifié ailleurs : version la plus récente rechargée, votre dernière modification n’est pas enregistrée`);
      } else { saving.error = e.message; app.toast(`Enregistrement impossible : ${e.message}`); }
    } finally { saving.n--; renderSaveState(); }
  }
  /** Envoie tout ce qui attend (avant de quitter la page, de changer de compte…). */
  function flushAll() { [...pending.keys()].forEach((id) => { clearTimeout(pending.get(id)); const d = byId(id); if (d) flush(d); }); }
  async function create(d, { open = true, toast } = {}) {
    if (state.mode === 'server') {
      const it = await api('POST', '', { dashboard: strip(d) });
      d = fromItem(it);
    } else Object.assign(d, { id: d.id && !byId(d.id) ? d.id : uid('d'), mine: true, readOnly: false, public: false });
    state.items.push(d);
    if (open) app.go(`tableau/${d.id}`);
    if (toast) app.toast(toast);
    return d;
  }
  async function remove(d) {
    if (state.mode === 'server') await api('DELETE', `/${d.id}`);
    state.items = state.items.filter((x) => x !== d);
  }
  async function setPublic(d, pub) {
    if (state.mode !== 'server') { app.toast(pubUnavailable()); return; }
    if (pub && !confirm(`Rendre « ${d.title} » public ? Tous les utilisateurs de ce serveur le verront en lecture seule, avec leurs propres droits OpenCTI. Vos modifications leur seront visibles aussitôt.`)) return;
    if (!pub && !d.mine && !confirm(`Rendre « ${d.title} » (de ${d.owner.name}) privé ? Les autres utilisateurs ne le verront plus.`)) return;
    try {
      flushAll();
      const it = await api('PUT', `/${d.id}`, d.mine ? { public: pub, rev: d.rev } : { public: false });
      if (d.mine) { d.public = !!it.public; d.rev = it.updated_at; }
      else { state.items = state.items.filter((x) => x !== d); current = null; show(null); }
      app.toast(pub ? 'Tableau public : visible par tous, vos modifications s’y appliquent aussitôt' : 'Tableau privé');
      renderHeader();
    } catch (e) { app.toast(`Impossible : ${e.message}`); }
  }
  const pubUnavailable = () => (state.error === 'jeton'
    ? 'Renseignez votre jeton OpenCTI dans les Réglages : vos tableaux sont enregistrés sous votre compte.'
    : 'Les tableaux sont enregistrés par le serveur tools/serve.js : ouvrez la page servie par lui.');
  function copyToMine(d) {
    const c = strip(d);
    c.title = `${d.title} (copie)`;
    c.widgets.forEach((w) => { w.id = uid('w'); });
    create(c, { toast: 'Copié dans vos tableaux : vous pouvez le modifier' }).catch((e) => app.toast(`Copie impossible : ${e.message}`));
  }
  function rememberActive(id) {
    if (state.mode !== 'server' || state.me?.prefs?.activeId === id) return;
    state.me.prefs = { ...(state.me.prefs || {}), activeId: id };
    api('PUT', '/me', { prefs: { activeId: id } }).catch(() => {});
  }
  function renderSaveState() {
    const el = $('#dash-save');
    if (!el || !current) return;
    if (current.readOnly) { el.hidden = true; return; }
    el.hidden = false;
    const busy = saving.n > 0 || pending.size > 0;
    el.className = `save-state${state.mode !== 'server' ? ' warn' : saving.error ? ' err' : ''}`;
    el.textContent = state.mode !== 'server' ? '⚠ non enregistré' : busy ? 'Enregistrement…' : saving.error ? '⚠ échec de l’enregistrement' : '✓ Enregistré';
    el.title = state.mode !== 'server' ? `Tableaux en mémoire seulement, perdus à la fermeture de la page (${state.error === 'jeton' ? 'jeton OpenCTI absent ou refusé' : state.error}). ${pubUnavailable()} En attendant, « Exporter / importer » garde une copie.`
      : busy ? '' : saving.error || 'Enregistré sur le serveur, sous votre compte OpenCTI';
  }

  // ---------------------------------------------------------------------------
  // Affichage
  // ---------------------------------------------------------------------------
  function show(id) {
    if (!state.loaded) { loadDashboards().then(() => show(id)); return; }
    if (id && !byId(id)) app.toast('Tableau introuvable (supprimé, ou rendu privé par son auteur ?)');
    const d = (id && byId(id)) || byId(state.activeId) || mineItems()[0] || state.items[0];
    if (!d) { newDashboard(); return; }
    if (current !== d) { current = d; state.activeId = d.id; rememberActive(d.id); renderAll(); }
    else if (!$('#dash-grid').children.length) renderAll();
    watchPublic();
  }

  // Tableau public d'un autre utilisateur : relu à l'ouverture puis chaque minute, pour suivre
  // les modifications de son auteur sans recharger la page.
  let watchTimer = null;
  function watchPublic() {
    clearInterval(watchTimer);
    if (!current || !current.readOnly || state.mode !== 'server') return;
    const check = async () => {
      const d = current;
      if (!d || !d.readOnly || document.hidden || !location.hash.startsWith('#tableau')) return;
      try {
        const fresh = fromItem(await api('GET', `/${d.id}`));
        if (fresh.rev === d.rev || current !== d) return;
        state.items[state.items.indexOf(d)] = fresh;
        current = fresh; renderAll();
      } catch (e) {
        if (e.status === 404 && current === d) {
          state.items = state.items.filter((x) => x !== d);
          app.toast(`« ${d.title} » n’est plus public`); current = null; show(null);
        }
      }
    };
    check();
    watchTimer = setInterval(check, 60000);
  }

  function renderHeader() {
    const opt = (d, label) => h('option', { value: d.id, selected: d === current ? 'selected' : null }, label);
    const mine = mineItems(), others = state.items.filter((d) => !d.mine);
    const mineOpts = mine.map((d) => opt(d, `${d.title} (${d.widgets.length})${d.public ? ' · public' : ''}`));
    $('#dash-select').replaceChildren(...(others.length
      ? [h('optgroup', { label: 'Mes tableaux' }, mineOpts),
        h('optgroup', { label: 'Publics, des autres utilisateurs' }, others.map((d) => opt(d, `${d.title} — ${d.owner.name}`)))]
      : mineOpts));
    const ro = !!current.readOnly;
    if (ro) layoutMode = false;
    let pubLine = $('#dash-pub');
    if (!pubLine) { pubLine = h('p', { id: 'dash-pub', class: 'pub-line' }); $('#dash-desc').after(pubLine); }
    if (ro) {
      pubLine.replaceChildren(h('span', { class: 'chip pub' }, 'Public'), ` · tableau de ${current.owner.name}, en lecture seule ; ses modifications apparaissent ici aussitôt (« Gérer ⋯ » → « Copier dans mes tableaux » pour le modifier)`);
    } else if (current.public) {
      pubLine.replaceChildren(h('span', { class: 'chip pub' }, 'Public'), ' · visible par tous les utilisateurs, en lecture seule ; vos modifications leur sont visibles aussitôt');
    }
    pubLine.hidden = !ro && !current.public;
    renderSaveState();
    $('#dash-layout').hidden = ro;
    $('#dash-add').hidden = ro;
    $('#dash-grid').classList.toggle('readonly', ro);
    $('#dash-title').textContent = current.title;
    $('#dash-desc').textContent = current.description || '';
    $('#dash-desc').hidden = !current.description;
    const on = current.time.op !== 'all';
    $('#dash-time').classList.toggle('on', on);
    $('#dash-time-label').textContent = OD.time.describe(current.time, { fieldLabel: 'Date de chaque widget' });
    $('#dash-range').textContent = on ? rangeText(OD.time.range(current.time)) : '';
    $('#dash-layout').setAttribute('aria-pressed', String(layoutMode));
    $('#dash-layout').textContent = layoutMode ? 'Terminer la mise en page' : 'Mise en page';
    $('#dash-grid').classList.toggle('editing', layoutMode);
    $('#layout-help').hidden = !layoutMode;
  }

  function renderAll() {
    observers.forEach((o) => o.disconnect()); observers.clear();
    renderHeader();
    const grid = $('#dash-grid');
    if (!current.widgets.length && current.readOnly) {
      grid.replaceChildren(h('div', { class: 'panel', style: 'grid-column:span 12' }, h('div', { class: 'empty' }, 'Ce tableau public est vide.')));
      return;
    }
    if (!current.widgets.length) {
      grid.replaceChildren(h('div', { class: 'panel', style: 'grid-column:span 12' }, h('div', { class: 'empty' },
        'Ce tableau est vide. ', h('button', { type: 'button', class: 'btn small primary', onclick: () => openEditor(WG().blank('number'), { isNew: true }) }, '+ Ajouter un widget'),
        ' ou composez une requête dans l’explorateur puis « Enregistrer comme widget ».')));
      return;
    }
    grid.replaceChildren(...current.widgets.map(card));
    current.widgets.forEach((w) => runWidget(w));
  }

  // Clic sur une entité d'un widget : sa page dans OpenCTI (nouvel onglet), ou la fiche de Recherche en mode mock.
  // Entité ou relation : sa page dans OpenCTI ; en mode mock, sa fiche dans Recherche.
  function openEntity(x) {
    const id = typeof x === 'object' && x ? x.id : x;
    const link = app.openctiLink(id);
    if (link) window.open(link, '_blank', 'noopener');
    else OD.search.openEntity(id);
  }

  function card(w) {
    const T = WG().TYPE[w.type] || { name: w.type };
    const menu = h('div', { class: 'addmenu' });
    const mbtn = h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Autres actions', 'aria-expanded': 'false' }, '⋯');
    const others = mineItems().filter((d) => d !== current);
    const list = h('div', { class: 'addmenu-list right', role: 'menu', hidden: true },
      item('Dupliquer', 'Copie dans ce tableau', () => { const c = app.clone(w); c.id = uid('w'); c.title += ' (copie)'; current.widgets.splice(current.widgets.indexOf(w) + 1, 0, c); save(); renderAll(); }),
      others.length ? item('Copier vers…', others.map((d) => d.title).join(', '), null, others.map((d) => [d.title, () => { const c = app.clone(w); c.id = uid('w'); d.widgets.push(c); save(d); app.toast(`Copié dans « ${d.title} »`); }])) : null,
      item('Exporter (JSON)', 'Copier la définition du widget', () => app.copy(JSON.stringify(w, null, 2))),
      item('Supprimer', 'Retirer ce widget', () => { if (!confirm(`Supprimer le widget « ${w.title} » ?`)) return; current.widgets = current.widgets.filter((x) => x !== w); save(); renderAll(); app.toast('Widget supprimé'); }, null, 'danger'));
    mbtn.addEventListener('click', (e) => { e.stopPropagation(); const open = list.hidden; $$('.addmenu-list').forEach((m) => { m.hidden = true; }); list.hidden = !open; });
    menu.append(mbtn, list);
    const el = h('article', { class: `panel w t-${w.type}`, 'data-id': w.id, style: gridStyle(w) },
      h('div', { class: 'panel-head' },
        h('span', { class: 'drag', title: 'Déplacer', 'aria-label': 'Déplacer le widget' }, '⠿'),
        h('h3', { title: w.title }, w.title),
        h('div', { class: 'btn-row wactions' },
          w.type !== 'text' ? h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Rafraîchir', title: 'Rafraîchir', onclick: () => runWidget(w, true) }, '↻') : null,
          current.readOnly ? null : h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Modifier', title: `Modifier (${T.name})`, onclick: () => openEditor(app.clone(w)) }, '✎'),
          current.readOnly ? null : menu)),
      h('div', { class: 'panel-body' }, h('div', { class: 'loading' }, 'Chargement…')),
      h('div', { class: 'w-meta' }),
      h('span', { class: 'resize', title: 'Redimensionner', 'aria-label': 'Redimensionner le widget' }));
    bindDrag(el, w);
    return el;
  }
  function item(title, sub, fn, children, cls) {
    if (children) {
      return h('div', { class: 'sub' }, h('b', {}, title), children.map(([t, f]) => h('button', { type: 'button', role: 'menuitem', class: 'subitem', onclick: () => { closeMenus(); f(); } }, `→ ${t}`)));
    }
    return h('button', { type: 'button', role: 'menuitem', class: cls || null, onclick: () => { closeMenus(); fn(); } }, h('b', {}, title), h('small', {}, sub));
  }
  const closeMenus = () => $$('.addmenu-list').forEach((m) => { m.hidden = true; });
  const gridStyle = (w) => `--w:${Math.max(1, Math.min(12, w.layout.w))};--h:${Math.max(1, Math.min(14, w.layout.h))}`;

  // ---------------------------------------------------------------------------
  // Mémoire des requêtes GraphQL des widgets : une même requête (texte + variables) n'est envoyée
  // qu'une fois tant qu'on ne rafraîchit pas. Changer un réglage qui ne modifie pas les requêtes
  // (intervalle, tri, couleurs, attribut affiché…) recalcule le widget sans rien renvoyer à OpenCTI.
  // Les requêtes identiques de plusieurs widgets sont aussi partagées.
  // ---------------------------------------------------------------------------
  const memo = new Map();       // clé requête → Promise<données>
  let memoEng = null;
  function clearMemo() { memo.clear(); memoEng = null; }
  function memoEngine() {
    const base = app.engine;
    if (memoEng && memoEng._base === base) return memoEng;
    const t = base.t;
    const keyOf = (q, v) => `${q}\u0000${JSON.stringify(v ?? {})}`;
    // Copie à chaque lecture : le moteur peut retoucher les objets reçus.
    const read = (k) => memo.get(k).then((d) => structuredClone(d));
    const mt = Object.create(t);
    mt.request = (q, v, label) => {
      const k = keyOf(q, v);
      if (!memo.has(k)) {
        if (memo.size > 2000) memo.clear();
        const pr = t.request(q, v, label);
        memo.set(k, pr);
        pr.catch(() => memo.delete(k));
      }
      return read(k);
    };
    const eng = Object.create(base);
    eng._base = base;
    eng.t = mt;
    // Nombre de requêtes affiché sous le widget : seulement celles vraiment envoyées.
    eng.gql = function gql(ctx, q, v, label) { if (!memo.has(keyOf(q, v))) ctx.requests++; return mt.request(q, v, label); };
    memoEng = eng;
    return eng;
  }

  async function runWidget(w, force) {
    const el = $(`.w[data-id="${w.id}"]`);
    if (!el) return;
    const body = $('.panel-body', el), meta = $('.w-meta', el);
    // Deux clés : ce qui impose de relancer les requêtes (requête, dimension, mesure, période…),
    // et ce qui ne fait que remettre en forme les comptes déjà lus (valeurs affichées, noms des séries).
    // Couleurs, légende, colonnes… ne touchent qu'au dessin : aucune des deux.
    const keys = WG().cacheKeys(w, [current.time, app.settings.mode, app.settings.url]);
    const key = keys.data;
    const draw = (data) => {
      const size = { w: Math.max(120, body.clientWidth - 28), h: Math.max(60, body.clientHeight - 24) };
      try { body.replaceChildren(WG().render(w, data, size, { app, onEntity: openEntity })); }
      catch (e) { body.replaceChildren(h('div', { class: 'err-box' }, `Affichage impossible : ${e.message}`)); }
    };
    const observe = (data) => {
      if (observers.has(w.id)) observers.get(w.id).disconnect();
      let last = `${body.clientWidth}x${body.clientHeight}`, t;
      const ro = new ResizeObserver(() => {
        const now = `${body.clientWidth}x${body.clientHeight}`;
        if (now === last) return;
        last = now; clearTimeout(t); t = setTimeout(() => draw(data), 120);
      });
      ro.observe(body);
      observers.set(w.id, ro);
    };
    const c = cache.get(w.id);
    if (force) clearMemo();
    if (c && c.key === key && !force) {
      if (c.shape !== keys.shape) {
        try { c.data = await WG().reshape(w, c.data, { engine: memoEngine() }); c.shape = keys.shape; }
        catch (e) { body.replaceChildren(h('div', { class: 'err-box' }, `Échec : ${e.message}`)); return; }
      }
      draw(c.data); observe(c.data); meta.replaceChildren(...metaLine(w, c.data).filter(Boolean)); return;
    }
    body.replaceChildren(h('div', { class: 'loading' }, 'Exécution…'));
    try {
      if (w.type !== 'text') await app.ensureReady();
      // Même « maintenant » que le calcul précédent : les périodes relatives (30 derniers jours…)
      // donnent les mêmes bornes, donc les mêmes requêtes, déjà en mémoire.
      const now = c && !force ? c.now : new Date();
      const data = await WG().compute(w, { engine: memoEngine(), time: current.time, now });
      cache.set(w.id, { key, shape: keys.shape, data, now });
      if (!el.isConnected) return;
      draw(data); observe(data);
      meta.replaceChildren(...metaLine(w, data).filter(Boolean));
    } catch (e) {
      body.replaceChildren(h('div', { class: 'err-box' }, `Échec : ${e.message}`));
    }
  }
  function metaLine(w, data) {
    if (w.type === 'text') return [];
    const sels = w.dataSelection || [];
    const q = sels.length === 1 ? app.stripTags(app.phrase(sels[0].query)) : `${sels.length} sélections : ${sels.map((s) => s.label || '…').join(', ')}`;
    const own = (w.params.time || {}).mode;
    const t = data.time ? h('span', { class: `tchip${own === 'own' ? ' own' : ''}`, title: `${OD.time.describe(data.time, { fieldLabel: OD.time.FIELDS[data.timeField] || data.timeField })}\n${rangeText(data.range)}${own === 'own' ? '\n(temporalité propre au widget)' : '\n(temporalité du tableau)'}` },
      `⏱ ${OD.time.describe(data.time, { fieldLabel: OD.time.FIELDS[data.timeField] || data.timeField }).split(' · ')[1]}`)
      : own === 'none' && current.time.op !== 'all' ? h('span', { class: 'tchip', title: 'Ce widget ignore la temporalité du tableau' }, '⏱ toutes dates') : null;
    const warn = data.stats.warning ? h('span', { class: 'warn', title: data.stats.warning }, `⚠ ${data.stats.warnLabel || 'comptes partiels'}`) : null;
    return [t, warn, h('span', { title: data.stats.requests ? null : 'Recalculé à partir des données déjà chargées : aucune requête envoyée. ↻ pour recharger.' }, data.stats.requests ? `${data.stats.requests} req. · ${data.stats.ms} ms` : `données en mémoire · ${data.stats.ms} ms`), h('span', { class: 'q', title: q }, `· ${q}`)];
  }

  // ---------------------------------------------------------------------------
  // Mise en page : déplacer (poignée) et redimensionner (coin), souris et toucher
  // ---------------------------------------------------------------------------
  function bindDrag(el, w) {
    const handle = $('.drag', el), grip = $('.resize', el);
    handle.addEventListener('pointerdown', (e) => {
      if (!layoutMode) return;
      e.preventDefault();
      // Écouteurs sur window : déplacer la carte dans le DOM annule la capture du pointeur.
      el.classList.add('dragging');
      const move = (ev) => {
        const target = document.elementsFromPoint(ev.clientX, ev.clientY).find((n) => n.classList && n.classList.contains('w') && n !== el);
        if (!target) return;
        const r = target.getBoundingClientRect();
        const after = ev.clientX > r.left + r.width / 2 || ev.clientY > r.bottom - 12;
        const grid = el.parentNode;
        if (after) grid.insertBefore(el, target.nextSibling); else grid.insertBefore(el, target);
      };
      const up = () => {
        window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up);
        el.classList.remove('dragging');
        const order = $$('.w', el.parentNode).map((n) => n.dataset.id);
        current.widgets.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
        save();
      };
      window.addEventListener('pointermove', move); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
    });
    grip.addEventListener('pointerdown', (e) => {
      if (!layoutMode) return;
      e.preventDefault();
      grip.setPointerCapture(e.pointerId);
      const grid = el.parentNode;
      const colW = (grid.clientWidth - 11 * GAP) / 12 + GAP;
      const narrow = window.matchMedia('(max-width: 860px)').matches;
      const start = { x: e.clientX, y: e.clientY, w: w.layout.w, h: w.layout.h };
      el.classList.add('resizing');
      const move = (ev) => {
        const nw = narrow ? w.layout.w : Math.max(1, Math.min(12, start.w + Math.round((ev.clientX - start.x) / colW)));
        const nh = Math.max(1, Math.min(14, start.h + Math.round((ev.clientY - start.y) / (ROW + GAP))));
        if (nw !== w.layout.w || nh !== w.layout.h) { w.layout.w = nw; w.layout.h = nh; el.setAttribute('style', gridStyle(w)); el.dataset.size = `${nw} × ${nh}`; }
      };
      const up = () => { grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', up); grip.removeEventListener('pointercancel', up); el.classList.remove('resizing'); save(); };
      grip.addEventListener('pointermove', move); grip.addEventListener('pointerup', up); grip.addEventListener('pointercancel', up);
    });
  }

  // ---------------------------------------------------------------------------
  // Gestion des tableaux
  // ---------------------------------------------------------------------------
  function formDialog(title, fields, onOk, okLabel = 'Enregistrer') {
    const dlg = h('dialog', {});
    const inputs = {};
    const form = h('form', { method: 'dialog' },
      h('h3', {}, title),
      fields.map((f) => {
        const input = f.type === 'textarea' ? h('textarea', { rows: 3 }, f.value || '') : h('input', { type: f.type || 'text', value: f.value || '', required: f.required ? 'required' : null });
        if (f.type === 'textarea') input.value = f.value || '';
        inputs[f.key] = input;
        return h('label', { class: 'field' }, h('span', {}, f.label), input);
      }),
      h('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn ghost', value: 'cancel', type: 'submit', formnovalidate: 'formnovalidate' }, 'Annuler'),
        h('button', { class: 'btn primary', value: 'ok', type: 'submit' }, okLabel)));
    dlg.append(form);
    document.body.append(dlg);
    dlg.addEventListener('close', () => {
      if (dlg.returnValue === 'ok') onOk(Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, i.value.trim()])));
      dlg.remove();
    });
    dlg.showModal();
  }

  function newDashboard() {
    formDialog('Nouveau tableau de bord', [{ key: 'title', label: 'Titre', required: true }, { key: 'description', label: 'Description (facultatif)', type: 'textarea' }], (v) => {
      create({ title: v.title || 'Nouveau tableau', description: v.description, time: { ...OD.time.ALL }, widgets: [] }, { toast: 'Tableau créé' })
        .catch((e) => app.toast(`Création impossible : ${e.message}`));
    }, 'Créer');
  }

  function dashMenu() {
    const d = current;
    if (d.readOnly) {
      return [
        ['Copier dans mes tableaux', 'Copie modifiable, sous votre compte', () => copyToMine(d)],
        ['Exporter / importer', 'JSON de ce tableau ou de tous', openIo],
        ['Actualiser', 'Recharger les tableaux depuis le serveur', () => reload().then(() => app.toast(state.mode === 'server' ? 'Tableaux à jour' : `Serveur indisponible : ${state.error}`))],
        state.me && state.me.admin ? ['Rendre privé', `Tableau de ${d.owner.name} (droit administrateur OpenCTI)`, () => setPublic(d, false), 'danger'] : null,
      ].filter(Boolean);
    }
    const server = state.mode === 'server';
    return [
      !server ? ['Rendre public', pubUnavailable(), () => app.toast(pubUnavailable())]
        : d.public ? ['Rendre privé', 'Plus visible par les autres utilisateurs', () => setPublic(d, false)]
          : ['Rendre public', 'Visible par tous, en lecture seule ; vos modifications s’y appliquent aussitôt', () => setPublic(d, true)],
      ['Renommer / décrire', 'Titre et description', () => formDialog('Propriétés du tableau', [{ key: 'title', label: 'Titre', value: d.title, required: true }, { key: 'description', label: 'Description', type: 'textarea', value: d.description }], (v) => { d.title = v.title || d.title; d.description = v.description; save(d); renderHeader(); })],
      ['Dupliquer', 'Copie complète de ce tableau', () => {
        const c = strip(d); c.title += ' (copie)'; delete c.origin; c.widgets.forEach((w) => { w.id = uid('w'); });
        create(c, { toast: 'Tableau dupliqué' }).catch((e) => app.toast(`Copie impossible : ${e.message}`));
      }],
      ['Exporter / importer', 'JSON de ce tableau ou de tous', openIo],
      ['Restaurer les exemples', 'Ajoute les tableaux d’exemple manquants', async () => {
        let n = 0;
        try {
          for (const x of examples()) {
            const have = mineItems().find((y) => y.origin === x.origin);
            if (!have) { await create(x, { open: false }); n++; }
            else if (confirm(`Remplacer « ${have.title} » par sa version d’origine ?`)) { Object.assign(have, { title: x.title, description: x.description, time: x.time, widgets: x.widgets }); save(have); n++; }
          }
        } catch (e) { app.toast(`Restauration interrompue : ${e.message}`); }
        cache.clear(); clearMemo(); current = null; show(state.activeId); app.toast(`${n} tableau(x) restauré(s)`);
      }],
      ['Supprimer ce tableau', d.public ? 'Définitif, pour vous et pour ceux qui le voient en public' : 'Définitif', async () => {
        if (!confirm(`Supprimer le tableau « ${d.title} » et ses ${d.widgets.length} widget(s) ?${d.public ? ' Il est public : les autres utilisateurs ne le verront plus.' : ''}`)) return;
        try { clearTimeout(pending.get(d.id)); pending.delete(d.id); await remove(d); } catch (e) { app.toast(`Suppression impossible : ${e.message}`); return; }
        if (!mineItems().length) await create({ title: 'Mon tableau', description: '', time: { ...OD.time.ALL }, widgets: [] }, { open: false }).catch(() => {});
        current = null; state.activeId = (mineItems()[0] || state.items[0] || {}).id; app.go(`tableau/${state.activeId}`); app.toast('Tableau supprimé');
      }, 'danger'],
    ];
  }

  /** Recharge depuis le serveur (jeton changé, « Actualiser »…). */
  async function reload() {
    flushAll();
    state.loaded = false; state.items = state.mode === 'memory' ? state.items : [];
    await loadDashboards();
    const keep = current && byId(current.id);
    current = null;
    show(keep ? keep.id : null);
  }

  function openIo() {
    const dlg = $('#io-dialog');
    $('#io-scope').value = 'one';
    const fill = () => { $('#io-text').value = JSON.stringify($('#io-scope').value === 'all' ? { items: mineItems().map((d) => ({ id: d.id, ...strip(d) })) } : { id: current.id, ...strip(current) }, null, 2); };
    $('#io-scope').onchange = fill;
    fill();
    $('#io-error').hidden = true;
    dlg.showModal();
  }
  function parseImport(text) {
    const d = JSON.parse(text);
    const list = Array.isArray(d.items) ? d.items : [d];
    list.forEach((x, i) => {
      if (!Array.isArray(x.widgets)) throw new Error(`tableau ${i + 1} : "widgets" doit être une liste`);
      x.widgets = x.widgets.map(WG().migrate);
      x.widgets.forEach((w, j) => {
        if (!WG().TYPE[w.type]) throw new Error(`widget ${j + 1} : type inconnu « ${w.type} »`);
        if (WG().TYPE[w.type].limit && !(w.dataSelection || []).every((s) => s.query && s.query.type)) throw new Error(`widget ${j + 1} sans requête valide`);
        w.id = w.id || uid('w');
      });
      x.time = OD.time.migrate(x.time || x.period); delete x.period;
      x.title = x.title || 'Tableau importé';
    });
    return list;
  }
  /** Importe : un tableau à vous (même id) est remplacé, les autres sont ajoutés à vos tableaux. */
  async function importDashboards(list) {
    let last = null;
    for (const x of list) {
      const existing = x.id && byId(x.id);
      if (existing && existing.mine) { Object.assign(existing, strip(x)); save(existing); last = existing; }
      else last = await create(strip(x), { open: false });
    }
    cache.clear(); clearMemo();
    current = null; app.go(`tableau/${last.id}`); show(last.id);
    return list.length;
  }

  // ---------------------------------------------------------------------------
  // Temporalité : éditeur partagé (tableau et widget)
  // ---------------------------------------------------------------------------
  const pad = (n) => String(n).padStart(2, '0');
  const localDay = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  function rangeText(r) {
    if (!r) return 'toutes dates';
    const f = (d) => d.toLocaleString('fr-FR', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
    return `${r.start ? f(r.start) : '…'} → ${r.end ? f(r.end) : 'maintenant'}`;
  }
  function defaultsFor(op) {
    const today = localDay(new Date());
    return {
      last: { n: 7, unit: 'days' },
      gt: { from: { mode: 'rel', n: 30, unit: 'days' } },
      lt: { to: { mode: 'abs', date: today } },
      between: { from: { mode: 'abs', date: `${today.slice(0, 8)}01` }, to: { mode: 'rel', n: 0, unit: 'days' } },
      on: { from: { mode: 'abs', date: today } },
      all: {},
    }[op];
  }

  /** Éditeur de temporalité. t est modifié en place ; autoLabel nomme le champ « auto ». */
  function timeEditor(t, { autoLabel, onChange = () => {} }) {
    const box = h('div', { class: 'time-ed' });
    const changed = () => { onChange(t); draw(); };
    const unitSel = (obj, key = 'unit') => app.sel(Object.entries(OD.time.UNITS).map(([k, v]) => [k, v[1]]), obj[key] || 'days', (v) => { obj[key] = v; changed(); }, { 'aria-label': 'Unité' });
    const num = (obj, min = 0) => h('input', { type: 'number', min, step: 1, value: obj.n ?? 0, 'aria-label': 'Nombre', class: 'n', onchange: (e) => { obj.n = Math.max(min, Number(e.target.value) || 0); changed(); } });
    function valueEd(key, label, { dayOnly = false } = {}) {
      const v = t[key] || (t[key] = { mode: 'abs', date: localDay(new Date()) });
      const seg = h('div', { class: 'seg', role: 'group', 'aria-label': `${label} : type de date` },
        h('button', { type: 'button', 'aria-pressed': String(v.mode !== 'rel'), onclick: () => { if (v.mode === 'rel') { t[key] = { mode: 'abs', date: localDay(OD.time.resolve(v, new Date())) }; changed(); } } }, 'Date précise'),
        h('button', { type: 'button', 'aria-pressed': String(v.mode === 'rel'), onclick: () => { if (v.mode !== 'rel') { t[key] = { mode: 'rel', n: 1, unit: 'days' }; changed(); } } }, 'Relative à maintenant'));
      let inputs;
      if (v.mode === 'rel') {
        inputs = h('span', { class: 'rel-in' }, 'il y a', num(v), unitSel(v), h('span', { class: 'muted' }, Number(v.n) ? '' : '(= maintenant)'));
      } else {
        const [d, tm] = String(v.date || '').split('T');
        const di = h('input', { type: 'date', value: d || '', 'aria-label': `${label} : date` });
        const ti = dayOnly ? null : h('input', { type: 'time', value: tm || '', 'aria-label': `${label} : heure (facultative)` });
        const upd = () => { v.date = di.value ? `${di.value}${ti && ti.value ? `T${ti.value}` : ''}` : ''; changed(); };
        di.addEventListener('change', upd); if (ti) ti.addEventListener('change', upd);
        inputs = h('span', { class: 'rel-in' }, di, ti, ti ? h('span', { class: 'muted' }, 'heure facultative') : null);
      }
      return h('div', { class: 'time-val' }, h('span', { class: 'lbl' }, label), seg, inputs);
    }
    function draw() {
      const fieldOpts = [...(autoLabel ? [['auto', autoLabel]] : []), ...Object.entries(OD.time.FIELDS)];
      const rows = [
        h('div', { class: 'two' },
          h('label', { class: 'field' }, h('span', {}, 'Date filtrée'), app.sel(fieldOpts, t.field || 'auto', (v) => { t.field = v; changed(); })),
          h('label', { class: 'field' }, h('span', {}, 'Condition'), app.sel(Object.entries(OD.time.OPS), t.op || 'all', (v) => {
            ['n', 'unit', 'from', 'to'].forEach((k) => delete t[k]); t.op = v; Object.assign(t, defaultsFor(v)); changed();
          }))),
      ];
      if (t.op === 'last') {
        rows.push(h('div', { class: 'time-val' }, h('span', { class: 'lbl' }, 'Les derniers'), h('span', { class: 'rel-in' }, num(t, 1), unitSel(t))));
        rows.push(h('div', { class: 'presets' }, OD.time.PRESETS.map(([n, u]) => h('button', { type: 'button', class: 'facet', 'aria-pressed': String(Number(t.n) === n && t.unit === u), onclick: () => { t.n = n; t.unit = u; changed(); } },
          `${n} ${OD.time.UNITS[u][n > 1 ? 1 : 0].replace('minutes', 'min').replace('minute', 'min')}`))));
      }
      if (t.op === 'gt') rows.push(valueEd('from', 'Après'));
      if (t.op === 'lt') rows.push(valueEd('to', 'Avant'));
      if (t.op === 'between') rows.push(valueEd('from', 'Du'), valueEd('to', 'Au'));
      if (t.op === 'on') rows.push(valueEd('from', 'Le', { dayOnly: true }));
      const r = OD.time.range(t);
      rows.push(h('p', { class: 'time-sum' }, h('b', {}, OD.time.describe(t, { fieldLabel: autoLabel })), t.op !== 'all' ? h('span', {}, `Soit actuellement : ${rangeText(r)}`) : null));
      const ONLY = { published: 'les rapports', first_seen: 'les modes opératoires, campagnes et observations', last_seen: 'les modes opératoires, campagnes et observations' };
      if (t.op !== 'all' && ONLY[t.field]) rows.push(h('p', { class: 'note', style: 'margin:0' }, `« ${OD.time.FIELDS[t.field]} » n’existe que pour ${ONLY[t.field]} : les widgets sur d’autres types n’auront aucun résultat. ${autoLabel ? `Choisissez plutôt « ${autoLabel} ».` : ''}`));
      box.replaceChildren(...rows);
    }
    draw();
    return box;
  }

  function openTimeDialog() {
    const t = app.clone(current.time);
    const dlg = h('dialog', { class: 'time-dlg' });
    dlg.append(h('form', { method: 'dialog' },
      h('h3', {}, 'Temporalité du tableau de bord'),
      h('p', { class: 'muted', style: 'margin:0' }, 'S’applique à tous les widgets, sauf ceux qui ont leur propre temporalité. Les dates relatives sont recalculées à chaque rafraîchissement.'),
      timeEditor(t, { autoLabel: 'Date de chaque widget' }),
      h('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn ghost', value: 'cancel', type: 'submit' }, 'Annuler'),
        h('button', { class: 'btn primary', value: 'ok', type: 'submit' }, 'Appliquer'))));
    document.body.append(dlg);
    dlg.addEventListener('close', () => { if (dlg.returnValue === 'ok') { current.time = t; save(); renderAll(); } dlg.remove(); });
    dlg.showModal();
  }

  // ---------------------------------------------------------------------------
  // Éditeur de widget : des sections numérotées, chacune une question simple.
  //   Visualisation → Données → Une valeur par… / Axe du temps → Nombre affiché →
  //   Valeurs affichées → Affichage → Période → Taille
  // ---------------------------------------------------------------------------
  const TYPE_GROUPS = [
    ['Chiffre', ['number', 'attribute']],
    ['Listes', ['list', 'timeline', 'bookmark']],
    ['Répartitions', ['distribution-list', 'donut', 'horizontal-bar', 'radar', 'polar-area', 'tree', 'wordcloud', 'map']],
    ['Évolution dans le temps', ['vertical-bar', 'line', 'area', 'heatmap']],
    ['Autre', ['text']],
  ];
  const LINK_DIMS = ['related', 'container', 'contained', 'containedRel'];
  const srcType = (w) => (w.dataSelection[0] && w.dataSelection[0].query.type) || 'Stix-Domain-Object';
  const typeLabel = (t) => app.typeLabel(t);
  /** Toutes les séries portent-elles sur des relations (page Relations d'OpenCTI) ? */
  const relSrc = (w) => w.dataSelection.length > 0 && w.dataSelection.every((d) => OD.rel.isQuery(d.query));
  const CONTAINERS = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'];
  const fieldWrap = (label, input, hint) => h('label', { class: 'field' }, h('span', {}, label), input, hint ? h('p', { class: 'muted', style: 'margin:0' }, hint) : null);

  /** Section numérotée de l'éditeur. */
  function section(n, title, ...children) {
    const kids = children.flat().filter(Boolean);
    if (!kids.length) return null;
    return h('section', { class: 'wsec' }, h('h4', {}, h('span', { class: 'wsec-n' }, String(n)), title), ...kids);
  }

  function timeSection(w) {
    const p = w.params;
    const T = WG().TYPE[w.type];
    const mode = (p.time && p.time.mode) || 'inherit';
    const dash = byId(editor.targetId) || current;
    const opts = [['inherit', `Celle du tableau (${OD.time.describe(dash.time, { fieldLabel: 'date du widget' })})`], ['own', 'Propre à ce widget'], ['none', 'Aucune : tout l’historique']];
    const parts = [];
    // La date du widget (période « auto », tri) ; pour les séries temporelles, c'est la date de l'axe.
    if (T.cat !== 'timeseries') {
      const hint = { list: 'Sert à la période et au tri de la liste.', attribute: 'Sert à la période ; l’entité la plus récente est affichée.' }[T.cat] || 'Sert à la période.';
      parts.push(fieldWrap('Date du widget', app.sel(Object.entries(OD.time.FIELDS), p.dateField || WG().defaultDateField(w.dataSelection[0]?.query), (v) => { p.dateField = v; renderEditor(); }), hint));
    }
    parts.push(fieldWrap('Période appliquée', app.sel(opts, mode, (v) => {
      if (v === 'inherit') delete p.time;
      else if (v === 'none') p.time = { mode: 'none' };
      else p.time = { mode: 'own', ...(dash.time.op !== 'all' ? app.clone(dash.time) : { field: 'auto', op: 'last', n: 30, unit: 'days' }) };
      renderEditor();
    }, { 'aria-label': 'Période' })));
    if (mode === 'own') parts.push(timeEditor(p.time, { autoLabel: 'Date du widget' }));
    if (T.cat === 'number') parts.push(h('p', { class: 'muted', style: 'margin:0' }, 'Si la période a un début (ex. 7 derniers jours), le nombre est comparé à la période précédente de même durée.'));
    return parts;
  }

  // ---------------------------------------------------------------------------
  // Éditeur de widget
  // ---------------------------------------------------------------------------
  let editor = null; // { w, isNew, targetId }

  function newWidgetFromQuery(query, phrase) {
    const w = WG().blank('list');
    w.title = phrase.replace(/^les /, '').slice(0, 80);
    w.title = w.title.charAt(0).toUpperCase() + w.title.slice(1);
    w.dataSelection = [{ label: '', query }];
    w.params.dateField = WG().defaultDateField(query);
    // Depuis l'explorateur, le tableau courant n'est pas forcément encore chargé.
    if (!state.loaded) { loadDashboards().then(() => newWidgetFromQuery(query, phrase)); return; }
    const local = current && !current.readOnly ? current : (mineItems().find((d) => d.id === state.activeId) || mineItems()[0]);
    if (!local) { app.toast('Créez d’abord un tableau de bord'); return; }
    show(local.id);
    app.go(`tableau/${current.id}`);
    openEditor(w, { isNew: true });
  }

  function openEditor(w, { isNew = false, targetId = null } = {}) {
    editor = { w, isNew: isNew || !current.widgets.some((x) => x.id === w.id), targetId: targetId || current.id };
    renderEditor();
    const dlg = $('#wedit');
    if (!dlg.open) dlg.showModal();
  }

  function renderEditor() {
    const { w } = editor;
    const T = WG().TYPE[w.type];
    const dlg = $('#wedit');
    // Le contenu est reconstruit à chaque changement : on garde la position de défilement
    // et le champ actif, pour ne pas renvoyer l'utilisateur en haut du panneau.
    const oldBody = dlg.querySelector('.wedit-body');
    const scroll = oldBody ? oldBody.scrollTop : 0;
    const active = document.activeElement && dlg.contains(document.activeElement) ? document.activeElement.getAttribute('aria-label') : null;
    const btn = (t) => h('button', {
      type: 'button', role: 'radio', 'aria-checked': String(t.key === w.type), title: t.name,
      onclick: () => changeType(t.key),
    }, h('span', { class: 'ico' }, t.icon), h('span', {}, t.name), t.limit > 1 ? h('small', {}, `jusqu’à ${t.limit} séries`) : null);
    const types = h('div', { class: 'wtype-groups', role: 'radiogroup', 'aria-label': 'Type de widget' },
      TYPE_GROUPS.map(([g, keys]) => h('div', { class: 'wtype-group' }, h('span', { class: 'wtype-g' }, g),
        h('div', { class: 'wtypes' }, keys.map((k) => btn(WG().TYPE[k]))))));

    const title = h('input', { type: 'text', value: w.title, oninput: (e) => { w.title = e.target.value; } });
    const target = editor.isNew && mineItems().length > 1 ? app.sel(mineItems().map((d) => [d.id, d.title]), editor.targetId, (v) => { editor.targetId = v; }, { 'aria-label': 'Tableau' }) : null;
    const sizeRow = h('div', { class: 'two' },
      fieldWrap('Largeur (colonnes sur 12)', app.sel([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map((n) => [String(n), `${n}${n === 12 ? ' (pleine largeur)' : ''}`]), String(w.layout.w), (v) => { w.layout.w = Number(v); })),
      fieldWrap('Hauteur (lignes de 72 px)', app.sel([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14].map((n) => [String(n), String(n)]), String(w.layout.h), (v) => { w.layout.h = Number(v); })));

    let n = 0;
    const sec = (titleTxt, ...kids) => { const el = section(n + 1, titleTxt, ...kids); if (el) n += 1; return el; };
    const dist = T.cat === 'distribution';
    const counted = ['number', 'distribution', 'timeseries'].includes(T.cat);
    const body = [
      sec('Visualisation', types, h('div', { class: 'two' }, fieldWrap('Titre', title), target ? fieldWrap('Tableau de bord', target) : null)),
      T.limit ? sec(T.limit > 1 ? `Données : quelles entités ? (${w.dataSelection.length}/${T.limit} séries)` : 'Données : quelles entités ?', dataSection(w, T)) : null,
      T.cat === 'text' ? sec('Contenu', textEditor(w)) : null,
      dist ? sec(w.type === 'map' ? 'Pays affichés' : 'Une valeur (barre, part…) par', w.type === 'map' ? mapDimEditor(w) : dimEditor(w)) : null,
      T.cat === 'timeseries' ? sec('Axe du temps', axisEditor(w, T)) : null,
      counted && !relSrc(w) ? sec(measureTitle(w, T), measureEditor(w)) : null,
      dist && w.type !== 'map' ? sec('Valeurs affichées', valuesEditor(w)) : null,
      sec('Affichage', displayEditor(w, T)),
      T.limit ? sec('Période', timeSection(w)) : null,
      sec('Taille', sizeRow),
    ];
    dlg.replaceChildren(h('form', { method: 'dialog', class: 'wedit', onsubmit: (e) => e.preventDefault() },
      h('div', { class: 'wedit-head' }, h('h3', {}, editor.isNew ? 'Nouveau widget' : 'Modifier le widget'),
        h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Fermer', onclick: () => dlg.close() }, '✕')),
      h('div', { class: 'wedit-body' }, body),
      h('div', { class: 'btn-row wedit-foot' },
        h('button', { type: 'button', class: 'btn ghost', onclick: () => dlg.close() }, 'Annuler'),
        h('button', { type: 'button', class: 'btn primary', onclick: commitEditor }, editor.isNew ? 'Ajouter au tableau' : 'Enregistrer'))));
    const body2 = dlg.querySelector('.wedit-body');
    if (body2 && scroll) body2.scrollTop = scroll;
    if (active) {
      const el = [...dlg.querySelectorAll('[aria-label]')].find((x) => x.getAttribute('aria-label') === active);
      if (el && el.focus) el.focus({ preventScroll: true });
    }
  }

  function changeType(type) {
    const { w } = editor;
    const fresh = WG().blank(type);
    const T = WG().TYPE[type];
    const oldT = WG().TYPE[w.type];
    // on garde les sélections compatibles et les paramètres communs
    w.params = { ...fresh.params, ...(oldT.cat === T.cat ? w.params : {}), ...(w.params.dateField ? { dateField: w.params.dateField } : {}) };
    if (type === 'map') w.params = { ...w.params, ...fresh.params };
    if (w.title === oldT.name) w.title = T.name;
    if (w.dataSelection.length > T.limit) app.toast(`${T.name} : ${T.limit} sélection(s) maximum, les suivantes sont retirées`);
    w.dataSelection = w.dataSelection.slice(0, T.limit);
    if (T.limit && !w.dataSelection.length) w.dataSelection.push({ label: '', query: { type: type === 'map' ? 'Intrusion-Set' : type === 'attribute' ? 'Malware' : 'Report' } });
    if (w.layout.w === oldT.size[0] && w.layout.h === oldT.size[1]) w.layout = { w: T.size[0], h: T.size[1] };
    w.type = type;
    renderEditor();
  }

  function dataSection(w, T) {
    const rows = w.dataSelection.map((s, i) => {
      const json = h('textarea', { class: 'code', rows: 6, spellcheck: 'false', hidden: true });
      json.value = JSON.stringify(s.query, null, 2);
      const err = h('div', { class: 'err-box', hidden: true });
      return h('div', { class: 'dsel' },
        h('div', { class: 'dsel-row' },
          T.limit > 1 ? h('i', { class: 'swatch', style: `background:var(--s${i + 1})` }) : null,
          T.limit > 1 || w.type === 'horizontal-bar' ? h('input', { type: 'text', value: s.label, placeholder: `Nom de la série ${i + 1}`, 'aria-label': 'Nom de la série', oninput: (e) => { s.label = e.target.value; } }) : null,
          h('div', { class: 'btn-row' },
            h('button', { type: 'button', class: 'btn small', onclick: () => editInExplorer(i) }, 'Modifier dans l’explorateur'),
            h('button', { type: 'button', class: 'btn small ghost', onclick: () => { json.hidden = !json.hidden; } }, 'JSON'),
            T.limit > 1 || w.dataSelection.length > 1 ? h('button', { type: 'button', class: 'btn small ghost x', 'aria-label': 'Retirer', onclick: () => { w.dataSelection.splice(i, 1); renderEditor(); } }, '✕') : null)),
        h('p', { class: 'dsel-q', html: null }, (() => { const d = document.createElement('span'); d.innerHTML = `${app.phrase(s.query)}.`; return d; })()),
        json,
        err,
        (() => {
          json.addEventListener('change', () => {
            try { const q = JSON.parse(json.value); if (!q.type) throw new Error('"type" obligatoire'); s.query = q; err.hidden = true; renderEditor(); }
            catch (e) { err.hidden = false; err.textContent = `JSON invalide : ${e.message}`; }
          });
          return null;
        })());
    });
    const addOpts = [['', T.limit > 1 ? '+ Ajouter une série…' : '+ Ajouter une requête…'], ['explorer', 'Requête actuelle de l’explorateur'],
      ...OD.examples.map((e) => [`ex:${e.id}`, `Exemple : ${e.title}`]), ['blank', 'Nouvelle requête (ouvrir l’explorateur)']];
    const add = w.dataSelection.length < T.limit ? app.sel(addOpts, '', (v) => {
      if (!v) return;
      let q;
      if (v === 'explorer') q = app.currentQuery();
      else if (v.startsWith('ex:')) q = app.clone(OD.examples.find((e) => e.id === v.slice(3)).query);
      else q = { type: w.type === 'map' ? 'Intrusion-Set' : 'Report' };
      if (!q) return;
      w.dataSelection.push({ label: '', query: q });
      if (v === 'blank') editInExplorer(w.dataSelection.length - 1); else renderEditor();
    }, { 'aria-label': 'Ajouter une sélection' }) : null;
    return h('div', { class: 'field' },
      T.limit > 1 ? h('p', { class: 'muted', style: 'margin:0' }, 'Chaque requête forme une série (une couleur).') : null,
      rows, add);
  }

  function editInExplorer(i) {
    const ed = editor;
    const s = ed.w.dataSelection[i];
    $('#wedit').close();
    app.editSeries(s.query, {
      title: `Requête ${ed.w.dataSelection.length > 1 ? `de la série « ${s.label || i + 1} » ` : ''}du widget « ${ed.w.title} »`,
      onSave: (q) => { s.query = q; reopen(ed); },
      onCancel: () => reopen(ed),
    });
  }
  function reopen(ed) {
    app.go(`tableau/${ed.targetId}`);
    editor = ed;
    renderEditor();
    $('#wedit').showModal();
  }

  function relatedEditor(w, { fixedTarget } = {}) {
    const p = w.params;
    p.related = p.related || { relationship: [], direction: 'out', targetType: 'Country' };
    const r = p.related;
    if (fixedTarget) r.targetType = fixedTarget;
    const src = (w.dataSelection[0] && w.dataSelection[0].query.type) || 'Stix-Domain-Object';
    const { out, in: inn } = OD.types.possibleRelations(app.relMap().mapping, src, r.targetType);
    const rels = r.direction === 'out' ? out : r.direction === 'in' ? inn : [...new Set([...out, ...inn])].sort();
    const cur = (r.relationship || [])[0] || '';
    const relOpts = [['', 'toute relation'], ...rels.map((x) => [x, x])];
    if (cur && !rels.includes(cur)) relOpts.push([cur, `${cur} (non prévue par le schéma)`]);
    return h('div', { class: 'rel-edit' },
      app.sel([['out', `${app.noun(src, 1)} → entité liée`], ['in', `entité liée → ${app.noun(src, 1)}`], ['both', 'peu importe le sens']], r.direction || 'out', (v) => { r.direction = v; renderEditor(); }, { 'aria-label': 'Sens' }),
      app.sel(relOpts, cur, (v) => { r.relationship = v ? [v] : []; }, { 'aria-label': 'Relation', class: 'rel-select' }),
      fixedTarget ? h('span', { class: 'chip' }, 'Pays') : app.sel(app.TYPES.filter(([t]) => t !== 'Stix-Domain-Object'), r.targetType, (v) => { r.targetType = v; renderEditor(); }, { 'aria-label': 'Type de l’entité liée' }));
  }

  /** Type de l'entité liée pour « conteneur qui les cite » / « entité contenue ». */
  function linkedEditor(w, srcIsContainer) {
    const p = w.params;
    p.linked = p.linked || {};
    const containers = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'];
    const label = (t) => app.TYPES.find(([v]) => v === t)?.[1] || t;
    if (p.attribute === 'container') {
      return h('div', { class: 'rel-edit' },
        app.sel([['', 'tout conteneur'], ...containers.map((t) => [t, label(t)])], p.linked.targetType || '', (v) => { p.linked.targetType = v || undefined; renderEditor(); }, { 'aria-label': 'Type de conteneur' }));
    }
    return h('div', { class: 'field' },
      h('div', { class: 'rel-edit' },
        app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Container'].includes(t))], p.linked.targetType || '', (v) => { p.linked.targetType = v || undefined; renderEditor(); }, { 'aria-label': 'Type de l’entité contenue' })),
      srcIsContainer ? null : h('div', { class: 'note' }, 'Seuls les résultats qui sont des conteneurs (rapports, groupements…) contiennent des entités : choisissez un type de conteneur dans la requête.'));
  }

  /**
   * Relation citée dans le conteneur (containedRel) : type de relation, extrémité retenue, type de l'entité.
   * target : objet modifié (p.linked, ou p.measure pour « Compter »).
   */
  function relInContainerFields(target, { fixedTarget, srcIsContainer = true, onChange = renderEditor } = {}) {
    if (fixedTarget) target.targetType = fixedTarget;
    const end = target.end || 'to';
    const tt = target.targetType || 'Stix-Core-Object';
    const { out, in: inn } = OD.types.possibleRelations(app.relMap().mapping, 'Stix-Core-Object', tt);
    const rels = end === 'to' ? out : end === 'from' ? inn : [...new Set([...out, ...inn])].sort();
    const cur = asList(target.relationship)[0] || '';
    const relOpts = [['', 'toute relation'], ...rels.map((x) => [x, x])];
    if (cur && !rels.includes(cur)) relOpts.push([cur, `${cur} (non prévue par le schéma)`]);
    return h('div', { class: 'field' },
      h('div', { class: 'rel-edit' },
        app.sel(relOpts, cur, (v) => { target.relationship = v ? [v] : []; onChange(); }, { 'aria-label': 'Relation citée', class: 'rel-select' }),
        app.sel([['to', 'côté cible (to)'], ['from', 'côté source (from)'], ['both', 'les deux côtés']], end, (v) => { target.end = v; onChange(); }, { 'aria-label': 'Extrémité de la relation' }),
        fixedTarget ? h('span', { class: 'chip' }, 'Pays')
          : app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Container'].includes(t))], target.targetType || '', (v) => { target.targetType = v || undefined; onChange(); }, { 'aria-label': 'Type de l’entité' })),
      fixedTarget ? null : h('p', { class: 'muted', style: 'margin:0' }, 'Seules les relations citées dans les rapports comptent, pas celles du reste de la plateforme.'),
      srcIsContainer ? null : h('div', { class: 'note' }, 'Seuls les conteneurs (rapports, groupements…) citent des relations : choisissez un type de conteneur dans la requête.'));
  }
  function containedRelEditor(w, opts = {}) {
    const p = w.params;
    p.linked = p.linked || { relationship: ['targets'], end: 'to' };
    return relInContainerFields(p.linked, opts);
  }

  const fieldDiv = (label, ...kids) => h('div', { class: 'field' }, h('span', {}, label), ...kids);
  const muted = (txt) => (txt ? h('p', { class: 'muted', style: 'margin:0' }, txt) : null);

  /**
   * Attributs de répartition qui ont un sens pour ces types : ceux de tous les types d'abord, puis ceux
   * propres à certains (« Éditeur (logiciels) »), chacun par ordre alphabétique.
   * cur : valeur actuelle, gardée (signalée) si elle ne s'applique pas à ces types.
   */
  function attrOptions(types, cur) {
    const cmp = (a, b) => a.label.localeCompare(b.label, 'fr', { sensitivity: 'base' });
    const list = OD.agg.groupByFor(types);
    const who = (ts) => (ts.length > 3 ? `${ts.slice(0, 3).map((t) => app.noun(t)).join(', ')}…` : ts.map((t) => app.noun(t)).join(', '));
    const out = [...list.filter((a) => a.common).sort(cmp), ...list.filter((a) => !a.common).sort(cmp)]
      .map((a) => [a.key, a.common ? a.label : `${a.label} (${who(a.types)})`]);
    const g = OD.agg.GROUP_BY[cur];
    if (g && !out.some(([k]) => k === cur)) out.push([cur, `${g.label} (sans objet pour ${app.noun(asList(types)[0] || 'Stix-Core-Object')})`]);
    return out;
  }
  /** Types des résultats du widget (toutes les séries). */
  const srcTypes = (w) => [...new Set(w.dataSelection.flatMap((d) => asList(d.query && d.query.type)))];

  /** « Une valeur par » : un attribut des résultats, ou une entité liée (puis le lien et ce qui forme la valeur). */
  function dimEditor(w) {
    const p = w.params;
    const src = srcType(w);
    const S = app.noun(src);
    const isCont = OD.types.expandTypes(['Container']).includes(src) || src === 'Container';
    const cur = p.attribute || 'entity_type';
    const o = ([v, l]) => h('option', { value: v, selected: v === cur ? 'selected' : null }, l);
    const onlyCont = isCont ? '' : ' (résultats = rapports…)';
    // Relations : leurs attributs (type, source, cible…) ; pas d'entité liée
    if (relSrc(w)) {
      return [h('select', { 'aria-label': 'Une valeur par', onchange: (e) => { p.attribute = e.target.value; renderEditor(); } },
        attrOptions(srcTypes(w), cur).map(o))];
    }
    const parts = [h('select', { 'aria-label': 'Une valeur par', onchange: (e) => { p.attribute = e.target.value; renderEditor(); } },
      h('optgroup', { label: `Un attribut des ${S}` }, attrOptions(srcTypes(w), cur).map(o)),
      h('optgroup', { label: `Une entité liée aux ${S}` }, [
        ['related', 'entité liée par une relation (pays ciblé, malware utilisé…)'],
        ['container', 'rapport / conteneur qui les cite'],
        ['contained', `entité qu’ils contiennent${onlyCont}`],
        ['containedRel', `entité au bout d’une relation qu’ils citent${onlyCont}`]].map(o)))];
    if (LINK_DIMS.includes(cur)) {
      const link = cur === 'related' ? relatedEditor(w)
        : cur === 'containedRel' ? containedRelEditor(w, { srcIsContainer: isCont })
          : linkedEditor(w, isCont);
      parts.push(h('div', { class: 'sub' }, fieldDiv('Lien', link), linkedValueEditor(w)));
    }
    return parts;
  }

  /** Ce qui forme chaque valeur quand on répartit par entité liée : l'entité elle-même ou l'un de ses attributs. */
  function linkedValueEditor(w) {
    const p = w.params;
    const lt = p.attribute === 'related' ? p.related?.targetType : p.linked?.targetType;
    const one = lt ? app.noun(lt, 1) : p.attribute === 'container' ? 'conteneur' : 'entité liée';
    const attr = p.linkedAttribute || 'entity';
    // Attributs du type de l'entité liée (« Éditeur » pour un logiciel) ; sans type : ceux de tous les types possibles.
    const types = lt ? [lt] : p.attribute === 'container' ? ['Container'] : [];
    return fieldWrap(`Valeur retenue pour chaque ${one}`, app.sel([['entity', `son nom (une valeur par ${one})`], ...attrOptions(types, p.linkedAttribute).map(([k, l]) => [k, `son attribut « ${l} »`])], attr, (v) => { p.linkedAttribute = v === 'entity' ? undefined : v; renderEditor(); }, { 'aria-label': 'Valeur de l’entité liée' }),
      attr === 'entity' ? null : 'Un résultat lié à plusieurs valeurs compte dans chacune.');
  }

  function mapDimEditor(w) {
    const p = w.params;
    if (relSrc(w)) return [muted('Les pays à la source ou à la cible des relations trouvées (ex. relations « targets » vers des pays).')];
    const isLoc = srcType(w) === 'Country';
    const mapAttr = ['self', 'contained', 'containedRel'].includes(p.attribute) ? p.attribute : 'related';
    const S = app.noun(srcType(w));
    const parts = [app.sel([
      ['related', `pays liés aux ${S} par une relation (dans toute la plateforme)`],
      ['containedRel', `pays au bout des relations citées dans les ${S}`],
      ['contained', `pays contenus dans les ${S}`],
      ['self', 'les résultats eux-mêmes (requête sur des pays)']], mapAttr, (v) => {
      p.attribute = v;
      if (v === 'containedRel') p.linked = { relationship: ['targets'], end: 'to', ...(p.linked || {}), targetType: 'Country' };
      renderEditor();
    }, { 'aria-label': 'Pays affichés' })];
    if (mapAttr === 'related') parts.push(h('div', { class: 'sub' }, fieldDiv('Lien', relatedEditor(w, { fixedTarget: 'Country' }))));
    if (mapAttr === 'containedRel') parts.push(h('div', { class: 'sub' }, fieldDiv('Relation citée', containedRelEditor(w, { fixedTarget: 'Country' }))));
    parts.push(muted({
      related: 'D’après toutes les relations de la plateforme, même hors des résultats.',
      containedRel: 'Ex. : mode opératoire → targets → pays, cité dans les rapports filtrés. Les relations du reste de la plateforme sont ignorées.',
      contained: 'Les pays que contiennent les rapports filtrés.',
      self: 'Les pays renvoyés par la requête.',
    }[mapAttr]));
    if (isLoc && mapAttr !== 'self') parts.push(h('div', { class: 'note' }, 'La requête porte sur des pays : choisissez plutôt « les résultats eux-mêmes ».'));
    return parts;
  }

  function axisEditor(w, T) {
    const p = w.params;
    return h('div', { class: 'two' },
      fieldWrap('Date placée sur l’axe', app.sel(Object.entries(OD.time.FIELDS), p.dateField || WG().defaultDateField(w.dataSelection[0]?.query), (v) => { p.dateField = v; renderEditor(); }), 'Sert aussi à la période.'),
      fieldWrap('Intervalle', app.sel(Object.entries(WG().INTERVALS), p.interval || 'month', (v) => { p.interval = v; })));
  }

  /**
   * « Nombre affiché » reprend le lien de la répartition / de la carte quand il y en a un
   * (ex. carte « pays au bout des relations citées » → relations targets citées vers des pays).
   */
  function defaultMeasure(w) {
    const p = w.params;
    const map = w.type === 'map';
    const dim = map ? (['contained', 'containedRel', 'self'].includes(p.attribute) ? p.attribute : 'related') : p.attribute;
    if (dim === 'containedRel') return { kind: 'links', via: 'containedRel', relationship: asList(p.linked?.relationship), end: p.linked?.end || 'to', targetType: map ? 'Country' : p.linked?.targetType || '' };
    if (dim === 'related') return { kind: 'links', via: 'related', relationship: asList(p.related?.relationship), direction: p.related?.direction || 'out', targetType: map ? 'Country' : p.related?.targetType || '' };
    if (dim === 'contained' || dim === 'container') return { kind: 'links', via: dim, targetType: map ? 'Country' : p.linked?.targetType || '' };
    return { kind: 'links', via: 'related', direction: 'out', relationship: [], targetType: '' };
  }

  /** Le widget répartit-il par entité liée (carte, « Une valeur par : entité liée… ») ? → dimension, sinon null */
  function linkedDim(w) {
    const p = w.params;
    if (w.type === 'map') return ['contained', 'containedRel', 'self'].includes(p.attribute) ? p.attribute : 'related';
    return LINK_DIMS.includes(p.attribute) ? p.attribute : null;
  }
  const sameMeasure = (w) => {
    const p = w.params, m = p.measure, d = defaultMeasure(w);
    return !!m && m.kind === 'links' && m.via === d.via && (m.end || 'to') === (d.end || 'to') && (m.direction || 'out') === (d.direction || 'out')
      && asList(m.relationship).join() === asList(d.relationship).join() && (m.targetType || '') === (d.targetType || '');
  };

  function measureTitle(w, T) {
    if (T.cat === 'timeseries') return 'Nombre affiché à chaque intervalle';
    if (T.cat === 'number') return 'Nombre affiché';
    return w.type === 'map' ? 'Nombre affiché pour chaque pays' : 'Nombre affiché pour chaque valeur';
  }

  /**
   * Un seul choix, formulé avec les mots de la requête : le nombre de résultats (par défaut),
   * le nombre de relations citées (carte / répartition par relation citée), ou le nombre de liens d'un autre type.
   */
  function measureEditor(w) {
    const p = w.params;
    const src = srcType(w);
    const S = app.noun(src);
    const S1 = app.noun(src, 1);
    const dim = linkedDim(w);
    const T = WG().TYPE[w.type];
    const it = w.type === 'map' ? 'ce pays' : 'cette valeur';
    const rel0 = asList((dim === 'related' ? p.related : p.linked)?.relationship)[0];
    const relTxt = rel0 ? `une relation « ${rel0} »` : 'une relation';
    const itemsLabel = dim ? {
      containedRel: `nombre de ${S} qui citent ${relTxt} vers ${it}`,
      contained: `nombre de ${S} qui contiennent ${it}`,
      container: `nombre de ${S} cités dans ce conteneur`,
      related: `nombre de ${S} reliés à ${it}`,
      self: '1 pour chaque pays de la requête',
    }[dim] : T.cat === 'distribution' ? `nombre de ${S} ayant cette valeur` : `nombre de ${S}`;
    const opts = [['items', itemsLabel]];
    if (dim === 'containedRel') opts.push(['same', `nombre de relations vers ${it} citées dans les ${S} (une relation citée dans 3 ${S} compte 3)`]);
    opts.push(['links', dim && dim !== 'self' ? `nombre de liens d’un autre type de ces ${S}…` : `nombre de liens de ces ${S} (relations, contenu…)…`]);
    const isLinks = p.measure && p.measure.kind === 'links';
    const cur = !isLinks ? 'items' : dim === 'containedRel' && sameMeasure(w) ? 'same' : 'links';
    const head = app.sel(opts, cur, (v) => {
      if (v === 'items') delete p.measure;
      else if (v === 'same') p.measure = defaultMeasure(w);
      else if (dim && dim !== 'self') p.measure = { kind: 'links', via: dim === 'containedRel' ? 'contained' : 'containedRel', relationship: [], end: 'to', targetType: '' };
      else p.measure = defaultMeasure(w);
      renderEditor();
    }, { 'aria-label': 'Nombre affiché' });
    if (cur !== 'links') return [head];

    const m = p.measure;
    const via = m.via || 'related';
    const parts = [app.sel([['related', 'ses relations'], ['container', 'les conteneurs qui le citent'], ['contained', 'les entités qu’il contient'], ['containedRel', 'les relations qu’il cite']], via, (v) => { m.via = v; m.targetType = ''; m.relationship = []; renderEditor(); }, { 'aria-label': 'Type de lien' })];
    if (via === 'related') {
      const { out, in: inn } = OD.types.possibleRelations(app.relMap().mapping, src, m.targetType || 'Stix-Core-Object');
      const rels = m.direction === 'in' ? inn : m.direction === 'both' ? [...new Set([...out, ...inn])].sort() : out;
      const c = (m.relationship || [])[0] || '';
      const relOpts = [['', 'toute relation'], ...rels.map((x) => [x, x])];
      if (c && !rels.includes(c)) relOpts.push([c, `${c} (non prévue par le schéma)`]);
      parts.push(
        app.sel([['out', `${S1} → entité liée`], ['in', `entité liée → ${S1}`], ['both', 'peu importe le sens']], m.direction || 'out', (v) => { m.direction = v; renderEditor(); }, { 'aria-label': 'Sens' }),
        app.sel(relOpts, c, (v) => { m.relationship = v ? [v] : []; renderEditor(); }, { 'aria-label': 'Relation', class: 'rel-select' }),
        app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Stix-Core-Object'].includes(t))], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de l’entité liée' }));
    } else if (via === 'container') {
      parts.push(app.sel([['', 'tout conteneur'], ...CONTAINERS.map((t) => [t, typeLabel(t)])], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de conteneur' }));
    } else if (via === 'contained') {
      parts.push(app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Container'].includes(t))], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de l’entité contenue' }));
    }
    const what = m.targetType ? app.noun(m.targetType) : via === 'container' ? 'conteneurs' : 'entités';
    const rel = (m.relationship || [])[0] ? ` « ${m.relationship[0]} »` : '';
    const help = {
      related: `Chaque ${S1} compte pour ses liens vers des ${what}${rel ? ` (relation${rel})` : ''}, une fois par entité distincte ; 0 s’il n’en a aucun.`,
      container: `Chaque ${S1} compte pour le nombre de ${what} qui le citent.`,
      containedRel: null, // déjà expliqué par relInContainerFields
      contained: `Chaque ${S1} compte pour le nombre de ${what} qu’il contient.`,
    }[via];
    const same = dim === via && via !== 'containedRel' && sameMeasure(w);
    return [head, h('div', { class: 'sub' },
      fieldDiv(`Liens comptés pour chaque ${S1}`, h('div', { class: 'rel-edit' }, parts[0]), via === 'containedRel' ? relInContainerFields(m) : (parts.length > 1 ? h('div', { class: 'rel-edit' }, parts.slice(1)) : null)),
      muted(help),
      same ? h('div', { class: 'note' }, `C’est le lien des valeurs elles-mêmes : le résultat est en général identique à « ${itemsLabel} ».`) : null)];
  }

  /**
   * Valeurs affichées d'une répartition : filtre sur le nom de la valeur (est / commence par / contient /
   * finit par), critères sur l'objet nommé (couleur, type, niveau), « (aucun) » masqué, n premières valeurs.
   */
  function valuesEditor(w) {
    const p = w.params;
    const keyAttr = LINK_DIMS.includes(p.attribute) ? (p.linkedAttribute || 'entity') : (p.attribute || 'entity_type');
    const named = ['label', 'marking', 'status', 'author'].includes(keyAttr) ? keyAttr : null;
    const what = named ? { label: 'libellés', marking: 'marquages', status: 'statuts', author: 'auteurs' }[named] : 'valeurs';
    const vf = p.valueFilter;
    const kind = !vf ? 'all' : vf.negate ? 'except' : 'only';
    const parts = [app.sel([['all', `toutes les ${what}`], ['only', `seulement les ${what} qui…`], ['except', `toutes sauf les ${what} qui…`]], kind, (v) => {
      if (v === 'all') delete p.valueFilter;
      else p.valueFilter = { names: vf?.names || [], match: vf?.match || (named ? 'starts_with' : 'contains'), props: vf?.props || {}, negate: v === 'except' };
      renderEditor();
    }, { 'aria-label': 'Valeurs affichées' })];
    if (vf) {
      parts.push(h('div', { class: 'sub' }, app.namedEditor(named || 'value', vf, () => {}, { withProps: !!named, freeText: true }),
        muted(named ? 'Ex. : libellés qui commencent par « apt: », libellés rouges, marquages PAP. Casse et accents ignorés.' : 'Casse et accents ignorés.')));
    }
    const num = h('input', { type: 'number', min: 1, step: 1, value: p.maxValues || '', placeholder: 'toutes', 'aria-label': 'Nombre maximal de valeurs', style: 'width:90px',
      oninput: (e) => { const v = parseInt(e.target.value, 10); if (v > 0) p.maxValues = v; else delete p.maxValues; } });
    parts.push(h('div', { class: 'btn-row' },
      h('label', { class: 'check' }, 'Les', num, 'plus grandes'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!p.others, onchange: (e) => { if (e.target.checked) p.others = true; else delete p.others; } }), 'le reste dans « Autres »'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!p.hideNone, onchange: (e) => { if (e.target.checked) p.hideNone = true; else delete p.hideNone; } }), 'masquer « (aucun) »')));
    return parts;
  }

  function textEditor(w) {
    const p = w.params;
    const ta = h('textarea', { rows: 8, class: 'code', 'aria-label': 'Texte Markdown', oninput: (e) => { p.text = e.target.value; prev.innerHTML = WG().markdown(p.text); } });
    ta.value = p.text || '';
    const prev = h('div', { class: 'md md-prev' });
    prev.innerHTML = WG().markdown(p.text);
    return [fieldWrap('Texte (Markdown : # titre, **gras**, *italique*, - liste, [lien](https://…))', ta), fieldDiv('Aperçu', prev)];
  }

  /** Couleurs de la carte : palette (ou personnalisée), inversion, répartition des valeurs en classes. */
  function mapColorsEditor(w) {
    const p = w.params;
    const C = OD.choro;
    const mc = { ...C.DEFAULT, ...(p.mapColors || {}) };
    const set = (patch) => {
      const next = { ...mc, ...patch };
      // Rien d'autre que les valeurs par défaut : on n'enregistre rien
      const diff = Object.fromEntries(Object.entries(next).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(C.DEFAULT[k]) && v !== undefined));
      if (next.palette !== 'custom') delete diff.custom;
      if (next.method !== 'manual') delete diff.breaks;
      if (Object.keys(diff).length) p.mapColors = diff; else delete p.mapColors;
      renderEditor();
    };
    const pal = C.PALETTES;
    const o = (k) => h('option', { value: k, selected: k === mc.palette ? 'selected' : null }, pal[k].label);
    const keys = Object.keys(pal);
    const palSel = h('select', { 'aria-label': 'Palette', onchange: (e) => set({ palette: e.target.value, ...(e.target.value === 'custom' && !mc.custom ? { custom: ['#fff3b0', '#e4572e'] } : {}) }) },
      h('optgroup', { label: 'Par défaut' }, o('theme')),
      h('optgroup', { label: 'Séquentielles (faible → fort)' }, keys.filter((k) => pal[k].kind === 'seq' && k !== 'theme').map(o)),
      h('optgroup', { label: 'Divergentes (deux extrêmes)' }, keys.filter((k) => pal[k].kind === 'div').map(o)),
      h('optgroup', { label: 'Vos couleurs' }, o('custom')));
    // Aperçu : les couleurs réellement utilisées (classes ou dégradé)
    const n = mc.method === 'continuous' ? 24 : mc.method === 'manual' ? (mc.breaks || []).length + 1 : Math.max(2, Math.min(10, mc.classes || 6));
    let theme = null;
    try { const cs = getComputedStyle(document.documentElement); theme = ['--q200', '--q300', '--q400', '--q500', '--q600', '--q700'].map((v) => cs.getPropertyValue(v).trim()).filter(Boolean); } catch { /* hors navigateur */ }
    const stops = C.stopsOf(mc, theme);
    const prev = h('span', { class: 'pal-prev', title: 'Aperçu (de la plus faible à la plus forte valeur)' }, Array.from({ length: n }, (_, i) => h('i', { style: `background:${C.sample(stops, n === 1 ? 1 : i / (n - 1))}` })));
    const parts = [fieldDiv('Palette', h('div', { class: 'pal-row' }, palSel, prev,
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!mc.reverse, onchange: (e) => set({ reverse: e.target.checked }) }), 'inverser')))];
    if (mc.palette === 'custom') {
      const cols = (mc.custom || ['#fff3b0', '#e4572e']).slice();
      const three = cols.length > 2;
      const inp = (i, label) => h('label', { class: 'check' }, label, h('input', { type: 'color', value: cols[i] || '#888888', 'aria-label': `Couleur ${label}`, onchange: (e) => { cols[i] = e.target.value; set({ custom: cols.slice() }); } }));
      parts.push(h('div', { class: 'sub' }, h('div', { class: 'pal-row' },
        inp(0, 'faible'), three ? inp(1, 'milieu') : null, inp(three ? 2 : 1, 'fort'),
        h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: three, onchange: (e) => set({ custom: e.target.checked ? [cols[0], '#ffffff', cols[cols.length - 1]] : [cols[0], cols[cols.length - 1]] }) }), 'couleur intermédiaire'))));
    }
    const QN = C.QUANTILE_NAMES;
    const classSel = app.sel([2, 3, 4, 5, 6, 7, 8, 9, 10].map((k) => [String(k), `${k} classes${mc.method === 'quantile' && QN[k] ? ` (${QN[k]})` : ''}`]), String(mc.classes || 6), (v) => set({ classes: Number(v) }), { 'aria-label': 'Nombre de classes' });
    const methodSel = app.sel(Object.entries(C.METHODS).map(([k, m]) => [k, m.label]), mc.method, (v) => set({ method: v, ...(v === 'manual' && !mc.breaks ? { breaks: [5, 10, 20] } : {}), ...(v === 'quantile' && ![4, 5, 10].includes(mc.classes) ? { classes: 4 } : {}) }), { 'aria-label': 'Répartition des valeurs' });
    const row = [methodSel];
    if (!['continuous', 'manual'].includes(mc.method)) row.push(classSel);
    if (mc.method === 'manual') {
      row.push(h('input', { type: 'text', value: (mc.breaks || []).join(', '), placeholder: 'ex. 5, 10, 20', 'aria-label': 'Seuils', style: 'flex:1 1 160px; width:auto',
        onchange: (e) => set({ breaks: e.target.value.split(/[;,\s]+/).map(Number).filter(Number.isFinite).sort((a, b) => a - b) }) }));
    }
    parts.push(fieldDiv('Répartition des valeurs en couleurs', h('div', { class: 'pal-row' }, row)), muted(C.METHODS[mc.method]?.help));
    return parts;
  }

  /** Options de rendu propres au type : colonnes, attributs, empilé, légende, couleurs. */
  function displayEditor(w, T) {
    const p = w.params;
    const check = (label, key, def = false) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: p[key] ?? def, onchange: (e) => { p[key] = e.target.checked; } }), label);
    const parts = [];
    if (w.type === 'list') parts.push(columnsEditor(w));
    if (w.type === 'attribute') {
      parts.push(fieldDiv('Attributs affichés (première entité de la requête)',
        h('div', { class: 'checks' }, WG().attributesFor(srcTypes(w), p.attributes || []).map(([k, l]) => h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: (p.attributes || []).includes(k), onchange: (e) => { p.attributes = e.target.checked ? [...(p.attributes || []), k] : (p.attributes || []).filter((x) => x !== k); } }), l)))));
    }
    const checks = [];
    if ((T.params || []).includes('stacked')) checks.push(check('Séries empilées', 'stacked'));
    if ((T.params || []).includes('legend')) checks.push(check('Légende', 'legend', true));
    if (w.type === 'tree') checks.push(check('Une couleur par case', 'distributed', true));
    if (checks.length) parts.push(h('div', { class: 'btn-row' }, checks));
    if (w.type === 'map') parts.push(...mapColorsEditor(w));
    if (w.type === 'bookmark') parts.push(muted('Les favoris OpenCTI de votre compte, restreints au type (et aux conditions) de la requête.'));
    return parts;
  }

  // Colonnes du widget Liste : ordre et choix. Sans choix explicite, colonnes par défaut
  // (statut ajouté automatiquement quand les entités en ont un).
  function columnsEditor(w) {
    const p = w.params;
    const L = OD.LABELS.label;
    const cols = p.columns && p.columns.length ? p.columns.slice() : OD.table.defaultColumns([], { dateField: p.dateField || WG().defaultDateField(w.dataSelection[0]?.query) });
    const set = (next) => { p.columns = next; renderEditor(); };
    const move = (i, d) => { const c = cols.slice(); [c[i], c[i + d]] = [c[i + d], c[i]]; set(c); };
    const chips = h('div', { class: 'colchips' }, cols.map((k, i) => h('span', { class: 'colchip' },
      h('button', { type: 'button', class: 'mv', 'aria-label': `Déplacer ${L(k)} à gauche`, disabled: i === 0 ? 'disabled' : null, onclick: () => move(i, -1) }, '‹'),
      h('span', {}, L(k)),
      h('button', { type: 'button', class: 'mv', 'aria-label': `Déplacer ${L(k)} à droite`, disabled: i === cols.length - 1 ? 'disabled' : null, onclick: () => move(i, 1) }, '›'),
      cols.length > 1 ? h('button', { type: 'button', class: 'x', 'aria-label': `Retirer ${L(k)}`, onclick: () => set(cols.filter((x) => x !== k)) }, '✕') : null)));
    // Colonnes du type de la requête seulement (l'éditeur d'un logiciel ne s'applique pas aux rapports).
    const types = srcTypes(w);
    const rest = OD.table.COLUMN_KEYS.filter((k) => !cols.includes(k) && OD.fields.applies(k, types));
    const add = rest.length ? app.sel([['', 'Ajouter une colonne…'], ...rest.map((k) => [k, L(k)])], '', (v) => { if (v) set([...cols, v]); }, { 'aria-label': 'Ajouter une colonne' }) : null;
    return h('div', { class: 'field' },
      h('span', {}, `Colonnes${p.columns && p.columns.length ? '' : ' (par défaut)'}`),
      chips,
      h('div', { class: 'btn-row' }, add,
        p.columns && p.columns.length ? h('button', { type: 'button', class: 'btn small ghost', onclick: () => set(undefined) }, 'Colonnes par défaut') : null),
      h('p', { class: 'muted', style: 'margin:0' }, 'Toutes les entités sont listées au fil du défilement. Cliquez un en-tête pour trier, cochez des lignes pour les ouvrir dans OpenCTI.'));
  }

  function commitEditor() {
    const { w, isNew, targetId } = editor;
    const T = WG().TYPE[w.type];
    if (T.limit && !w.dataSelection.length) { app.toast('Ajoutez au moins une sélection de données'); return; }
    w.title = (w.title || '').trim() || T.name;
    const d = byId(targetId) || current;
    if (isNew) d.widgets.push(w);
    else { const i = d.widgets.findIndex((x) => x.id === w.id); if (i >= 0) d.widgets[i] = w; else d.widgets.push(w); }
    // Pas de cache.delete : runWidget compare les clés et ne relance les requêtes que si besoin.
    save(d);
    $('#wedit').close();
    if (d !== current) { app.go(`tableau/${d.id}`); } else renderAll();
    app.toast(isNew ? `Widget ajouté à « ${d.title} »` : 'Widget mis à jour');
    setTimeout(() => { const el = $(`.w[data-id="${w.id}"]`); if (el) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }, 50);
  }

  // ---------------------------------------------------------------------------
  // Initialisation
  // ---------------------------------------------------------------------------
  function init(a) {
    app = a; ({ h, $, $$ } = a);
    loadDashboards(); // l'onglet « Tableaux de bord » attend la fin du chargement (show)
    $('#dash-select').addEventListener('change', (e) => app.go(`tableau/${e.target.value}`));
    $('#dash-new').addEventListener('click', newDashboard);
    $('#dash-time').addEventListener('click', openTimeDialog);
    $('#dash-layout').addEventListener('click', () => { layoutMode = !layoutMode; renderHeader(); });
    $('#dash-add').addEventListener('click', () => openEditor(WG().blank('number'), { isNew: true }));
    $('#dash-refresh').addEventListener('click', () => current.widgets.forEach((w) => runWidget(w, true)));
    const more = $('#dash-more'), moreList = $('#dash-more-list');
    more.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = moreList.hidden; closeMenus();
      moreList.replaceChildren(...dashMenu().map(([t, s, f, cls]) => item(t, s, f, null, cls)));
      moreList.hidden = !open;
    });
    $('#io-copy').addEventListener('click', () => app.copy($('#io-text').value));
    $('#io-import').addEventListener('click', async () => {
      try { const n = await importDashboards(parseImport($('#io-text').value)); $('#io-dialog').close(); app.toast(`${n} tableau(x) importé(s)`); }
      catch (e) { $('#io-error').hidden = false; $('#io-error').textContent = `Import impossible : ${e.message}`; }
    });
    // Avant de quitter la page : envoyer les modifications en attente
    window.addEventListener('pagehide', flushAll);
  }

  function refreshAll() { cache.clear(); clearMemo(); reload(); }

  OD.dash = { init, show, refreshAll, reload, newWidgetFromQuery, openEntity, _state: () => state, _save: (d) => save(d), _openEditor: (w) => openEditor(w, { isNew: true }) };
})(typeof window !== 'undefined' ? window : globalThis);
