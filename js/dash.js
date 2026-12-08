/*
 * OpenDashboard — tableaux de bord multiples et personnalisables.
 *
 * Stockage local : od.dashboards = { version, activeId, items: [Dashboard] }
 * Dashboard = { id, title, description, time: Temporalité (js/time.js), widgets: [Widget], pub?: { id, at } }
 * Tableaux publiés : servis par tools/serve.js (/api/published), partagés entre utilisateurs,
 * affichés en lecture seule (id « pub-<id> », readOnly, pubInfo) et jamais stockés localement.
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
  let state, layoutMode = false;
  let current = null;           // tableau affiché
  const observers = new Map();  // id widget → ResizeObserver
  const cache = new Map();      // id widget → { data, key }
  const published = { items: [], me: null, loaded: false, loading: null, error: null };

  // ---------------------------------------------------------------------------
  // Stockage et migration
  // ---------------------------------------------------------------------------
  const uid = (p) => `${p}${Date.now().toString(36)}${Math.floor(Math.random() * 1e5).toString(36)}`;
  function load() {
    let s = app.store.get('od.dashboards', null);
    if (!s || !Array.isArray(s.items) || (s.version || 0) < OD.defaultDashboards.version) {
      const fresh = app.clone(OD.defaultDashboards);
      // Tableau personnalisé d'une version précédente du POC : conservé, converti.
      const old = app.store.get('od.dashboard', null);
      if (old && Array.isArray(old.widgets) && old.widgets.length && JSON.stringify(old.widgets.map((w) => w.title)) !== JSON.stringify(['MOA confirmés (rapports + relations)', 'MOA sans rapport', 'Rapports Énergie 2026', 'MOA liés à QuartzLoader et cités dans les rapports', "Rapports d'espionnage par mois de publication", 'Malwares des MOA ransomware, par libellé', 'Techniques des MOA cités en TLP:RED', 'Rapports 2026 « Énergie » par auteur'])) {
        fresh.items.unshift({ id: uid('d'), title: `${old.title || 'Mon tableau'} (importé)`, description: '', time: { ...OD.time.ALL }, widgets: old.widgets.map(WG().migrate) });
        fresh.activeId = fresh.items[0].id;
      }
      if (s && Array.isArray(s.items)) fresh.items.push(...s.items.filter((d) => !fresh.items.some((x) => x.id === d.id)));
      s = fresh;
    }
    s.items.forEach((d) => { d.widgets = (d.widgets || []).map(WG().migrate); d.time = OD.time.migrate(d.time || d.period); delete d.period; });
    return s;
  }
  const save = () => { if (current && !current.readOnly) current.updated = new Date().toISOString(); app.store.set('od.dashboards', state); };
  const byId = (id) => state.items.find((d) => d.id === id) || published.items.find((d) => d.id === id);

  // ---------------------------------------------------------------------------
  // Publication (tools/serve.js)
  // ---------------------------------------------------------------------------
  const PUB = 'pub-';
  const canPublish = () => !!(window.OD_RELAY && window.OD_RELAY.publish) && app.settings.mode === 'live';
  const pubUnavailable = () => (window.OD_RELAY && window.OD_RELAY.publish
    ? 'Passez en mode « Instance OpenCTI » dans les Réglages.'
    : 'La publication passe par le serveur tools/serve.js (lancé avec --target) : ouvrez la page servie par lui.');
  async function api(method, path, body) {
    const res = await fetch(`api/published${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', ...(app.settings.token ? { Authorization: `Bearer ${app.settings.token}` } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { status: res.status });
    return data;
  }
  const strip = (d) => { const { readOnly, pubInfo, pub, ...rest } = app.clone(d); return rest; };
  function toPublishedDashboard(it) {
    const d = app.clone(it.dashboard);
    d.id = PUB + it.id;
    d.widgets = (d.widgets || []).map(WG().migrate);
    d.time = OD.time.migrate(d.time || d.period); delete d.period;
    d.readOnly = true;
    d.pubInfo = { id: it.id, author: it.author, published_at: it.published_at, updated_at: it.updated_at,
      mine: !!published.me && it.author.id === published.me.id };
    return d;
  }
  /** Recharge la liste des tableaux publiés. */
  function loadPublished() {
    if (!canPublish()) { published.loaded = true; published.items = []; return Promise.resolve(); }
    if (published.loading) return published.loading;
    published.loading = api('GET', '')
      .then((r) => {
        published.me = r.me;
        published.items = r.items.map(toPublishedDashboard).sort((a, b) => a.title.localeCompare(b.title, 'fr'));
        published.error = null;
      })
      .catch((e) => { published.error = e.message; published.items = []; })
      .finally(() => {
        published.loaded = true; published.loading = null;
        if (current && current.readOnly) {
          const fresh = byId(current.id);
          if (fresh) { current = fresh; renderAll(); } else { current = null; show(null); }
        } else if (current) renderHeader();
      });
    return published.loading;
  }
  async function publish(d) {
    if (!canPublish()) { app.toast(pubUnavailable()); return; }
    try {
      if (d.pub) {
        try { await api('PUT', `/${d.pub.id}`, { dashboard: strip(d) }); }
        catch (e) {
          if (e.status !== 404) throw e;
          if (!confirm('La publication de ce tableau a été retirée entre-temps. Le publier à nouveau ?')) { delete d.pub; save(); renderHeader(); return; }
          delete d.pub; return publish(d);
        }
        d.pub.at = new Date().toISOString();
        app.toast('Publication mise à jour : tous les utilisateurs voient cette version');
      } else {
        if (!confirm(`Publier « ${d.title} » ? Tous les utilisateurs de ce serveur le verront (en lecture seule), avec leurs propres droits OpenCTI.`)) return;
        const it = await api('POST', '', { dashboard: strip(d) });
        d.pub = { id: it.id, at: it.published_at };
        app.toast('Tableau publié');
      }
      save(); await loadPublished(); renderHeader();
    } catch (e) { app.toast(`Publication impossible : ${e.message}`); }
  }
  async function unpublish(pubId, title) {
    if (!confirm(`Retirer la publication « ${title} » ? Les autres utilisateurs ne le verront plus (votre tableau local, s’il existe, est conservé).`)) return;
    try {
      await api('DELETE', `/${pubId}`);
    } catch (e) { if (e.status !== 404) { app.toast(`Retrait impossible : ${e.message}`); return; } }
    state.items.forEach((x) => { if (x.pub && x.pub.id === pubId) delete x.pub; });
    save();
    app.toast('Publication retirée');
    if (current && current.readOnly && current.pubInfo.id === pubId) { current = null; await loadPublished(); show(state.items.some((x) => x.id === state.activeId) ? state.activeId : state.items[0].id); }
    else { await loadPublished(); renderHeader(); }
  }
  function copyToMine(d) {
    const c = strip(d);
    c.id = uid('d'); c.title = `${d.title} (copie)`;
    c.widgets.forEach((w) => { w.id = uid('w'); });
    state.items.push(c); save(); app.go(`tableau/${c.id}`); app.toast('Copié dans vos tableaux : vous pouvez le modifier');
  }


  // ---------------------------------------------------------------------------
  // Affichage
  // ---------------------------------------------------------------------------
  function show(id) {
    const wanted = id || state.activeId;
    if (wanted && wanted.startsWith(PUB) && !byId(wanted) && !published.loaded && canPublish()) {
      loadPublished().then(() => show(id));
      return;
    }
    if (id && id.startsWith(PUB) && !byId(id) && published.loaded) app.toast('Tableau publié introuvable (retiré ?)');
    const d = (id && byId(id)) || byId(state.activeId) || state.items[0];
    if (!d) { newDashboard(); return; }
    if (current !== d) { current = d; state.activeId = d.id; save(); renderAll(); }
    else if (!$('#dash-grid').children.length) renderAll();
  }

  function renderHeader() {
    const opt = (d, label) => h('option', { value: d.id, selected: d === current ? 'selected' : null }, label || `${d.title} (${d.widgets.length})`);
    $('#dash-select').replaceChildren(...(published.items.length
      ? [h('optgroup', { label: 'Mes tableaux' }, state.items.map((d) => opt(d, `${d.title} (${d.widgets.length})${d.pub ? ' · publié' : ''}`))),
        h('optgroup', { label: 'Publiés' }, published.items.map((d) => opt(d, `${d.title} — ${d.pubInfo.mine ? 'vous' : d.pubInfo.author.name}`)))]
      : state.items.map((d) => opt(d, `${d.title} (${d.widgets.length})${d.pub ? ' · publié' : ''}`))));
    const ro = !!current.readOnly;
    if (ro) layoutMode = false;
    let pubLine = $('#dash-pub');
    if (!pubLine) { pubLine = h('p', { id: 'dash-pub', class: 'pub-line' }); $('#dash-desc').after(pubLine); }
    const day = (x) => new Date(x).toLocaleString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
    if (ro) {
      const i = current.pubInfo;
      pubLine.replaceChildren(h('span', { class: 'chip pub' }, 'Publié'),
        ` par ${i.mine ? 'vous' : i.author.name} · ${i.updated_at !== i.published_at ? `mis à jour le ${day(i.updated_at)}` : `le ${day(i.published_at)}`} · lecture seule (« Gérer ⋯ » → « Copier dans mes tableaux » pour le modifier)`);
    } else if (current.pub) {
      pubLine.replaceChildren(h('span', { class: 'chip pub' }, 'Publié'), ` · version partagée du ${day(current.pub.at)} ; vos modifications restent locales jusqu’à « Mettre à jour la publication »`);
    }
    pubLine.hidden = !ro && !current.pub;
    $('#dash-layout').hidden = ro;
    $('#dash-add').hidden = ro;
    $('#dash-grid').classList.toggle('readonly', ro);
    $('#dash-title').textContent = current.title;
    $('#dash-desc').textContent = current.description || '';
    $('#dash-desc').hidden = !current.description;
    const on = current.time.op !== 'all';
    $('#dash-time').classList.toggle('on', on);
    $('#dash-time-label').textContent = OD.time.describe(current.time, { fieldLabel: 'Date de référence des widgets' });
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
      grid.replaceChildren(h('div', { class: 'panel', style: 'grid-column:span 12' }, h('div', { class: 'empty' }, 'Ce tableau publié est vide.')));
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
  function openEntity(id) {
    const link = app.openctiLink(id);
    if (link) window.open(link, '_blank', 'noopener');
    else OD.search.openEntity(id);
  }

  function card(w) {
    const T = WG().TYPE[w.type] || { name: w.type };
    const menu = h('div', { class: 'addmenu' });
    const mbtn = h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Autres actions', 'aria-expanded': 'false' }, '⋯');
    const others = state.items.filter((d) => d !== current);
    const list = h('div', { class: 'addmenu-list right', role: 'menu', hidden: true },
      item('Dupliquer', 'Copie dans ce tableau', () => { const c = app.clone(w); c.id = uid('w'); c.title += ' (copie)'; current.widgets.splice(current.widgets.indexOf(w) + 1, 0, c); save(); renderAll(); }),
      others.length ? item('Copier vers…', others.map((d) => d.title).join(', '), null, others.map((d) => [d.title, () => { const c = app.clone(w); c.id = uid('w'); d.widgets.push(c); save(); app.toast(`Copié dans « ${d.title} »`); }])) : null,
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

  async function runWidget(w, force) {
    const el = $(`.w[data-id="${w.id}"]`);
    if (!el) return;
    const body = $('.panel-body', el), meta = $('.w-meta', el);
    const key = JSON.stringify([w.type, w.dataSelection, w.params, current.time, app.settings.mode, app.settings.url]);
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
    if (c && c.key === key && !force) { draw(c.data); observe(c.data); meta.replaceChildren(...metaLine(w, c.data).filter(Boolean)); return; }
    body.replaceChildren(h('div', { class: 'loading' }, 'Exécution…'));
    try {
      if (w.type !== 'text') await app.ensureReady();
      const data = await WG().compute(w, { engine: app.engine, time: current.time });
      cache.set(w.id, { key, data });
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
    return [t, warn, h('span', {}, `${data.stats.requests} req. · ${data.stats.ms} ms`), h('span', { class: 'q', title: q }, `· ${q}`)];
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
      const d = { id: uid('d'), title: v.title || 'Nouveau tableau', description: v.description, time: { ...OD.time.ALL }, widgets: [] };
      state.items.push(d); save(); app.go(`tableau/${d.id}`); app.toast('Tableau créé');
    }, 'Créer');
  }

  function dashMenu() {
    const d = current;
    if (d.readOnly) {
      const i = d.pubInfo;
      return [
        ['Copier dans mes tableaux', 'Copie locale modifiable', () => copyToMine(d)],
        ['Exporter / importer', 'JSON de ce tableau ou de tous', openIo],
        ['Actualiser les publications', 'Recharger les tableaux publiés', () => loadPublished().then(() => app.toast(published.error ? `Publications indisponibles : ${published.error}` : 'Publications à jour'))],
        (i.mine || (published.me && published.me.admin)) ? ['Retirer la publication', i.mine ? 'Plus visible par les autres utilisateurs' : `Publié par ${i.author.name} (droit administrateur)`, () => unpublish(i.id, d.title), 'danger'] : null,
      ].filter(Boolean);
    }
    const pubItems = !canPublish()
      ? [['Publier', pubUnavailable(), () => app.toast(pubUnavailable())]]
      : d.pub
        ? [['Mettre à jour la publication', 'Remplacer la version partagée par celle-ci', () => publish(d)],
          ['Retirer la publication', 'Plus visible par les autres utilisateurs', () => unpublish(d.pub.id, d.title), 'danger']]
        : [['Publier', 'Visible par tous les utilisateurs, en lecture seule', () => publish(d)]];
    return [
      ...pubItems,
      ['Renommer / décrire', 'Titre et description', () => formDialog('Propriétés du tableau', [{ key: 'title', label: 'Titre', value: d.title, required: true }, { key: 'description', label: 'Description', type: 'textarea', value: d.description }], (v) => { d.title = v.title || d.title; d.description = v.description; save(); renderHeader(); })],
      ['Dupliquer', 'Copie complète de ce tableau', () => { const c = app.clone(d); c.id = uid('d'); c.title += ' (copie)'; c.widgets.forEach((w) => { w.id = uid('w'); }); state.items.push(c); save(); app.go(`tableau/${c.id}`); app.toast('Tableau dupliqué'); }],
      ['Exporter / importer', 'JSON de ce tableau ou de tous', openIo],
      ['Restaurer les exemples', 'Ajoute les tableaux d’exemple manquants', () => {
        let n = 0;
        app.clone(OD.defaultDashboards).items.forEach((x) => { if (!byId(x.id)) { state.items.push(x); n++; } else if (confirm(`Remplacer « ${byId(x.id).title} » par sa version d’origine ?`)) { state.items[state.items.indexOf(byId(x.id))] = x; n++; } });
        cache.clear(); save(); current = null; show(state.activeId); app.toast(`${n} tableau(x) restauré(s)`);
      }],
      ['Supprimer ce tableau', 'Définitif sur cet appareil', () => {
        if (!confirm(`Supprimer le tableau « ${d.title} » et ses ${d.widgets.length} widget(s) ?`)) return;
        state.items = state.items.filter((x) => x !== d);
        if (!state.items.length) state.items.push({ id: uid('d'), title: 'Mon tableau', description: '', time: { ...OD.time.ALL }, widgets: [] });
        state.activeId = state.items[0].id; current = null; save(); app.go(`tableau/${state.activeId}`); app.toast('Tableau supprimé');
      }, 'danger'],
    ];
  }

  function openIo() {
    const dlg = $('#io-dialog');
    $('#io-scope').value = 'one';
    const fill = () => { $('#io-text').value = JSON.stringify($('#io-scope').value === 'all' ? state : current.readOnly ? strip(current) : current, null, 2); };
    $('#io-scope').onchange = fill;
    fill();
    $('#io-error').hidden = true;
    dlg.showModal();
  }
  function importJson(text) {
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
      const existing = x.id && byId(x.id);
      if (existing) state.items[state.items.indexOf(existing)] = x; else { x.id = x.id || uid('d'); state.items.push(x); }
    });
    cache.clear(); save();
    current = null; show(list[list.length - 1].id);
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
      timeEditor(t, { autoLabel: 'Date de référence de chaque widget' }),
      h('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        h('button', { class: 'btn ghost', value: 'cancel', type: 'submit' }, 'Annuler'),
        h('button', { class: 'btn primary', value: 'ok', type: 'submit' }, 'Appliquer'))));
    document.body.append(dlg);
    dlg.addEventListener('close', () => { if (dlg.returnValue === 'ok') { current.time = t; save(); renderAll(); } dlg.remove(); });
    dlg.showModal();
  }

  function timeSection(w) {
    const p = w.params;
    const mode = (p.time && p.time.mode) || 'inherit';
    const dash = byId(editor.targetId) || current;
    const opts = [['inherit', `Celle du tableau (${OD.time.describe(dash.time, { fieldLabel: 'date de référence' })})`], ['own', 'Propre à ce widget'], ['none', 'Aucune : ignorer celle du tableau']];
    const parts = [h('label', { class: 'field' }, h('span', {}, 'Temporalité'), app.sel(opts, mode, (v) => {
      if (v === 'inherit') delete p.time;
      else if (v === 'none') p.time = { mode: 'none' };
      else p.time = { mode: 'own', ...(dash.time.op !== 'all' ? app.clone(dash.time) : { field: 'auto', op: 'last', n: 30, unit: 'days' }) };
      renderEditor();
    }))];
    if (mode === 'own') parts.push(timeEditor(p.time, { autoLabel: 'Date de référence du widget' }));
    return h('div', { class: 'params' }, parts);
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
    const local = current && !current.readOnly ? current : (state.items.find((d) => d.id === state.activeId) || state.items[0]);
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
    const types = h('div', { class: 'wtypes', role: 'radiogroup', 'aria-label': 'Type de widget' }, WG().TYPES.map((t) => h('button', {
      type: 'button', role: 'radio', 'aria-checked': String(t.key === w.type), title: t.name,
      onclick: () => changeType(t.key),
    }, h('span', { class: 'ico' }, t.icon), h('span', {}, t.name), t.limit > 1 ? h('small', {}, `${t.limit} séries`) : null)));

    const title = h('input', { type: 'text', value: w.title, oninput: (e) => { w.title = e.target.value; } });
    const target = editor.isNew && state.items.length > 1 ? app.sel(state.items.map((d) => [d.id, d.title]), editor.targetId, (v) => { editor.targetId = v; }, { 'aria-label': 'Tableau' }) : null;
    const sizeRow = h('div', { class: 'two' },
      h('label', { class: 'field' }, h('span', {}, 'Largeur (colonnes sur 12)'), app.sel([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map((n) => [String(n), `${n}${n === 12 ? ' (pleine largeur)' : ''}`]), String(w.layout.w), (v) => { w.layout.w = Number(v); })),
      h('label', { class: 'field' }, h('span', {}, 'Hauteur (lignes de 72 px)'), app.sel([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14].map((n) => [String(n), String(n)]), String(w.layout.h), (v) => { w.layout.h = Number(v); })));

    dlg.replaceChildren(h('form', { method: 'dialog', class: 'wedit', onsubmit: (e) => e.preventDefault() },
      h('div', { class: 'wedit-head' }, h('h3', {}, editor.isNew ? 'Nouveau widget' : 'Modifier le widget'),
        h('button', { type: 'button', class: 'btn small ghost', 'aria-label': 'Fermer', onclick: () => dlg.close() }, '✕')),
      h('div', { class: 'wedit-body' },
        h('div', { class: 'field' }, h('span', {}, 'Visualisation'), types),
        h('div', { class: 'two' }, h('label', { class: 'field' }, h('span', {}, 'Titre'), title),
          target ? h('label', { class: 'field' }, h('span', {}, 'Tableau de bord'), target) : null),
        T.limit ? dataSection(w, T) : null,
        paramsSection(w, T),
        T.limit ? timeSection(w) : null,
        sizeRow),
      h('div', { class: 'btn-row wedit-foot' },
        h('button', { type: 'button', class: 'btn ghost', onclick: () => dlg.close() }, 'Annuler'),
        h('button', { type: 'button', class: 'btn primary', onclick: commitEditor }, editor.isNew ? 'Ajouter au tableau' : 'Enregistrer'))));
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
    const addOpts = [['', 'Ajouter une sélection de données…'], ['explorer', 'Requête actuelle de l’explorateur'],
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
      h('span', {}, T.limit > 1 ? `Sélections de données (${w.dataSelection.length}/${T.limit}) — une série chacune` : 'Sélection de données'),
      rows, add,
      w.type === 'bookmark' ? h('div', { class: 'muted' }, 'Les favoris OpenCTI de votre compte, restreints au type (et aux conditions) de cette requête.') : null);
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
    if (cur && !rels.includes(cur)) relOpts.push([cur, `${cur} (hors schéma)`]);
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
    if (cur && !rels.includes(cur)) relOpts.push([cur, `${cur} (hors schéma)`]);
    return h('div', { class: 'field' },
      h('div', { class: 'rel-edit' },
        app.sel(relOpts, cur, (v) => { target.relationship = v ? [v] : []; onChange(); }, { 'aria-label': 'Relation citée', class: 'rel-select' }),
        app.sel([['to', 'entité ciblée (to)'], ['from', 'entité source (from)'], ['both', 'les deux extrémités']], end, (v) => { target.end = v; onChange(); }, { 'aria-label': 'Extrémité de la relation' }),
        fixedTarget ? h('span', { class: 'chip' }, 'Pays')
          : app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Container'].includes(t))], target.targetType || '', (v) => { target.targetType = v || undefined; onChange(); }, { 'aria-label': 'Type de l’entité' })),
      fixedTarget ? null : h('p', { class: 'muted', style: 'margin:0' }, 'Seules les relations citées dans les résultats (relations que contient le rapport, comme après un import STIX) comptent, pas celles du reste de la plateforme.'),
      srcIsContainer ? null : h('div', { class: 'note' }, 'Seuls les conteneurs (rapports, groupements…) citent des relations : choisissez un type de conteneur dans la requête.'));
  }
  function containedRelEditor(w, opts = {}) {
    const p = w.params;
    p.linked = p.linked || { relationship: ['targets'], end: 'to' };
    return relInContainerFields(p.linked, opts);
  }

  /** « Compter par » : chaque entité liée, ou un attribut de l'entité liée (statut, libellé…). */
  function countByEditor(w, opts) {
    const p = w.params;
    const src = (w.dataSelection[0] && w.dataSelection[0].query.type) || 'Stix-Domain-Object';
    const linkedType = p.attribute === 'related' ? p.related?.targetType : p.linked?.targetType;
    const what = p.attribute === 'container' ? (linkedType ? app.noun(linkedType) : 'conteneurs') : (linkedType ? app.noun(linkedType) : 'entités liées');
    const attr = p.linkedAttribute || 'entity';
    const attrLabel = (opts.find(([k]) => k === attr) || [, attr])[1];
    const S = app.noun(src);
    const a = attrLabel.toLowerCase();
    const help = p.attribute === 'contained' || p.attribute === 'containedRel'
      ? (attr === 'entity'
        ? `Une valeur par entité contenue : nombre de ${S} qui la contiennent.`
        : `Une valeur par ${a} des entités contenues : nombre de ${S} qui contiennent au moins une entité ayant cette valeur.`)
      : attr === 'entity'
        ? (p.attribute === 'container' ? `Une valeur par conteneur : nombre de ${S} qu’il cite.` : `Une valeur par entité liée : nombre de ${S} distincts qui lui sont reliés.`)
        : `Une valeur par ${a} des ${what} : nombre de ${S} ${p.attribute === 'container' ? `cités dans des ${what}` : `liés à des ${what}`} ayant cette valeur. Une entité ${p.attribute === 'container' ? 'citée dans' : 'liée à'} plusieurs ${what} de valeurs différentes compte pour chacune ; celles sans ${what} n’apparaissent pas.`;
    return h('div', { class: 'field' },
      h('span', {}, 'Compter par'),
      app.sel([['entity', `chaque entité (${what})`], ...opts.map(([k, l]) => [k, `${l} des ${what}`])], attr, (v) => { p.linkedAttribute = v === 'entity' ? undefined : v; renderEditor(); }, { 'aria-label': 'Compter par' }),
      h('p', { class: 'muted', style: 'margin:0' }, help));
  }

  /**
   * « Compter » (Nombre, répartitions, séries temporelles) : les résultats eux-mêmes, ou leurs liens.
   * Avec les liens, chaque résultat pèse le nombre d'entités distinctes qui lui sont liées
   * (par une relation, par les conteneurs qui le citent, ou par ce qu'il contient).
   */
  /**
   * « Compter : leurs liens » reprend le lien de la répartition / de la carte quand il y en a un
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

  /** Le widget répartit-il par entité liée (carte, « Répartir par : entité liée… ») ? → dimension, sinon null */
  function linkedDim(w) {
    const p = w.params;
    if (w.type === 'map') return ['contained', 'containedRel', 'self'].includes(p.attribute) ? p.attribute : 'related';
    return ['related', 'container', 'contained', 'containedRel'].includes(p.attribute) ? p.attribute : null;
  }
  const sameMeasure = (w) => {
    const p = w.params, m = p.measure, d = defaultMeasure(w);
    return !!m && m.kind === 'links' && m.via === d.via && (m.end || 'to') === (d.end || 'to') && (m.direction || 'out') === (d.direction || 'out')
      && asList(m.relationship).join() === asList(d.relationship).join() && (m.targetType || '') === (d.targetType || '');
  };

  function measureEditor(w) {
    const p = w.params;
    const src = (w.dataSelection[0] && w.dataSelection[0].query.type) || 'Stix-Domain-Object';
    const S = app.noun(src);
    const dim = linkedDim(w);
    // Répartition par entité liée (dont la carte) : une seule question, « quel nombre pour chaque pays / valeur ? »
    if (dim) {
      const map = w.type === 'map';
      const it = map ? 'ce pays' : 'cette valeur';
      const rel = asList((dim === 'related' ? p.related : p.linked)?.relationship)[0];
      const relTxt = rel ? `une relation « ${rel} »` : 'une relation';
      const itemsLabel = {
        containedRel: `nombre de ${S} qui citent ${relTxt} vers ${it}`,
        contained: `nombre de ${S} qui contiennent ${it}`,
        container: `nombre de ${S} cités dans ${map ? 'ce pays' : 'ce conteneur'}`,
        related: `nombre de ${S} reliés à ${it}`,
        self: '1 par pays de la requête',
      }[dim];
      const opts = [['items', itemsLabel]];
      if (dim === 'containedRel') opts.push(['same', `nombre de relations vers ${it} citées dans les ${S} (une relation citée dans 3 ${S} compte 3)`]);
      opts.push(['advanced', 'autre calcul (avancé)…']);
      const cur = !p.measure ? 'items' : sameMeasure(w) && dim === 'containedRel' ? 'same' : 'advanced';
      if (cur !== 'advanced') {
        return h('label', { class: 'field' }, h('span', {}, map ? 'Nombre affiché pour chaque pays' : 'Nombre affiché pour chaque valeur'),
          app.sel(opts, cur, (v) => {
            if (v === 'items') delete p.measure;
            else if (v === 'same') p.measure = defaultMeasure(w);
            else p.measure = { kind: 'links', via: dim === 'containedRel' ? 'contained' : 'containedRel', relationship: [], end: 'to', targetType: '' };
            renderEditor();
          }, { 'aria-label': 'Nombre affiché' }));
      }
    }
    const kind = p.measure && p.measure.kind === 'links' ? 'links' : 'items';
    const head = h('label', { class: 'field' }, h('span', {}, dim ? 'Nombre affiché : autre calcul (avancé)' : 'Compter'),
      app.sel([['items', dim ? 'revenir au calcul simple' : `les résultats (${S})`], ['links', dim ? 'chaque résultat pèse son nombre de liens…' : 'leurs liens (relations, conteneurs, contenu)…']], kind, (v) => {
        if (v === 'links') p.measure = defaultMeasure(w); else delete p.measure;
        renderEditor();
      }, { 'aria-label': 'Compter' }));
    if (kind !== 'links') return head;
    const m = p.measure;
    const via = m.via || 'related';
    const parts = [app.sel([['related', 'relations'], ['container', 'conteneurs qui les citent'], ['contained', 'entités qu’ils contiennent'], ['containedRel', 'entités au bout des relations qu’ils citent']], via, (v) => { m.via = v; m.targetType = ''; m.relationship = []; renderEditor(); }, { 'aria-label': 'Type de lien' })];
    const label = (t) => app.TYPES.find(([v]) => v === t)?.[1] || t;
    if (via === 'related') {
      const { out, in: inn } = OD.types.possibleRelations(app.relMap().mapping, src, m.targetType || 'Stix-Core-Object');
      const rels = m.direction === 'in' ? inn : m.direction === 'both' ? [...new Set([...out, ...inn])].sort() : out;
      const cur = (m.relationship || [])[0] || '';
      const relOpts = [['', 'toute relation'], ...rels.map((x) => [x, x])];
      if (cur && !rels.includes(cur)) relOpts.push([cur, `${cur} (hors schéma)`]);
      parts.push(
        app.sel([['out', `${app.noun(src, 1)} → entité liée`], ['in', `entité liée → ${app.noun(src, 1)}`], ['both', 'peu importe le sens']], m.direction || 'out', (v) => { m.direction = v; renderEditor(); }, { 'aria-label': 'Sens' }),
        app.sel(relOpts, cur, (v) => { m.relationship = v ? [v] : []; renderEditor(); }, { 'aria-label': 'Relation', class: 'rel-select' }),
        app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Stix-Core-Object'].includes(t))], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de l’entité liée' }));
    } else if (via === 'containedRel') {
      parts.push(relInContainerFields(m));
    } else if (via === 'container') {
      const containers = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'];
      parts.push(app.sel([['', 'tout conteneur'], ...containers.map((t) => [t, label(t)])], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de conteneur' }));
    } else {
      parts.push(app.sel([['', 'tout type'], ...app.TYPES.filter(([t]) => !['Stix-Domain-Object', 'Container'].includes(t))], m.targetType || '', (v) => { m.targetType = v; renderEditor(); }, { 'aria-label': 'Type de l’entité contenue' }));
    }
    const what = m.targetType ? app.noun(m.targetType) : via === 'container' ? 'conteneurs' : 'entités';
    const rel = (via === 'related' || via === 'containedRel') && (m.relationship || [])[0] ? ` par « ${m.relationship[0]} »` : '';
    const help = via === 'related'
      ? `Chaque résultat compte pour le nombre de ${what} distincts qui lui sont liés${rel} (0 s’il n’en a aucun). Ex. : Logiciels (observable) → a → Vulnérabilités = nombre de liens logiciel–vulnérabilité.`
      : via === 'container' ? `Chaque résultat compte pour le nombre de ${what} qui le citent.`
        : via === 'containedRel' ? `Chaque résultat (conteneur) compte pour le nombre de relations qu’il cite${rel.replace(' par', ' de type')} vers des ${what}.`
          : `Chaque résultat (conteneur) compte pour le nombre de ${what} qu’il contient.`;
    // Même lien que la dimension (ex. carte « pays au bout des relations citées » + Compter ces relations)
    const same = dim === via && (via !== 'containedRel' || ((m.end || 'to') === (p.linked?.end || 'to') && asList(m.relationship).join() === asList(p.linked?.relationship).join()));
    const sameNote = !same ? null : h('div', { class: 'note' }, via === 'containedRel'
      ? 'Même lien que la répartition : chaque valeur compte les relations citées (une relation citée dans trois rapports compte trois fois), au lieu du nombre de rapports. Ex. : deux modes opératoires qui ciblent la France dans un même rapport comptent 2.'
      : 'Même lien que la répartition : chaque valeur compte les liens eux-mêmes ; c’est en général le même nombre que sans cette option.');
    return h('div', { class: 'field' }, head, h('div', { class: 'rel-edit' }, parts), h('p', { class: 'muted', style: 'margin:0' }, help), sameNote);
  }

  /**
   * Valeurs affichées d'une répartition : filtre sur le nom de la valeur (est / commence par / contient /
   * finit par), critères sur l'objet nommé (couleur, type, niveau), « (aucun) » masqué, n premières valeurs.
   */
  function valuesEditor(w) {
    const p = w.params;
    const keyAttr = ['related', 'container', 'contained', 'containedRel'].includes(p.attribute) ? (p.linkedAttribute || 'entity') : (p.attribute || 'entity_type');
    const named = ['label', 'marking', 'status', 'author'].includes(keyAttr) ? keyAttr : null;
    const what = named ? { label: 'libellés', marking: 'marquages', status: 'statuts', author: 'auteurs' }[named] : 'valeurs';
    const vf = p.valueFilter;
    const kind = !vf ? 'all' : vf.negate ? 'except' : 'only';
    const parts = [h('label', { class: 'field' }, h('span', {}, 'Valeurs affichées'),
      app.sel([['all', `toutes les ${what}`], ['only', `seulement les ${what} qui…`], ['except', `toutes sauf les ${what} qui…`]], kind, (v) => {
        if (v === 'all') delete p.valueFilter;
        else p.valueFilter = { names: vf?.names || [], match: vf?.match || (named ? 'starts_with' : 'contains'), props: vf?.props || {}, negate: v === 'except' };
        renderEditor();
      }, { 'aria-label': 'Valeurs affichées' }))];
    if (vf) {
      parts.push(app.namedEditor(named || 'value', vf, () => {}, { withProps: !!named, freeText: true }));
      parts.push(h('p', { class: 'muted', style: 'margin:0' }, named
        ? `Exemples : libellés qui commencent par « apt: » ; libellés de couleur rouge ; marquages de type PAP. Le nom se compare sans tenir compte de la casse ni des accents.`
        : 'Le nom de chaque valeur (barre, part…) se compare sans tenir compte de la casse ni des accents.'));
    }
    const num = h('input', { type: 'number', min: 1, step: 1, value: p.maxValues || '', placeholder: 'toutes', 'aria-label': 'Nombre maximal de valeurs', style: 'width:90px',
      oninput: (e) => { const v = parseInt(e.target.value, 10); if (v > 0) p.maxValues = v; else delete p.maxValues; } });
    parts.push(h('div', { class: 'btn-row' },
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!p.hideNone, onchange: (e) => { if (e.target.checked) p.hideNone = true; else delete p.hideNone; } }), 'Masquer « (aucun) »'),
      h('label', { class: 'check' }, 'Au plus', num, 'valeurs'),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: !!p.others, onchange: (e) => { if (e.target.checked) p.others = true; else delete p.others; } }), 'Regrouper le reste dans « Autres »')));
    return h('div', { class: 'field' }, parts);
  }

  function paramsSection(w, T) {
    const p = w.params;
    const fieldWrap = (label, input) => h('label', { class: 'field' }, h('span', {}, label), input);
    const check = (label, key, def = false) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: p[key] ?? def, onchange: (e) => { p[key] = e.target.checked; } }), label);
    const dateSel = () => fieldWrap(T.cat === 'timeseries' ? 'Date de l’axe (et de référence)' : 'Date de référence (tri, temporalité « auto »)', app.sel(Object.entries(OD.time.FIELDS), p.dateField || WG().defaultDateField(w.dataSelection[0]?.query), (v) => { p.dateField = v; }));
    const parts = [];
    if (T.cat === 'text') {
      const ta = h('textarea', { rows: 8, class: 'code', 'aria-label': 'Texte Markdown', oninput: (e) => { p.text = e.target.value; prev.innerHTML = WG().markdown(p.text); } });
      ta.value = p.text || '';
      const prev = h('div', { class: 'md md-prev' });
      prev.innerHTML = WG().markdown(p.text);
      parts.push(fieldWrap('Texte (Markdown : # titre, **gras**, *italique*, - liste, [lien](https://…))', ta), h('div', { class: 'field' }, h('span', {}, 'Aperçu'), prev));
    }
    if (T.cat === 'distribution') {
      // Ordre alphabétique, attributs propres aux observables à la fin
      const obsAttr = (k) => ['vendor', 'score'].includes(k);
      const opts = Object.entries(OD.agg.GROUP_BY).map(([k, v]) => [k, v.label])
        .sort((a, b) => obsAttr(a[0]) - obsAttr(b[0]) || a[1].localeCompare(b[1], 'fr', { sensitivity: 'base' }));
      if (w.type === 'map') {
        const isLoc = (w.dataSelection[0]?.query.type || '') === 'Country';
        const mapAttr = ['self', 'contained', 'containedRel'].includes(p.attribute) ? p.attribute : 'related';
        parts.push(fieldWrap('Pays affichés : leur lien avec les résultats', app.sel([
          ['related', 'Pays liés aux résultats par une relation (dans toute la plateforme)'],
          ['containedRel', 'Pays au bout des relations citées dans les résultats (rapports…)'],
          ['contained', 'Pays contenus dans les résultats (rapports…)'],
          ['self', 'Les résultats eux-mêmes (requête sur des pays)']], mapAttr, (v) => {
          p.attribute = v;
          if (v === 'containedRel') { p.linked = { relationship: ['targets'], end: 'to', ...(p.linked || {}), targetType: 'Country' }; }
          renderEditor();
        })));
        if (mapAttr === 'related') parts.push(relatedEditor(w, { fixedTarget: 'Country' }));
        if (mapAttr === 'containedRel') parts.push(containedRelEditor(w, { fixedTarget: 'Country' }));
        // Quels pays (le nombre se choisit plus bas, dans « Nombre affiché pour chaque pays »)
        const help = {
          related: 'Les pays reliés aux résultats par une relation, d’après toutes les relations de la plateforme.',
          containedRel: 'Les pays au bout d’une relation (ex. mode opératoire → targets → pays) que citent les rapports filtrés. Les relations du reste de la plateforme sont ignorées.',
          contained: 'Les pays que contiennent les rapports filtrés.',
          self: 'Les pays renvoyés par la requête elle-même.',
        }[mapAttr];
        parts.push(h('p', { class: 'muted', style: 'margin:0' }, help));
        if (isLoc && mapAttr !== 'self') parts.push(h('div', { class: 'note' }, 'La requête porte sur des pays : choisissez plutôt « Les résultats eux-mêmes ».'));
        parts.push(h('p', { class: 'muted' }, 'Fond de carte vectoriel embarqué (Natural Earth 1:110m) : aucune tuile ni accès réseau. Les pays sont reconnus par leurs codes ISO (x_opencti_aliases) ou leur nom.'));
      } else {
        const src = (w.dataSelection[0] && w.dataSelection[0].query.type) || 'Stix-Domain-Object';
        const srcIsContainer = OD.types.expandTypes(['Container']).includes(src) || src === 'Container';
        const cur = p.attribute || 'entity_type';
        const o = ([v, l]) => h('option', { value: v, selected: v === cur ? 'selected' : null }, l);
        parts.push(fieldWrap('Répartir par', h('select', { onchange: (e) => { p.attribute = e.target.value; renderEditor(); } },
          h('optgroup', { label: 'Attribut des résultats' }, opts.map(o)),
          h('optgroup', { label: 'Entité liée aux résultats' }, [
            ['related', 'Entité liée par une relation…'],
            ['container', 'Conteneur qui les cite (rapport, groupement…)…'],
            ['contained', `Entité contenue${srcIsContainer ? '' : ' (résultats = conteneurs)'}…`],
            ['containedRel', `Entité au bout d’une relation citée${srcIsContainer ? '' : ' (résultats = conteneurs)'}…`]].map(o)))));
        if (p.attribute === 'related') parts.push(relatedEditor(w));
        if (p.attribute === 'container' || p.attribute === 'contained') parts.push(linkedEditor(w, srcIsContainer));
        if (p.attribute === 'containedRel') parts.push(containedRelEditor(w, { srcIsContainer }));
        if (['related', 'container', 'contained', 'containedRel'].includes(p.attribute)) parts.push(countByEditor(w, opts));
        parts.push(valuesEditor(w));
      }
      if (w.type === 'tree') parts.push(check('Une couleur par case (distributed)', 'distributed', true));
    }
    if (T.cat === 'timeseries') {
      parts.push(h('div', { class: 'two' }, dateSel(), fieldWrap('Intervalle', app.sel(Object.entries(WG().INTERVALS), p.interval || 'month', (v) => { p.interval = v; }))));
      const checks = [];
      if ((T.params || []).includes('stacked')) checks.push(check('Empilé', 'stacked'));
      if ((T.params || []).includes('legend')) checks.push(check('Légende', 'legend', true));
      if (checks.length) parts.push(h('div', { class: 'btn-row' }, checks));
    }
    if (['number', 'list'].includes(T.cat) || w.type === 'attribute') parts.push(dateSel());
    if (w.type === 'attribute') {
      parts.push(h('div', { class: 'field' }, h('span', {}, 'Attributs affichés (première entité de la requête)'),
        h('div', { class: 'checks' }, Object.entries(WG().ATTRIBUTES).map(([k, l]) => h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: (p.attributes || []).includes(k), onchange: (e) => { p.attributes = e.target.checked ? [...(p.attributes || []), k] : (p.attributes || []).filter((x) => x !== k); } }), l)))));
    }
    if (w.type === 'list') parts.push(columnsEditor(w));
    if (['number', 'distribution', 'timeseries'].includes(T.cat)) parts.push(measureEditor(w));
    if (T.cat === 'number') parts.push(h('p', { class: 'muted' }, 'Avec une temporalité qui a un début (ex. 7 derniers jours), le nombre est comparé à la période précédente de même durée.'));
    return parts.length ? h('div', { class: 'params' }, parts) : null;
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
    const rest = OD.table.COLUMN_KEYS.filter((k) => !cols.includes(k));
    const add = rest.length ? app.sel([['', 'Ajouter une colonne…'], ...rest.map((k) => [k, L(k)])], '', (v) => { if (v) set([...cols, v]); }, { 'aria-label': 'Ajouter une colonne' }) : null;
    return h('div', { class: 'field' },
      h('span', {}, `Colonnes${p.columns && p.columns.length ? '' : ' (par défaut)'}`),
      chips,
      h('div', { class: 'btn-row' }, add,
        p.columns && p.columns.length ? h('button', { type: 'button', class: 'btn small ghost', onclick: () => set(undefined) }, 'Colonnes par défaut') : null),
      h('p', { class: 'muted', style: 'margin:0' }, 'Toutes les entités de la requête sont listées (jusqu’au garde-fou des Réglages), au fil du défilement. Cliquez sur un en-tête pour trier, cochez des lignes pour les ouvrir ensemble dans OpenCTI.'));
  }

  function commitEditor() {
    const { w, isNew, targetId } = editor;
    const T = WG().TYPE[w.type];
    if (T.limit && !w.dataSelection.length) { app.toast('Ajoutez au moins une sélection de données'); return; }
    w.title = (w.title || '').trim() || T.name;
    const d = byId(targetId) || current;
    if (isNew) d.widgets.push(w);
    else { const i = d.widgets.findIndex((x) => x.id === w.id); if (i >= 0) d.widgets[i] = w; else d.widgets.push(w); }
    cache.delete(w.id);
    save();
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
    state = load();
    save();
    loadPublished();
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
    $('#io-import').addEventListener('click', () => {
      try { const n = importJson($('#io-text').value); $('#io-dialog').close(); app.toast(`${n} tableau(x) importé(s)`); }
      catch (e) { $('#io-error').hidden = false; $('#io-error').textContent = `Import impossible : ${e.message}`; }
    });
  }

  function refreshAll() { cache.clear(); published.loaded = false; loadPublished(); if (current) renderAll(); }

  OD.dash = { init, show, refreshAll, newWidgetFromQuery, openEntity, loadPublished, _state: () => state, _published: () => published };
})(typeof window !== 'undefined' ? window : globalThis);
