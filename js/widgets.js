/*
 * OpenDashboard — widgets : catalogue (les 18 visualisations d'OpenCTI 6.7),
 * calcul des données à partir des requêtes en profondeur, et rendu.
 *
 * Modèle : { id, type, title, layout: { w, h }, dataSelection: [{ label, query }], params }
 * Toutes les agrégations sont faites côté navigateur sur le résultat du moteur,
 * ce qui permet de grouper le résultat d'une requête impossible à exprimer
 * avec un seul FilterGroup OpenCTI.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  if (!OD.LABELS && typeof require === 'function') require('./labels.js');
  const L = (k) => OD.LABELS.label(k);

  // Même liste, mêmes clés et mêmes limites de sélections que widgetUtils.tsx d'OpenCTI 6.7.7
  const TYPES = [
    { key: 'number', name: 'Nombre', icon: '#', cat: 'number', limit: 1, size: [3, 2] },
    { key: 'list', name: 'Liste', icon: '☰', cat: 'list', limit: 1, size: [6, 4] },
    { key: 'distribution-list', name: 'Liste (répartition)', icon: '≡', cat: 'distribution', limit: 1, size: [4, 4] },
    { key: 'vertical-bar', name: 'Barres verticales', icon: '▥', cat: 'timeseries', limit: 5, params: ['stacked', 'legend'], size: [6, 4] },
    { key: 'line', name: 'Courbes', icon: '⟋', cat: 'timeseries', limit: 5, params: ['legend'], size: [6, 4] },
    { key: 'area', name: 'Aires', icon: '◭', cat: 'timeseries', limit: 5, params: ['stacked', 'legend'], size: [6, 4] },
    { key: 'timeline', name: 'Chronologie', icon: '┆', cat: 'list', limit: 1, size: [6, 5] },
    { key: 'donut', name: 'Anneau', icon: '◯', cat: 'distribution', limit: 1, size: [4, 4] },
    { key: 'horizontal-bar', name: 'Barres horizontales', icon: '☷', cat: 'distribution', limit: 2, size: [6, 4] },
    { key: 'radar', name: 'Radar', icon: '✶', cat: 'distribution', limit: 1, size: [4, 5] },
    { key: 'polar-area', name: 'Aire polaire', icon: '◔', cat: 'distribution', limit: 1, size: [4, 4] },
    { key: 'heatmap', name: 'Carte de chaleur', icon: '▦', cat: 'timeseries', limit: 5, size: [12, 4] },
    { key: 'tree', name: 'Treemap', icon: '▤', cat: 'distribution', limit: 1, params: ['distributed'], size: [6, 4] },
    { key: 'map', name: 'Carte', icon: '◍', cat: 'distribution', limit: 1, size: [8, 6] },
    { key: 'bookmark', name: 'Favoris', icon: '★', cat: 'bookmark', limit: 1, size: [4, 3] },
    { key: 'wordcloud', name: 'Nuage de mots', icon: '☁', cat: 'distribution', limit: 1, size: [4, 4] },
    { key: 'text', name: 'Texte', icon: 'T', cat: 'text', limit: 0, size: [4, 3] },
    { key: 'attribute', name: 'Attribut', icon: '⌗', cat: 'attribute', limit: 1, size: [3, 3] },
  ];
  const TYPE = Object.fromEntries(TYPES.map((t) => [t.key, t]));

  const INTERVALS = { day: 'Jour', week: 'Semaine', month: 'Mois', quarter: 'Trimestre', year: 'Année' };
  const ATTRIBUTES = Object.fromEntries(['name', 'aliases', 'description', 'entity_type', 'created', 'published', 'created_at', 'confidence',
    'createdBy', 'objectLabel', 'objectMarking', 'malware_types', 'primary_motivation', 'resource_level', 'report_types', 'x_mitre_id',
    'first_seen', 'last_seen', 'threat_actor_types', 'status'].map((k) => [k, L(k)]));

  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const CONTAINERS = ['Report', 'Grouping', 'Note', 'Case-Incident', 'Container'];
  function defaultDateField(q) { return asList(q && q.type).some((t) => CONTAINERS.includes(t)) ? 'published' : 'created'; }

  function blank(type) {
    const T = TYPE[type];
    const params = {};
    if (T.cat === 'timeseries') Object.assign(params, { interval: 'month', legend: true, stacked: false });
    if (T.cat === 'distribution') params.attribute = 'entity_type';
    if (type === 'map') { params.attribute = 'related'; params.related = { relationship: ['targets'], direction: 'out', targetType: 'Country' }; }
    if (type === 'tree') params.distributed = true;
    if (type === 'text') params.text = '## Titre\n\nTexte en **Markdown** : listes, *italique*, liens…';
    if (type === 'attribute') params.attributes = ['aliases', 'description', 'created'];
    return { id: `w${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`, type, title: T.name, layout: { w: T.size[0], h: T.size[1] }, dataSelection: [], params };
  }

  /** Widget d'une version antérieure du POC ({ view, size, query, groupBy, dateField }). */
  function migrate(old) {
    if (old.type && old.layout) return old;
    const type = { number: 'number', table: 'list', bars: 'horizontal-bar', timeline: 'vertical-bar' }[old.view] || 'list';
    const w = { s: 3, m: 6, l: 12 }[old.size || 'm'];
    const params = {};
    if (old.view === 'bars') params.attribute = old.groupBy || 'entity_type';
    if (old.view === 'timeline') Object.assign(params, { dateField: old.dateField || 'created', interval: 'month', legend: true });
    return { id: old.id, type, title: old.title, layout: { w, h: type === 'number' ? 2 : 4 }, dataSelection: [{ label: '', query: old.query }], params };
  }

  // ---------------------------------------------------------------------------
  // Temporalité (voir js/time.js)
  // ---------------------------------------------------------------------------
  /** Ajoute la période comme condition de date à la requête (filtrée côté OpenCTI). */
  function applyPeriod(query, range, field) {
    if (!range) return query;
    const conds = [];
    if (range.start) conds.push({ field, op: 'gte', value: range.start.toISOString() });
    if (range.end) conds.push({ field, op: 'lte', value: range.end.toISOString() });
    if (!conds.length) return query;
    return { ...query, where: { all: [...(query.where ? [query.where] : []), ...conds] } };
  }

  // ---------------------------------------------------------------------------
  // Calcul des données
  // ---------------------------------------------------------------------------
  // Dimensions liées autres que les relations : conteneurs qui citent le résultat, entités qu'il contient.
  const LINK_VIAS = ['container', 'contained'];
  const isLinked = (attr) => attr === 'related' || LINK_VIAS.includes(attr);

  async function distribution(engine, items, p, w) {
    let attr = p.attribute || 'entity_type';
    if (w.type === 'map' && !['related', 'self'].includes(attr)) attr = 'related';
    if (attr === 'self') return items.map((n) => ({ key: n.name || n.representative?.main, id: n.id, entity: n, count: 1 }));
    if (attr === 'related') {
      const r = p.related || {};
      const targetType = w.type === 'map' ? 'Country' : r.targetType;
      return engine.linkedDistribution(items.map((n) => n.id), {
        via: 'related', relationship: asList(r.relationship), direction: r.direction || 'out', targetTypes: targetType ? [targetType] : [],
        attribute: w.type === 'map' ? 'entity' : p.linkedAttribute || 'entity',
      });
    }
    if (LINK_VIAS.includes(attr)) {
      const l = p.linked || {};
      return engine.linkedDistribution(items.map((n) => n.id), { via: attr, targetTypes: asList(l.targetType), attribute: p.linkedAttribute || 'entity' });
    }
    return OD.agg.groupBy(items, attr);
  }

  /** Champ de date filtré : celui de la temporalité, ou la date de référence du widget (« auto »). */
  function timeField(w, t) {
    const p = w.params || {};
    if (t && t.field && t.field !== 'auto') return t.field;
    return p.dateField || defaultDateField(w.dataSelection && w.dataSelection[0] && w.dataSelection[0].query);
  }

  async function compute(w, { engine, time, now = new Date() }) {
    const T = TYPE[w.type];
    const p = w.params || {};
    const stats = { requests: 0, ms: 0, truncated: false };
    if (T.cat === 'text') return { stats };
    const sels = (w.dataSelection || []).slice(0, T.limit);
    if (!sels.length) throw new Error('aucune sélection de données');
    const field = p.dateField || defaultDateField(sels[0].query);
    const t = OD.time.effective(w, time);
    const tField = timeField(w, t);
    const range = OD.time.range(t, now);
    const t0 = performance.now();
    const run = async (q, r = range) => {
      const res = await engine.run(applyPeriod(q, r, tField));
      stats.requests += res.stats.requests + 0;
      return res;
    };
    let data;
    if (T.cat === 'number') {
      const [cur, prev] = await Promise.all([run(sels[0].query), range && range.start ? run(sels[0].query, OD.time.previous(range, now)) : null]);
      data = { count: cur.items.length, prev: prev ? prev.items.length : null, items: cur.items };
    } else if (T.cat === 'list') {
      const res = await run(sels[0].query);
      const items = res.items.slice().sort((a, b) => String(b[field] || b.created_at || '').localeCompare(String(a[field] || a.created_at || '')));
      data = { items, field };
    } else if (T.cat === 'bookmark') {
      const q = sels[0].query;
      const [marks, res] = await Promise.all([engine.bookmarks(), q.where || q.search ? run(q) : null]);
      stats.requests += 1;
      const allowed = res ? new Set(res.items.map((n) => n.id)) : null;
      const types = new Set(OD.types.expandTypes(asList(q.type)));
      data = { items: marks.filter((n) => (allowed ? allowed.has(n.id) : !types.size || types.has(n.entity_type) || asList(q.type).includes('Stix-Domain-Object'))) };
    } else if (T.cat === 'attribute') {
      const res = await run(sels[0].query);
      data = { entity: res.items[0] || null, count: res.items.length };
    } else if (T.cat === 'timeseries') {
      const results = await Promise.all(sels.map((s) => run(s.query)));
      const ts = OD.agg.timeSeries(results.map((r) => r.items), field, p.interval || 'month', field === tField ? range : null);
      data = { keys: ts.keys, series: ts.values.map((values, i) => ({ label: sels[i].label || `Série ${i + 1}`, values })) };
    } else if (T.cat === 'distribution') {
      const results = await Promise.all(sels.map((s) => run(s.query)));
      const groups = await Promise.all(results.map((r) => distribution(engine, r.items, p, w)));
      stats.requests += isLinked(p.attribute) || w.type === 'map' ? 1 : 0;
      const cut = groups.reduce((n, g) => n + (g.truncated || 0), 0);
      if (cut) stats.warning = `${cut} entité(s) citée(s) dans plus de conteneurs que la limite lue (${engine.options.objectsPerContainer}) : comptes partiels`;
      if (w.type === 'horizontal-bar') {
        const order = new Map();
        groups.forEach((g) => g.forEach((x) => order.set(x.key, (order.get(x.key) || 0) + x.count)));
        const keys = [...order.keys()].sort((a, b) => order.get(b) - order.get(a) || a.localeCompare(b));
        data = { keys, series: groups.map((g, i) => { const m = new Map(g.map((x) => [x.key, x.count])); return { label: sels[i].label || `Série ${i + 1}`, values: keys.map((k) => m.get(k) || 0) }; }) };
      } else {
        data = { groups: groups[0], total: results[0].items.length };
      }
    }
    stats.ms = Math.round(performance.now() - t0);
    return { ...data, stats, range, time: t, timeField: tField };
  }

  // ---------------------------------------------------------------------------
  // Rendu
  // ---------------------------------------------------------------------------
  const C = () => OD.charts;
  const fmt = (v) => Number(v).toLocaleString('fr-FR');

  // Markdown minimal et sûr : le HTML saisi est échappé, seuls les liens http(s) et relatifs passent.
  function markdown(src) {
    const esc = (s) => s.replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
    const inline = (s) => esc(s)
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
      .replace(/(^|[^*])\*([^*]+)\*/g, '$1<i>$2</i>')
      .replace(/\[([^\]]+)\]\(((?:https?:\/\/|\/|#)[^)\s]*)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
    const out = [];
    let list = null;
    const flush = () => { if (list) { out.push(`<${list.tag}>${list.items.map((i) => `<li>${i}</li>`).join('')}</${list.tag}>`); list = null; } };
    String(src || '').split(/\r?\n/).forEach((line) => {
      let m;
      if ((m = /^(#{1,4})\s+(.*)$/.exec(line))) { flush(); out.push(`<h${m[1].length + 2}>${inline(m[2])}</h${m[1].length + 2}>`); }
      else if ((m = /^\s*[-*]\s+(.*)$/.exec(line))) { if (!list || list.tag !== 'ul') { flush(); list = { tag: 'ul', items: [] }; } list.items.push(inline(m[1])); }
      else if ((m = /^\s*\d+[.)]\s+(.*)$/.exec(line))) { if (!list || list.tag !== 'ol') { flush(); list = { tag: 'ol', items: [] }; } list.items.push(inline(m[1])); }
      else if (!line.trim()) flush();
      else { flush(); out.push(`<p>${inline(line)}</p>`); }
    });
    flush();
    return out.join('');
  }

  function attrValue(n, key, app) {
    const v = n[key];
    if (key === 'createdBy') return n.createdBy?.name || '—';
    if (key === 'objectLabel') return (n.objectLabel || []).map((l) => l.value).join(', ') || '—';
    if (key === 'objectMarking') return (n.objectMarking || []).map((m) => m.definition).join(', ') || '—';
    if (key === 'status') return n.status?.template?.name || '—';
    if (v === null || v === undefined || (Array.isArray(v) && !v.length) || v === '') return '—';
    if (/^(created|published|created_at|first_seen|last_seen|modified|updated_at)$/.test(key)) return app.fmtDate(v);
    return Array.isArray(v) ? v.join(', ') : String(v);
  }

  function render(w, data, size, ctx) {
    const { app, onEntity } = ctx;
    const { h } = app;
    const p = w.params || {};
    const ch = C();
    const name = (n) => n.name || n.representative?.main || n.id;
    const pick = (g) => { if (g.id && onEntity) onEntity(g.id); };
    switch (w.type) {
      case 'text': return h('div', { class: 'md' }, (() => { const d = document.createElement('div'); d.innerHTML = markdown(p.text); return [...d.childNodes]; })());
      case 'number': {
        const t = asList(w.dataSelection[0].query.type)[0];
        const delta = data.prev === null || data.prev === undefined ? null : data.count - data.prev;
        return h('div', { class: 'num' },
          h('div', { class: 'big' }, fmt(data.count)),
          h('div', { class: 'big-sub' }, app.noun(t, data.count)),
          delta === null ? null : h('div', { class: `delta ${delta > 0 ? 'up' : delta < 0 ? 'down' : ''}` },
            `${delta > 0 ? '▲ +' : delta < 0 ? '▼ ' : '= '}${fmt(delta)}`, h('span', {}, ' vs période précédente')),
          data.items.length && size.h > 90 ? h('div', { class: 'big-names' }, data.items.slice(0, 5).map(name).join(' · ') + (data.items.length > 5 ? ' …' : '')) : null);
      }
      case 'list': {
        const columns = p.columns && p.columns.length ? p.columns : OD.table.defaultColumns(data.items, { dateField: data.field, compact: size.w < 520 });
        return OD.table.render({ app, items: data.items, columns, stateKey: `w:${w.id}`, onOpen: pick, emptyText: 'La requête ne renvoie aucune entité.' });
      }
      case 'timeline': {
        if (!data.items.length) return ch.empty('Aucune entité.');
        // Toutes les entités, ajoutées par paquets au fil du défilement.
        const ol = h('ol', { class: 'tline', style: `max-height:${size.h}px` });
        const item = (n) => {
          const li = h('li', { class: 'link' },
            h('span', { class: 'when' }, app.fmtDate(n[data.field] || n.created_at)),
            h('span', { class: 'what' }, h('b', {}, name(n)), h('small', {}, n.entity_type, n.createdBy?.name ? ` · ${n.createdBy.name}` : ''),
              h('span', { class: 'chips' }, (n.objectMarking || []).map(app.tlpChip), (n.objectLabel || []).slice(0, 3).map((l) => h('span', { class: 'chip' }, h('i', { style: `background:${l.color || 'var(--ink-3)'}` }), l.value)))));
          li.addEventListener('click', () => pick(n));
          return li;
        };
        let done = 0;
        const sentinel = h('li', { class: 'tline-more', 'aria-hidden': 'true' });
        const more = () => {
          const end = Math.min(data.items.length, done + 60);
          for (; done < end; done++) sentinel.before(item(data.items[done]));
          if (done >= data.items.length) sentinel.remove();
        };
        ol.append(sentinel);
        more();
        if (done < data.items.length && typeof IntersectionObserver !== 'undefined') {
          const io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { more(); if (done >= data.items.length) io.disconnect(); } }, { root: ol, rootMargin: '200px 0px' });
          io.observe(sentinel);
        }
        return ol;
      }
      case 'bookmark': {
        if (!data.items.length) return ch.empty('Aucun favori. Ajoutez-en depuis OpenCTI (étoile sur la fiche d’une entité).');
        return h('div', { class: 'bm' }, data.items.map((n) => {
          const b = h('button', { type: 'button', class: 'bm-card' }, h('span', { class: 'star' }, '★'), h('span', {}, h('b', {}, name(n)), h('small', {}, n.entity_type)));
          b.addEventListener('click', () => pick(n));
          return b;
        }));
      }
      case 'attribute': {
        if (!data.entity) return ch.empty('La requête ne renvoie aucune entité.');
        const n = data.entity;
        return h('div', { class: 'attr' },
          h('button', { type: 'button', class: 'attr-name link', onclick: () => pick(n) }, name(n), h('small', {}, n.entity_type)),
          h('dl', {}, asList(p.attributes).map((k) => [h('dt', {}, ATTRIBUTES[k] || k), h('dd', {}, attrValue(n, k, app))])),
          data.count > 1 ? h('div', { class: 'muted' }, `Première de ${data.count} entités`) : null);
      }
      case 'vertical-bar': return ch.columns(data, size, { stacked: !!p.stacked, legend: p.legend !== false });
      case 'line': return ch.lines(data, size, { legend: p.legend !== false });
      case 'area': return ch.lines(data, size, { area: true, stacked: !!p.stacked, legend: p.legend !== false });
      case 'heatmap': return ch.heatmap(data, size);
      case 'horizontal-bar': return ch.hbars(data, size);
      case 'donut': return ch.donut(data.groups, size);
      case 'polar-area': return ch.polar(data.groups, size);
      case 'radar': return ch.radar(data.groups, size);
      case 'tree': return ch.treemap(data.groups, size, { distributed: p.distributed !== false });
      case 'wordcloud': return ch.wordcloud(data.groups, size);
      case 'distribution-list': return ch.distList(data.groups, size, pick);
      case 'map': return ch.worldMap(data.groups, size);
      default: return ch.empty(`Type inconnu : ${w.type}`);
    }
  }

  OD.widgets = { TYPES, TYPE, INTERVALS, ATTRIBUTES, blank, migrate, compute, render, markdown, applyPeriod, defaultDateField, timeField };
})(typeof window !== 'undefined' ? window : globalThis);
