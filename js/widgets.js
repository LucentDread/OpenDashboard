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
  // Attributs du widget « Attribut » ; seuls ceux du type de la requête sont proposés (OD.fields.applies).
  const ATTRIBUTES = Object.fromEntries(['name', 'aliases', 'description', 'entity_type', 'created', 'published', 'created_at', 'confidence',
    'createdBy', 'objectLabel', 'objectMarking', 'status', 'first_seen', 'last_seen',
    'report_types', 'context', 'note_types', 'likelihood', 'severity', 'priority', 'response_types',
    'primary_motivation', 'secondary_motivations', 'resource_level', 'threat_actor_types', 'sophistication', 'roles',
    'gender', 'marital_status', 'eye_color', 'hair_color',
    'malware_types', 'is_family', 'architecture_execution_envs', 'implementation_languages', 'capabilities', 'tool_types', 'tool_version',
    'killChainPhases', 'x_mitre_id', 'x_mitre_platforms',
    'x_opencti_cvss_base_score', 'x_opencti_cvss_base_severity', 'x_opencti_cvss_v4_base_severity', 'x_opencti_cisa_kev', 'x_opencti_cwe',
    'pattern_type', 'indicator_types', 'x_opencti_main_observable_type', 'x_opencti_detection',
    'infrastructure_types', 'incident_type', 'source', 'channel_types', 'narrative_types', 'event_types',
    'x_opencti_organization_type', 'x_opencti_reliability',
    'observable_value', 'x_opencti_score', 'vendor', 'version', 'x_opencti_product', 'cpe', 'languages', 'mime_type', 'rir', 'account_type',
    'issuer', 'is_self_signed', 'signature_algorithm'].map((k) => [k, L(k)]));
  /** Attributs proposés pour ces types (ceux déjà choisis restent, même hors du type). */
  const attributesFor = (types, keep = []) => Object.entries(ATTRIBUTES).filter(([k]) => keep.includes(k) || OD.fields.applies(k, types));

  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const CONTAINERS = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task', 'Container'];
  // Relations : date de création dans la plate-forme, comme les widgets « relations » d'OpenCTI
  function defaultDateField(q) {
    if (OD.rel.isQuery(q)) return 'created_at';
    return asList(q && q.type).some((t) => CONTAINERS.includes(t)) ? 'published' : 'created';
  }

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
  // Dimensions liées autres que les relations : conteneurs qui citent le résultat, entités qu'il contient,
  // entités au bout des relations qu'il cite (containedRel : « pays ciblés dans les rapports »).
  const LINK_VIAS = ['container', 'contained', 'containedRel'];
  const isLinked = (attr) => attr === 'related' || LINK_VIAS.includes(attr);

  /**
   * Mesure du widget : p.measure = { kind: 'links', via, relationship, direction, targetType }
   * → chaque résultat pèse son nombre de liens (relations, conteneurs ou contenu) ; sinon 1.
   */
  const countsLinks = (p) => !!(p.measure && p.measure.kind === 'links');
  async function weightsFor(engine, items, p) {
    if (!countsLinks(p)) return null;
    const m = p.measure;
    return engine.linkCounts(items.map((n) => n.id), {
      via: m.via || 'related', relationship: asList(m.relationship), direction: m.direction || 'out', end: m.end || 'to', targetTypes: m.targetType ? [m.targetType] : [],
    });
  }
  const total = (items, wts) => (wts ? items.reduce((n, x) => n + (wts.get(x.id) || 0), 0) : items.length);

  /** La mesure porte-t-elle sur le même lien que la dimension de répartition ? (alors on compte les liens eux-mêmes) */
  function sameLink(p, attr, w = {}) {
    const m = p.measure;
    if (!countsLinks(p) || (m.via || 'related') !== attr) return false;
    // Carte : l'entité liée est toujours un pays
    const lt = w.type === 'map' ? 'Country' : attr === 'related' ? p.related?.targetType : p.linked?.targetType;
    if (w.type === 'map' && (m.targetType || 'Country') !== 'Country') return false;
    if (w.type === 'map') return attr === 'related'
      ? (m.direction || 'out') === (p.related?.direction || 'out') && asList(m.relationship).join() === asList(p.related?.relationship).join()
      : attr !== 'containedRel' || ((m.end || 'to') === (p.linked?.end || 'to') && asList(m.relationship).join() === asList(p.linked?.relationship).join());
    if ((m.targetType || '') !== (lt || '')) return false;
    if (attr === 'containedRel') return (m.end || 'to') === (p.linked?.end || 'to') && asList(m.relationship).join() === asList(p.linked?.relationship).join();
    if (attr !== 'related') return true;
    return (m.direction || 'out') === (p.related?.direction || 'out') && asList(m.relationship).join() === asList(p.related?.relationship).join();
  }

  /**
   * Valeurs affichées d'une répartition :
   *   p.valueFilter = { match: 'eq'|'starts_with'|'contains'|'ends_with', values: [...], negate, props: { color, type, level } }
   *   p.hideNone    : masque « (aucun) », « (n/a) »…
   *   p.maxValues   : n premières valeurs ; p.others : le reste regroupé dans « Autres »
   * Les critères props (couleur, type de marquage, niveau, type d'auteur) portent sur l'objet nommé
   * de la valeur (libellé, marquage, statut, auteur), lu dans l'instance ou dans les résultats.
   */
  const NONE_KEY = /^\((aucun|aucune|n\/a)\)$/;
  async function valueTester(engine, items, p, attr) {
    const f = p.valueFilter;
    const terms = f ? asList(f.names ?? f.values).map(String).filter((v) => v.trim()) : [];
    const props = (f && f.props) || {};
    const hasProps = Object.values(props).some((v) => (Array.isArray(v) ? v.length : v && v.value !== '' && v.value != null));
    if (!terms.length && !hasProps && !p.hideNone) return null;
    let propOk = null;
    if (hasProps && ['label', 'marking', 'status'].includes(attr)) {
      const N = OD.match.NAMED[attr];
      const objs = await engine.namedObjects(attr);
      const ok = new Set(objs.filter((n) => OD.match.matchProps(attr, n, props)).map((n) => n[N.field]));
      propOk = (k) => ok.has(k);
    } else if (hasProps && attr === 'author') {
      const ok = new Set(items.map((n) => n.createdBy).filter((a) => a && OD.match.matchProps('author', a, props)).map((a) => a.name));
      propOk = (k) => ok.has(k);
    } else if (hasProps) propOk = () => true;
    return (key) => {
      const k = String(key ?? '');
      if (p.hideNone && NONE_KEY.test(k)) return false;
      if (!terms.length && !propOk) return true;
      const hit = (!terms.length || terms.some((t) => OD.match.matchText(k, t, f.match || 'contains'))) && (!propOk || propOk(k));
      return f.negate ? !hit : hit;
    };
  }
  function topValues(groups, p) {
    const n = Number(p.maxValues) || 0;
    if (!n || groups.length <= n) return groups;
    const head = groups.slice(0, n);
    if (!p.others) return head;
    const rest = groups.slice(n).reduce((t, g) => t + g.count, 0);
    return rest ? [...head, { key: 'Autres', count: rest, others: true }] : head;
  }

  async function distribution(engine, items, p, w, wts = null) {
    return filterValues(engine, items, p, w, await distributionRaw(engine, items, p, w, wts));
  }

  /** « Valeurs affichées » : filtre sur les valeurs déjà comptées (aucune requête de comptage). */
  async function filterValues(engine, items, p, w, raw) {
    const attr0 = w.type === 'map' ? 'related' : p.attribute || 'entity_type';
    const keyAttr = isLinked(attr0) ? (p.linkedAttribute || 'entity') : attr0;
    const test = w.type === 'map' ? null : await valueTester(engine, items, p, keyAttr);
    if (!test) return raw;
    const out = raw.filter((g) => test(g.key));
    if (raw.truncated) out.truncated = raw.truncated;
    return out;
  }

  async function distributionRaw(engine, items, p, w, wts = null) {
    let attr = p.attribute || 'entity_type';
    // Carte : pays liés par une relation, contenus dans les résultats, ciblés par une relation qu'ils citent, ou eux-mêmes
    // Relations : pays à l'une ou l'autre extrémité (lus sur les relations, sans autre requête)
    if (w.type === 'map' && items.length && items.every((n) => n.relationship_type && (n.from || n.to))) {
      const by = new Map();
      for (const n of items) {
        const wt = wts && wts !== 'pairs' ? wts.get(n.id) || 0 : 1;
        for (const e of new Map([n.from, n.to].filter((x) => x && x.entity_type === 'Country').map((x) => [x.id, x])).values()) {
          if (!by.has(e.id)) by.set(e.id, { key: e.representative?.main || e.id, id: e.id, entity: { ...e, name: e.representative?.main }, count: 0 });
          by.get(e.id).count += wt;
        }
      }
      return [...by.values()].filter((x) => x.count > 0).sort((a, b) => b.count - a.count);
    }
    if (w.type === 'map' && !['related', 'self', 'contained', 'containedRel'].includes(attr)) attr = 'related';
    if (wts && sameLink(p, attr, w)) wts = 'pairs';
    if (attr === 'self') return items.map((n) => ({ key: n.name || n.representative?.main, id: n.id, entity: n, count: wts ? wts.get(n.id) || 0 : 1 })).filter((x) => x.count > 0);
    if (attr === 'related') {
      const r = p.related || {};
      const targetType = w.type === 'map' ? 'Country' : r.targetType;
      return engine.linkedDistribution(items.map((n) => n.id), {
        via: 'related', relationship: asList(r.relationship), direction: r.direction || 'out', targetTypes: targetType ? [targetType] : [],
        attribute: w.type === 'map' ? 'entity' : p.linkedAttribute || 'entity', weights: wts,
      });
    }
    if (LINK_VIAS.includes(attr)) {
      const l = p.linked || {};
      const targetTypes = w.type === 'map' ? ['Country'] : asList(l.targetType).filter(Boolean);
      return engine.linkedDistribution(items.map((n) => n.id), {
        via: attr, targetTypes, relationship: asList(l.relationship), end: l.end || 'to',
        attribute: w.type === 'map' ? 'entity' : p.linkedAttribute || 'entity', weights: wts,
      });
    }
    return OD.agg.groupBy(items, attr, wts ? (n) => wts.get(n.id) || 0 : null);
  }

  /** Champ de date filtré : celui de la temporalité, ou la date du widget (« auto »). */
  function timeField(w, t) {
    const p = w.params || {};
    if (t && t.field && t.field !== 'auto') return t.field;
    return p.dateField || defaultDateField(w.dataSelection && w.dataSelection[0] && w.dataSelection[0].query);
  }

  /** Mise en forme d'une répartition à partir des comptes bruts : filtre, n premières, « Autres ». */
  async function shapeDistribution(engine, w, dist) {
    const p = w.params || {};
    const sels = w.dataSelection || [];
    const groups = await Promise.all(dist.raws.map((raw, i) => filterValues(engine, dist.items[i], p, w, raw)));
    const wts = dist.wts;
    let data;
      if (w.type === 'horizontal-bar') {
        const order = new Map();
        groups.forEach((g) => g.forEach((x) => order.set(x.key, (order.get(x.key) || 0) + x.count)));
        const all = [...order.keys()].sort((a, b) => order.get(b) - order.get(a) || String(a).localeCompare(String(b)));
        const n = Number(p.maxValues) || 0;
        const keys = n && all.length > n ? all.slice(0, n) : all;
        const rest = keys.length < all.length && p.others;
        data = { keys: rest ? [...keys, 'Autres'] : keys, series: groups.map((g, i) => {
          const m = new Map(g.map((x) => [x.key, x.count]));
          const values = keys.map((k) => m.get(k) || 0);
          if (rest) values.push(all.slice(keys.length).reduce((t, k) => t + (m.get(k) || 0), 0));
          return { label: sels[i].label || `Série ${i + 1}`, values };
        }) };
      } else {
        data = { groups: w.type === 'map' ? groups[0] : topValues(groups[0], p), total: dist.total, links: !!wts[0] };
      }
    return data;
  }

  /** Données déjà calculées → nouvelle mise en forme (valeurs affichées), sans relancer les requêtes. */
  async function reshape(w, data, { engine }) {
    if (!data) return data;
    if (data._dist) return { ...data, ...(await shapeDistribution(engine, w, data._dist)) };
    // Séries temporelles : seuls les noms des séries peuvent avoir changé
    if (data.series) {
      const sels = w.dataSelection || [];
      return { ...data, series: data.series.map((x, i) => ({ ...x, label: sels[i]?.label || `Série ${i + 1}` })) };
    }
    return data;
  }

  /**
   * Paramètres sans effet sur les requêtes : seulement sur le dessin (DISPLAY_PARAMS),
   * ou sur la mise en forme des comptes déjà lus (SHAPE_PARAMS).
   */
  const DISPLAY_PARAMS = ['mapColors', 'stacked', 'legend', 'distributed', 'columns', 'attributes', 'text'];
  const SHAPE_PARAMS = ['valueFilter', 'hideNone', 'maxValues', 'others'];
  const omit = (o, keys) => Object.fromEntries(Object.entries(o || {}).filter(([k]) => !keys.includes(k)));
  /** Clés de cache : ce qui impose de relancer les requêtes, et ce qui impose une remise en forme. */
  function cacheKeys(w, extra = []) {
    const p = w.params || {};
    const sels = (w.dataSelection || []).map((x) => x.query);
    return {
      data: JSON.stringify([w.type, sels, omit(p, [...DISPLAY_PARAMS, ...SHAPE_PARAMS]), ...extra]),
      shape: JSON.stringify([(w.dataSelection || []).map((x) => x.label), SHAPE_PARAMS.map((k) => p[k])]),
    };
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
      const [wc, wp] = await Promise.all([weightsFor(engine, cur.items, p), prev ? weightsFor(engine, prev.items, p) : null]);
      if (wc) stats.requests += 1 + (wp ? 1 : 0);
      if (wc && cur.items.length && ![...wc.values()].some(Boolean)) { stats.warning = 'Compter : aucun lien trouvé pour ces résultats. Vérifiez le type de lien, la relation et le type de l’entité dans « Compter ».'; stats.warnLabel = 'aucun lien trouvé'; }
      data = { count: total(cur.items, wc), prev: prev ? total(prev.items, wp) : null, items: cur.items, links: !!wc, results: cur.items.length };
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
      const wts = countsLinks(p) ? await Promise.all(results.map((r) => weightsFor(engine, r.items, p))) : null;
      if (wts) stats.requests += wts.length;
      if (wts && results.some((r) => r.items.length) && wts.every((m) => ![...m.values()].some(Boolean))) { stats.warning = 'Compter : aucun lien trouvé pour ces résultats. Vérifiez le type de lien, la relation et le type de l’entité dans « Compter ».'; stats.warnLabel = 'aucun lien trouvé'; }
      const ts = OD.agg.timeSeries(results.map((r) => r.items), field, p.interval || 'month', field === tField ? range : null,
        wts ? wts.map((m) => (n) => m.get(n.id) || 0) : null);
      data = { keys: ts.keys, series: ts.values.map((values, i) => ({ label: sels[i].label || `Série ${i + 1}`, values })) };
    } else if (T.cat === 'distribution') {
      const results = await Promise.all(sels.map((s) => run(s.query)));
      const wts = countsLinks(p) ? await Promise.all(results.map((r) => weightsFor(engine, r.items, p))) : results.map(() => null);
      if (countsLinks(p)) stats.requests += wts.length;
      const raws = await Promise.all(results.map((r, i) => distributionRaw(engine, r.items, p, w, wts[i])));
      stats.requests += isLinked(p.attribute) || w.type === 'map' ? 1 : 0;
      const cut = raws.reduce((n, g) => n + (g.truncated || 0), 0);
      if (cut) stats.warning = `${cut} entité(s) citée(s) dans plus de conteneurs que la limite lue (${engine.options.objectsPerContainer}) : comptes partiels`;
      if (countsLinks(p) && results.some((r) => r.items.length) && wts.every((m) => !m || ![...m.values()].some(Boolean))) {
        { stats.warning = 'Compter : aucun lien trouvé pour ces résultats. Vérifiez le type de lien, la relation et le type de l’entité dans « Compter ».'; stats.warnLabel = 'aucun lien trouvé'; }
      }
      // Comptes bruts gardés à part : changer les « valeurs affichées » les remet en forme sans requête.
      const dist = { items: results.map((r) => r.items), raws, wts, total: total(results[0].items, wts[0]) };
      data = { ...(await shapeDistribution(engine, w, dist)), _dist: dist };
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
    if (key === 'createdBy') return n.createdBy?.name || '—';
    if (key === 'objectLabel') return (n.objectLabel || []).map((l) => l.value).join(', ') || '—';
    if (key === 'objectMarking') return (n.objectMarking || []).map((m) => m.definition).join(', ') || '—';
    if (key === 'status') return n.status?.template?.name || '—';
    const v = OD.fields.value(n, key);
    if (v === null || v === undefined || (Array.isArray(v) && !v.length) || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'Oui' : 'Non';
    if (/^(created|published|created_at|first_seen|last_seen|modified|updated_at)$/.test(key)) return app.fmtDate(v);
    return Array.isArray(v) ? v.join(', ') : String(v);
  }

  function render(w, data, size, ctx) {
    const { app, onEntity } = ctx;
    const { h } = app;
    const p = w.params || {};
    const ch = C();
    const name = (n) => n.name || n.representative?.main || n.id;
    const pick = (g) => { if (g.id && onEntity) onEntity(g.relationship_type ? g : g.id); };
    switch (w.type) {
      case 'text': return h('div', { class: 'md' }, (() => { const d = document.createElement('div'); d.innerHTML = markdown(p.text); return [...d.childNodes]; })());
      case 'number': {
        const t = asList(w.dataSelection[0].query.type)[0];
        const delta = data.prev === null || data.prev === undefined ? null : data.count - data.prev;
        return h('div', { class: 'num' },
          h('div', { class: 'big' }, fmt(data.count)),
          h('div', { class: 'big-sub' }, data.links ? `lien${data.count > 1 ? 's' : ''} (${fmt(data.results)} ${app.noun(t, data.results)})` : app.noun(t, data.count)),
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
      case 'map': return ch.worldMap(data.groups, size, { colors: p.mapColors });
      default: return ch.empty(`Type inconnu : ${w.type}`);
    }
  }

  OD.widgets = { TYPES, TYPE, INTERVALS, ATTRIBUTES, attributesFor, DISPLAY_PARAMS, SHAPE_PARAMS, blank, migrate, compute, reshape, cacheKeys, render, markdown, applyPeriod, defaultDateField, timeField };
})(typeof window !== 'undefined' ? window : globalThis);
