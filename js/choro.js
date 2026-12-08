/*
 * OpenDashboard — couleurs de la carte choroplèthe : palettes (thème, séquentielles,
 * divergentes, personnalisée), inversion, et méthodes de répartition des valeurs en classes
 * (dégradé continu, intervalles égaux, quantiles, seuils naturels de Jenks, logarithmique,
 * seuils personnalisés). Module pur : testé sous Node, utilisé par charts.js et dash.js.
 *
 * Réglage du widget (params.mapColors, tout est facultatif) :
 *   { palette: 'theme' | 'blues' | … | 'custom', custom: ['#hex', '#hex'(, '#hex')],
 *     reverse: false, method: 'equal' | 'continuous' | 'quantile' | 'jenks' | 'log' | 'manual',
 *     classes: 6, breaks: [5, 10, 20] }
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});

  // Palettes ColorBrewer (séquentielles et divergentes) et matplotlib (viridis…), de la plus
  // faible à la plus forte valeur.
  const PALETTES = {
    theme: { label: 'Bleus du thème (clair / sombre)', kind: 'seq', stops: null },
    blues: { label: 'Bleus', kind: 'seq', stops: ['#f7fbff', '#deebf7', '#c6dbef', '#9ecae1', '#6baed6', '#4292c6', '#2171b5', '#08519c', '#08306b'] },
    greens: { label: 'Verts', kind: 'seq', stops: ['#f7fcf5', '#e5f5e0', '#c7e9c0', '#a1d99b', '#74c476', '#41ab5d', '#238b45', '#006d2c', '#00441b'] },
    reds: { label: 'Rouges', kind: 'seq', stops: ['#fff5f0', '#fee0d2', '#fcbba1', '#fc9272', '#fb6a4a', '#ef3b2c', '#cb181d', '#a50f15', '#67000d'] },
    oranges: { label: 'Oranges', kind: 'seq', stops: ['#fff5eb', '#fee6ce', '#fdd0a2', '#fdae6b', '#fd8d3c', '#f16913', '#d94801', '#a63603', '#7f2704'] },
    purples: { label: 'Violets', kind: 'seq', stops: ['#fcfbfd', '#efedf5', '#dadaeb', '#bcbddc', '#9e9ac8', '#807dba', '#6a51a3', '#54278f', '#3f007d'] },
    greys: { label: 'Gris', kind: 'seq', stops: ['#ffffff', '#f0f0f0', '#d9d9d9', '#bdbdbd', '#969696', '#737373', '#525252', '#252525', '#000000'] },
    ylorrd: { label: 'Jaune → orange → rouge', kind: 'seq', stops: ['#ffffcc', '#ffeda0', '#fed976', '#feb24c', '#fd8d3c', '#fc4e2a', '#e31a1c', '#bd0026', '#800026'] },
    ylgnbu: { label: 'Jaune → vert → bleu', kind: 'seq', stops: ['#ffffd9', '#edf8b1', '#c7e9b4', '#7fcdbb', '#41b6c4', '#1d91c0', '#225ea8', '#253494', '#081d58'] },
    rdpu: { label: 'Rose → violet', kind: 'seq', stops: ['#fff7f3', '#fde0dd', '#fcc5c0', '#fa9fb5', '#f768a1', '#dd3497', '#ae017e', '#7a0177', '#49006a'] },
    viridis: { label: 'Viridis', kind: 'seq', full: true, stops: ['#440154', '#482878', '#3e4989', '#31688e', '#26828e', '#1f9e89', '#35b779', '#6ece58', '#b5de2b', '#fde725'] },
    magma: { label: 'Magma', kind: 'seq', full: true, stops: ['#000004', '#1c1044', '#4f127b', '#812581', '#b5367a', '#e55964', '#fb8761', '#fec287', '#fcfdbf'] },
    inferno: { label: 'Inferno', kind: 'seq', full: true, stops: ['#000004', '#1f0c48', '#550f6d', '#88226a', '#ba3655', '#e35933', '#f98e09', '#f9cb35', '#fcffa4'] },
    plasma: { label: 'Plasma', kind: 'seq', full: true, stops: ['#0d0887', '#4b03a1', '#7d03a8', '#a82296', '#cb4679', '#e56b5d', '#f89441', '#fdc328', '#f0f921'] },
    cividis: { label: 'Cividis (daltonisme)', kind: 'seq', full: true, stops: ['#00224e', '#123570', '#3b496c', '#575d6d', '#707173', '#8a8779', '#a69d75', '#c4b56c', '#e4cf5b', '#fee838'] },
    rdylbu: { label: 'Rouge → jaune → bleu', kind: 'div', stops: ['#a50026', '#d73027', '#f46d43', '#fdae61', '#fee090', '#ffffbf', '#e0f3f8', '#abd9e9', '#74add1', '#4575b4', '#313695'] },
    rdbu: { label: 'Rouge → blanc → bleu', kind: 'div', stops: ['#67001f', '#b2182b', '#d6604d', '#f4a582', '#fddbc7', '#f7f7f7', '#d1e5f0', '#92c5de', '#4393c3', '#2166ac', '#053061'] },
    spectral: { label: 'Spectral', kind: 'div', stops: ['#9e0142', '#d53e4f', '#f46d43', '#fdae61', '#fee08b', '#ffffbf', '#e6f598', '#abdda4', '#66c2a5', '#3288bd', '#5e4fa2'] },
    piyg: { label: 'Rose → vert', kind: 'div', stops: ['#8e0152', '#c51b7d', '#de77ae', '#f1b6da', '#fde0ef', '#f7f7f7', '#e6f5d0', '#b8e186', '#7fbc41', '#4d9221', '#276419'] },
    custom: { label: 'Personnalisée…', kind: 'custom', stops: null },
  };

  const METHODS = {
    equal: { label: 'Intervalles égaux', help: 'Classes de même largeur entre le minimum et le maximum.' },
    quantile: { label: 'Quantiles (quartiles, quintiles, déciles…)', help: 'Autant de pays dans chaque classe : utile quand quelques pays écrasent les autres.' },
    jenks: { label: 'Seuils naturels (Jenks)', help: 'Coupe là où les valeurs se séparent le plus : groupes homogènes.' },
    log: { label: 'Logarithmique', help: 'Classes égales sur une échelle logarithmique (1, 10, 100…) : grands écarts de valeurs.' },
    continuous: { label: 'Dégradé continu', help: 'Chaque pays reçoit sa propre nuance, proportionnelle à sa valeur.' },
    manual: { label: 'Seuils personnalisés', help: 'Vous fixez les seuils, ex. « 5, 10, 20 » → ≤ 5, 6–10, 11–20, > 20.' },
  };
  const QUANTILE_NAMES = { 2: 'médiane', 3: 'terciles', 4: 'quartiles', 5: 'quintiles', 6: 'sextiles', 10: 'déciles' };

  const DEFAULT = { palette: 'theme', method: 'equal', classes: 6, reverse: false };
  const THEME_FALLBACK = ['#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd', '#1757ac', '#0e3d7e'];

  const hex = (c) => {
    const m = String(c || '').trim().match(/^#?([0-9a-f]{3}|[0-9a-f]{6})$/i);
    if (!m) return null;
    const s = m[1].length === 3 ? m[1].split('').map((x) => x + x).join('') : m[1];
    return [0, 2, 4].map((i) => parseInt(s.slice(i, i + 2), 16));
  };
  const toHex = (rgb) => `#${rgb.map((v) => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, '0')).join('')}`;

  /** Couleurs de la palette (du plus faible au plus fort), inversion comprise. themeStops : couleurs lues dans le CSS. */
  function stopsOf(spec = {}, themeStops = null) {
    const P = PALETTES[spec.palette] || PALETTES.theme;
    let stops;
    if (spec.palette === 'custom') stops = (spec.custom || []).filter((c) => hex(c));
    else if (!P.stops) stops = themeStops && themeStops.length ? themeStops : THEME_FALLBACK;
    else stops = P.stops;
    if (stops.length < 2) stops = THEME_FALLBACK;
    // Séquentielles ColorBrewer : la première teinte est presque blanche, on la saute
    // pour que la plus petite classe se distingue du fond de carte.
    if (P.kind === 'seq' && !P.full && P.stops) stops = stops.slice(1);
    return spec.reverse ? stops.slice().reverse() : stops.slice();
  }

  /** Couleur à la position t ∈ [0, 1] (interpolation linéaire entre les couleurs de la palette). */
  function sample(stops, t) {
    const x = Math.max(0, Math.min(1, Number.isFinite(t) ? t : 0)) * (stops.length - 1);
    const i = Math.min(stops.length - 2, Math.floor(x));
    const a = hex(stops[i]), b = hex(stops[i + 1]);
    if (!a || !b) return stops[Math.round(x)] || stops[0];
    const f = x - i;
    return toHex(a.map((v, k) => v + (b[k] - v) * f));
  }

  const clampN = (n) => Math.max(2, Math.min(10, Math.round(Number(n) || DEFAULT.classes)));

  /** Seuils naturels de Jenks (programmation dynamique, minimise la variance intra-classe). */
  function jenks(sorted, k) {
    const n = sorted.length;
    if (n <= k) return [...new Set(sorted)];
    const lower = Array.from({ length: n + 1 }, () => new Array(k + 1).fill(0));
    const varc = Array.from({ length: n + 1 }, () => new Array(k + 1).fill(Infinity));
    for (let j = 1; j <= k; j++) { lower[1][j] = 1; varc[1][j] = 0; }
    for (let l = 2; l <= n; l++) {
      let s1 = 0, s2 = 0, w = 0, v = 0;
      for (let m = 1; m <= l; m++) {
        const i3 = l - m + 1;
        const val = sorted[i3 - 1];
        s2 += val * val; s1 += val; w += 1;
        v = s2 - (s1 * s1) / w;
        const i4 = i3 - 1;
        if (i4 !== 0) {
          for (let j = 2; j <= k; j++) {
            if (varc[l][j] >= v + varc[i4][j - 1]) { lower[l][j] = i3; varc[l][j] = v + varc[i4][j - 1]; }
          }
        }
      }
      lower[l][1] = 1; varc[l][1] = v;
    }
    const breaks = new Array(k);
    breaks[k - 1] = sorted[n - 1];
    let kk = n;
    for (let j = k; j >= 2; j--) { const id = lower[kk][j] - 2; breaks[j - 2] = sorted[id]; kk = lower[kk][j] - 1; }
    return [...new Set(breaks)];
  }

  /**
   * Seuils (bornes supérieures incluses, la dernière = maximum) pour les valeurs données.
   * Retourne [] pour le dégradé continu.
   */
  function breaksOf(values, spec = {}) {
    const vals = values.filter((v) => Number.isFinite(v)).sort((a, b) => a - b);
    if (!vals.length) return [];
    const method = METHODS[spec.method] ? spec.method : DEFAULT.method;
    const n = clampN(spec.classes);
    const min = vals[0], max = vals[vals.length - 1];
    if (method === 'continuous') return [];
    if (min === max) return [max];
    let b;
    if (method === 'manual') {
      b = (spec.breaks || []).map(Number).filter((x) => Number.isFinite(x) && x < max).sort((x, y) => x - y);
      b.push(max);
    } else if (method === 'quantile') {
      b = [];
      for (let i = 1; i <= n; i++) b.push(vals[Math.min(vals.length - 1, Math.ceil((i / n) * vals.length) - 1)]);
    } else if (method === 'jenks') {
      b = jenks(vals, n);
    } else if (method === 'log') {
      const lo = Math.log10(Math.max(min, 1e-9) || 1), hi = Math.log10(max);
      b = [];
      for (let i = 1; i <= n; i++) b.push(i === n ? max : 10 ** (lo + ((hi - lo) * i) / n));
    } else {
      b = [];
      for (let i = 1; i <= n; i++) b.push(i === n ? max : min + ((max - min) * i) / n);
    }
    return [...new Set(b)].sort((x, y) => x - y);
  }

  /**
   * Échelle de couleurs pour un jeu de valeurs : color(v), et les classes pour la légende
   * ({ from, to, color, count }). Avec le dégradé continu, classes = [] et gradient = couleurs.
   */
  function scale(values, spec = {}, { themeStops = null } = {}) {
    const s = { ...DEFAULT, ...spec };
    const stops = stopsOf(s, themeStops);
    const vals = values.filter((v) => Number.isFinite(v));
    const min = vals.length ? Math.min(...vals) : 0, max = vals.length ? Math.max(...vals) : 1;
    if (s.method === 'continuous') {
      const t = (v) => (max === min ? 1 : (v - min) / (max - min));
      return { color: (v) => sample(stops, t(v)), classes: [], gradient: stops, min, max, continuous: true };
    }
    const b = breaksOf(vals, s);
    const k = b.length;
    const colorAt = (i) => sample(stops, k === 1 ? 1 : i / (k - 1));
    const classOf = (v) => { const i = b.findIndex((x) => v <= x); return i < 0 ? k - 1 : i; };
    const classes = b.map((to, i) => ({ from: i === 0 ? min : b[i - 1], to, color: colorAt(i), count: vals.filter((v) => classOf(v) === i).length, first: i === 0 }));
    return { color: (v) => colorAt(classOf(v)), classes, min, max, continuous: false };
  }

  /** Libellé lisible d'une classe : « 3 – 5 », « ≤ 5 », en tenant compte des valeurs entières. */
  function classLabel(c, fmt = (x) => String(x)) {
    const r = (x) => (Number.isInteger(x) ? x : Math.round(x * 10) / 10);
    if (c.first) return c.from === c.to ? fmt(r(c.to)) : `${fmt(r(c.from))} – ${fmt(r(c.to))}`;
    const lo = Number.isInteger(c.from) && Number.isInteger(c.to) ? c.from + 1 : c.from;
    return lo >= c.to ? fmt(r(c.to)) : `${Number.isInteger(c.from) ? fmt(r(lo)) : `> ${fmt(r(c.from))}`} – ${fmt(r(c.to))}`;
  }

  OD.choro = { PALETTES, METHODS, QUANTILE_NAMES, DEFAULT, stopsOf, sample, breaksOf, scale, classLabel, jenks };
})(typeof window !== 'undefined' ? window : globalThis);
