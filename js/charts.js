/*
 * OpenDashboard — graphiques SVG/HTML sans dépendance (air-gap).
 * Chaque fonction reçoit des données déjà agrégées et une taille { w, h } en
 * pixels, et renvoie un nœud DOM. Les couleurs viennent des variables CSS
 * --s1…--s8 (palette catégorielle validée) et --q100…--q700 (rampe séquentielle).
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  const NS = 'http://www.w3.org/2000/svg';
  const MAX_SERIES = 8;
  const SEQ = ['--q100', '--q200', '--q300', '--q400', '--q500', '--q600', '--q700'];
  const color = (i) => (i < MAX_SERIES ? `var(--s${i + 1})` : 'var(--s-other)');
  const fmt = (v) => Number(v).toLocaleString('fr-FR');
  const pct = (v, t) => (t ? `${Math.round((v / t) * 100)} %` : '');
  const esc = (s) => String(s).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));

  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else if (k === 'style') e.setAttribute('style', v);
      else e.setAttribute(k, v);
    });
    kids.flat().forEach((c) => c !== null && c !== undefined && c !== false && e.append(c.nodeType ? c : String(c)));
    return e;
  }
  function svg(w, h, label) {
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', `0 0 ${w} ${h}`);
    s.setAttribute('width', w);
    s.setAttribute('height', h);
    s.setAttribute('role', 'img');
    if (label) s.setAttribute('aria-label', label);
    s.add = (tag, attrs, text, parent) => {
      const e = document.createElementNS(NS, tag);
      Object.entries(attrs).forEach(([k, v]) => v !== null && v !== undefined && e.setAttribute(k, v));
      if (text !== undefined) e.textContent = text;
      (parent || s).append(e);
      return e;
    };
    return s;
  }

  // ---------------------------------------------------------------------------
  // Infobulle partagée (souris et toucher)
  // ---------------------------------------------------------------------------
  let tip;
  function bindTip(node, html) {
    const show = (e) => {
      if (!tip) { tip = el('div', { class: 'tip', role: 'tooltip' }); document.body.append(tip); }
      tip.innerHTML = html(e);
      tip.hidden = false;
      const x = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8);
      tip.style.left = `${Math.max(8, x)}px`;
      const y = e.clientY - tip.offsetHeight - 12;
      tip.style.top = `${y < 8 ? e.clientY + 16 : y}px`;
    };
    node.addEventListener('pointermove', show);
    node.addEventListener('pointerdown', show);
    node.addEventListener('pointerleave', hideTip);
  }
  function hideTip() { if (tip) tip.hidden = true; }
  if (typeof document !== 'undefined') document.addEventListener('scroll', hideTip, { passive: true, capture: true });

  // Légende (toujours présente dès 2 séries)
  function legend(items) {
    return el('div', { class: 'lg' }, items.map((it, i) => el('span', {},
      el('i', { style: `background:${it.color || color(i)}` }), it.label, it.value !== undefined ? el('b', {}, fmt(it.value)) : null)));
  }

  // Limite à 7 catégories + « Autres » (jamais de 9e teinte générée)
  function fold(groups, max = MAX_SERIES) {
    if (groups.length <= max) return groups.slice();
    const top = groups.slice(0, max - 1);
    const rest = groups.slice(max - 1);
    top.push({ key: `Autres (${rest.length})`, count: rest.reduce((s, g) => s + g.count, 0), other: true });
    return top;
  }

  function niceMax(v) {
    if (v <= 4) return Math.max(1, v);
    const p = 10 ** Math.floor(Math.log10(v));
    const n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
  }
  const ticksFor = (max) => (max <= 4 ? Array.from({ length: max + 1 }, (_, i) => i) : [0, max / 4, max / 2, (3 * max) / 4, max].filter((t) => Number.isInteger(t)));

  const MONTHS = ['janv.', 'févr.', 'mars', 'avr.', 'mai', 'juin', 'juil.', 'août', 'sept.', 'oct.', 'nov.', 'déc.'];
  function periodLabel(k, long) {
    if (/^\d{4}$/.test(k)) return k;
    if (/^\d{4}-T\d$/.test(k)) return `T${k.slice(-1)} ${long ? k.slice(0, 4) : k.slice(2, 4)}`;
    if (/^\d{4}-\d{2}$/.test(k)) { const [y, m] = k.split('-'); return `${MONTHS[Number(m) - 1]} ${long ? y : y.slice(2)}`; }
    const [y, m, d] = k.split('-');
    return `${Number(d)} ${MONTHS[Number(m) - 1]}${long ? ` ${y}` : ''}`;
  }

  const empty = (msg = 'Aucune donnée.') => el('div', { class: 'empty' }, msg);

  // ---------------------------------------------------------------------------
  // Répartitions
  // ---------------------------------------------------------------------------
  function donut(groups, { w, h }) {
    if (!groups.length) return empty();
    const data = fold(groups);
    const total = data.reduce((s, g) => s + g.count, 0);
    const split = w >= 300;
    const side = Math.max(90, Math.min(split ? w * 0.5 : w, split ? h : h - 80, 280));
    const s = svg(side, side, 'Répartition en anneau');
    const R = side / 2 - 2, r = R * 0.62, cx = side / 2, cy = side / 2;
    let a0 = -Math.PI / 2;
    data.forEach((g, i) => {
      const a1 = a0 + (g.count / total) * Math.PI * 2;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      const p = (a, rr) => `${cx + rr * Math.cos(a)},${cy + rr * Math.sin(a)}`;
      const d = data.length === 1
        ? `M${cx - R},${cy} A${R},${R} 0 1 1 ${cx + R},${cy} A${R},${R} 0 1 1 ${cx - R},${cy} M${cx - r},${cy} A${r},${r} 0 1 0 ${cx + r},${cy} A${r},${r} 0 1 0 ${cx - r},${cy}Z`
        : `M${p(a0, R)} A${R},${R} 0 ${large} 1 ${p(a1, R)} L${p(a1, r)} A${r},${r} 0 ${large} 0 ${p(a0, r)}Z`;
      const seg = s.add('path', { d, class: 'mk', style: `fill:${g.other ? 'var(--s-other)' : color(i)}`, 'fill-rule': 'evenodd' });
      bindTip(seg, () => `<b>${esc(g.key)}</b> : ${fmt(g.count)} (${pct(g.count, total)})`);
      a0 = a1;
    });
    s.add('text', { x: cx, y: cy - 2, class: 'c-total', 'text-anchor': 'middle' }, fmt(total));
    s.add('text', { x: cx, y: cy + 16, class: 'c-sub', 'text-anchor': 'middle' }, 'au total');
    return el('div', { class: `c-split${split ? '' : ' stack'}`, style: `height:${h}px` }, s, legend(data.map((g, i) => ({ label: g.key, value: g.count, color: g.other ? 'var(--s-other)' : color(i) }))));
  }

  function polar(groups, { w, h }) {
    if (!groups.length) return empty();
    const data = fold(groups);
    const max = Math.max(...data.map((g) => g.count));
    const split = w >= 300;
    const side = Math.max(90, Math.min(split ? w * 0.5 : w, split ? h : h - 80, 280));
    const s = svg(side, side, 'Aire polaire');
    const R = side / 2 - 4, cx = side / 2, cy = side / 2;
    [0.25, 0.5, 0.75, 1].forEach((f) => s.add('circle', { cx, cy, r: R * Math.sqrt(f), class: 'grid-c' }));
    const step = (Math.PI * 2) / data.length;
    data.forEach((g, i) => {
      const a0 = -Math.PI / 2 + i * step, a1 = a0 + step;
      const rr = R * Math.sqrt(g.count / max); // aire proportionnelle à la valeur
      const p = (a) => `${cx + rr * Math.cos(a)},${cy + rr * Math.sin(a)}`;
      const seg = s.add('path', { d: data.length === 1 ? `M${cx - rr},${cy} A${rr},${rr} 0 1 1 ${cx + rr},${cy} A${rr},${rr} 0 1 1 ${cx - rr},${cy}Z` : `M${cx},${cy} L${p(a0)} A${rr},${rr} 0 ${step > Math.PI ? 1 : 0} 1 ${p(a1)}Z`, class: 'mk', style: `fill:${g.other ? 'var(--s-other)' : color(i)}` });
      bindTip(seg, () => `<b>${esc(g.key)}</b> : ${fmt(g.count)}`);
    });
    return el('div', { class: `c-split${split ? '' : ' stack'}`, style: `height:${h}px` }, s, legend(data.map((g, i) => ({ label: g.key, value: g.count, color: g.other ? 'var(--s-other)' : color(i) }))));
  }

  function radar(groups, { w, h }) {
    const data = groups.slice(0, 10);
    if (data.length < 3) return data.length ? hbars({ keys: data.map((g) => g.key), series: [{ label: '', values: data.map((g) => g.count) }] }, { w, h }) : empty();
    const max = niceMax(Math.max(...data.map((g) => g.count)));
    const side = Math.max(160, Math.min(w, h, 360));
    const s = svg(w, side, 'Radar');
    const cx = w / 2, cy = side / 2, R = Math.max(40, Math.min(side / 2 - 26, w / 2 - 92));
    const lblMax = Math.max(6, Math.floor((w / 2 - R - 14) / 6.4));
    const ang = (i) => -Math.PI / 2 + (i * Math.PI * 2) / data.length;
    const pt = (i, v) => [cx + R * (v / max) * Math.cos(ang(i)), cy + R * (v / max) * Math.sin(ang(i))];
    [0.25, 0.5, 0.75, 1].forEach((f) => s.add('polygon', { points: data.map((_, i) => pt(i, max * f).join(',')).join(' '), class: 'grid-p' }));
    data.forEach((g, i) => {
      const [x, y] = pt(i, max);
      s.add('line', { x1: cx, y1: cy, x2: x, y2: y, class: 'grid-l' });
      const [lx, ly] = pt(i, max * 1.12);
      const anchor = Math.abs(lx - cx) < 4 ? 'middle' : lx > cx ? 'start' : 'end';
      const t = s.add('text', { x: lx, y: ly + 4, class: 'axis-t', 'text-anchor': anchor }, g.key.length > lblMax ? `${g.key.slice(0, lblMax - 1)}…` : g.key);
      t.append(document.createElementNS(NS, 'title')); t.lastChild.textContent = g.key;
    });
    s.add('polygon', { points: data.map((g, i) => pt(i, g.count).join(',')).join(' '), class: 'radar-a' });
    data.forEach((g, i) => {
      const [x, y] = pt(i, g.count);
      s.add('circle', { cx: x, cy: y, r: 4, class: 'radar-d' });
      const hit = s.add('circle', { cx: x, cy: y, r: 14, class: 'hit' });
      bindTip(hit, () => `<b>${esc(g.key)}</b> : ${fmt(g.count)}`);
    });
    return el('div', { class: 'c-fill' }, s);
  }

  // Barres horizontales : une ou deux séries (OpenCTI : 2 sélections max)
  function hbars({ keys, series }, { w, h }) {
    if (!keys.length) return empty();
    const n = series.length;
    const maxRows = Math.max(3, Math.floor((h - (n > 1 ? 28 : 0)) / (n > 1 ? 34 : 26)));
    const rows = keys.slice(0, maxRows);
    const max = Math.max(1, ...series.flatMap((s) => s.values.slice(0, maxRows)));
    const wrap = el('div', { class: 'hb' });
    if (n > 1) wrap.append(legend(series.map((s, i) => ({ label: s.label, color: color(i) }))));
    rows.forEach((k, r) => {
      const row = el('div', { class: 'hb-row' },
        el('span', { class: 'lbl', title: k }, k),
        el('span', { class: 'hb-bars' }, series.map((s, i) => el('span', { class: 'hb-track' },
          el('span', { class: 'fill', style: `width:${(s.values[r] / max) * 100}%;background:${color(i)}` }),
          el('span', { class: 'v' }, fmt(s.values[r]))))));
      bindTip(row, () => `<b>${esc(k)}</b><br>${series.map((s) => `${s.label ? `${esc(s.label)} : ` : ''}${fmt(s.values[r])}`).join('<br>')}`);
      wrap.append(row);
    });
    if (keys.length > rows.length) wrap.append(el('div', { class: 'muted' }, `+ ${keys.length - rows.length} autre(s) — agrandissez le widget`));
    return wrap;
  }

  function distList(groups, { h }, onPick) {
    if (!groups.length) return empty();
    const total = groups.reduce((s, g) => s + g.count, 0);
    const max = groups[0].count;
    return el('ol', { class: 'dl', style: `max-height:${h}px` }, groups.map((g, i) => {
      const li = el('li', {}, el('span', { class: 'rk' }, i + 1), el('span', { class: 'nm', title: g.key }, g.key),
        el('span', { class: 'mini' }, el('span', { style: `width:${(g.count / max) * 100}%` })),
        el('span', { class: 'v' }, fmt(g.count)), el('span', { class: 'p' }, pct(g.count, total)));
      if (onPick && g.id) { li.classList.add('link'); li.addEventListener('click', () => onPick(g)); }
      return li;
    }));
  }

  // Treemap « squarified » (Bruls et al.)
  function treemap(groups, { w, h }, { distributed = true } = {}) {
    const data = groups.filter((g) => g.count > 0).slice(0, 40);
    if (!data.length) return empty();
    const total = data.reduce((s, g) => s + g.count, 0);
    const s = svg(w, h, 'Treemap');
    const rects = [];
    const scale = (w * h) / total;
    let items = data.map((g, i) => ({ g, i, a: g.count * scale }));
    let x = 0, y = 0, W = w, H = h;
    const worst = (row, side) => {
      const sum = row.reduce((t, r) => t + r.a, 0);
      const mx = Math.max(...row.map((r) => r.a)), mn = Math.min(...row.map((r) => r.a));
      return Math.max((side * side * mx) / (sum * sum), (sum * sum) / (side * side * mn));
    };
    while (items.length) {
      const side = Math.min(W, H);
      let row = [items[0]], k = 1;
      while (k < items.length && worst([...row, items[k]], side) <= worst(row, side)) { row.push(items[k]); k++; }
      items = items.slice(k);
      const sum = row.reduce((t, r) => t + r.a, 0);
      if (W >= H) { const cw = sum / H; let yy = y; row.forEach((r) => { const ch = r.a / cw; rects.push({ ...r, x, y: yy, w: cw, h: ch }); yy += ch; }); x += cw; W -= cw; }
      else { const ch = sum / W; let xx = x; row.forEach((r) => { const cw = r.a / ch; rects.push({ ...r, x: xx, y, w: cw, h: ch }); xx += cw; }); y += ch; H -= ch; }
    }
    const max = data[0].count;
    rects.forEach((r) => {
      const fill = distributed ? color(r.i) : `var(${SEQ[Math.min(SEQ.length - 1, 2 + Math.round((r.g.count / max) * 4))]})`;
      const g = s.add('g', {});
      s.add('rect', { x: r.x + 1, y: r.y + 1, width: Math.max(0, r.w - 2), height: Math.max(0, r.h - 2), rx: 3, style: `fill:${fill}`, class: 'mk' }, undefined, g);
      if (r.w > 54 && r.h > 30) {
        const dark = distributed ? r.i === 3 : false;
        const maxChars = Math.floor((r.w - 12) / 6.6);
        const label = r.g.key.length > maxChars ? `${r.g.key.slice(0, Math.max(1, maxChars - 1))}…` : r.g.key;
        s.add('text', { x: r.x + 7, y: r.y + 17, class: `tm-t${dark ? ' dk' : ''}` }, label, g);
        s.add('text', { x: r.x + 7, y: r.y + 31, class: `tm-v${dark ? ' dk' : ''}` }, fmt(r.g.count), g);
      }
      bindTip(g, () => `<b>${esc(r.g.key)}</b> : ${fmt(r.g.count)} (${pct(r.g.count, total)})`);
    });
    return el('div', { class: 'c-fill' }, s);
  }

  // Nuage de mots : taille ∝ racine de la valeur, encre de texte (pas de couleur par rang)
  function wordcloud(groups, { w, h }) {
    const data = groups.slice(0, 60);
    if (!data.length) return empty();
    const max = data[0].count, min = data[data.length - 1].count;
    const area = Math.min(1, (w * h) / 90000);
    const size = (v) => Math.round((12 + 26 * area) * (0.55 + 0.45 * (max === min ? 1 : Math.sqrt((v - min) / (max - min)))));
    // ordre mélangé déterministe, le plus gros au centre
    const order = data.map((g, i) => ({ g, i })).sort((a, b) => ((a.i * 7919) % 13) - ((b.i * 7919) % 13));
    const mid = order.findIndex((o) => o.i === 0);
    const [big] = order.splice(mid, 1);
    order.splice(Math.floor(order.length / 2), 0, big);
    const box = el('div', { class: 'wc' }, order.map(({ g, i }) => {
      const wd = el('span', { style: `font-size:${size(g.count)}px`, class: i < 3 ? 'top' : i < 10 ? 'mid' : '' }, g.key);
      bindTip(wd, () => `<b>${esc(g.key)}</b> : ${fmt(g.count)}`);
      return wd;
    }));
    box.style.height = `${h}px`;
    // Ajuste la taille au cadre une fois affiché : réduit tant que ça déborde.
    const fit = (n = 0) => {
      if (!box.isConnected) { if (n < 20) requestAnimationFrame(() => fit(n + 1)); return; }
      let f = 1;
      for (let i = 0; i < 12 && (box.scrollHeight > box.clientHeight + 1 || box.scrollWidth > box.clientWidth + 1); i++) {
        f *= 0.88;
        [...box.children].forEach((c, j) => { c.style.fontSize = `${Math.max(9, size(order[j].g.count) * f)}px`; });
      }
    };
    requestAnimationFrame(() => fit());
    return box;
  }

  // ---------------------------------------------------------------------------
  // Séries temporelles : { keys:[période], series:[{label, values}] }
  // ---------------------------------------------------------------------------
  function frame({ keys, series }, { w, h }, { stacked }) {
    const padL = 34, padR = 8, padT = 10, padB = 22;
    const totals = keys.map((_, i) => series.reduce((s, se) => s + se.values[i], 0));
    const peak = stacked ? Math.max(0, ...totals) : Math.max(0, ...series.flatMap((s) => s.values));
    const max = niceMax(peak || 1);
    const iw = Math.max(10, w - padL - padR), ih = Math.max(10, h - padT - padB);
    const y = (v) => padT + ih - (v / max) * ih;
    const s = svg(w, h);
    ticksFor(max).forEach((t) => {
      s.add('line', { class: t === 0 ? 'base-l' : 'grid-l', x1: padL, x2: w - padR, y1: y(t), y2: y(t) });
      s.add('text', { class: 'axis-t', x: padL - 6, y: y(t) + 3.5, 'text-anchor': 'end' }, fmt(t));
    });
    return { s, padL, padT, iw, ih, y, max, totals };
  }
  function xLabels(f, keys, bw, center) {
    const every = Math.max(1, Math.ceil(keys.length / Math.max(2, Math.floor(f.iw / 62))));
    keys.forEach((k, i) => {
      if (i % every) return;
      f.s.add('text', { class: 'axis-t', x: f.padL + i * bw + (center ? bw / 2 : 0), y: f.padT + f.ih + 16, 'text-anchor': 'middle' }, periodLabel(k));
    });
  }
  function seriesTip(keys, series, i) {
    const rows = series.map((se, j) => `<span class="tip-row"><i style="background:${color(j)}"></i>${se.label ? `${esc(se.label)} : ` : ''}<b>${fmt(se.values[i])}</b></span>`);
    return `<b>${periodLabel(keys[i], true)}</b>${rows.join('')}`;
  }

  function columns(data, size, { stacked = false, legend: showLegend = true } = {}) {
    const { keys, series } = data;
    if (!keys.length) return empty('Aucune date disponible.');
    const H = size.h - (series.length > 1 && showLegend ? 26 : 0);
    const f = frame(data, { w: size.w, h: H }, { stacked });
    const bw = f.iw / keys.length;
    const groupGap = Math.min(6, bw * 0.2);
    keys.forEach((k, i) => {
      const x0 = f.padL + i * bw + groupGap / 2;
      const inner = bw - groupGap;
      let acc = 0;
      series.forEach((se, j) => {
        const v = se.values[i];
        if (!v) return;
        let x, wd, top, bottom;
        if (stacked) { x = x0; wd = inner; bottom = f.y(acc); acc += v; top = f.y(acc); }
        else { wd = inner / series.length; x = x0 + j * wd; bottom = f.y(0); top = f.y(v); }
        const gap = series.length > 1 && !stacked ? Math.min(2, wd * 0.2) : 0;
        wd = Math.max(1, wd - gap);
        const hgt = Math.max(2, bottom - top - (stacked && acc !== v ? 2 : 0));
        const topY = bottom - hgt - (stacked && acc !== v ? 2 : 0);
        const isTop = !stacked || series.slice(j + 1).every((s2) => !s2.values[i]);
        const r = isTop ? Math.min(4, wd / 2, hgt) : 0;
        const b = stacked && acc !== v ? bottom - 2 : bottom;
        f.s.add('path', { class: 'mk', style: `fill:${color(j)}`, d: `M${x},${b} V${topY + r} Q${x},${topY} ${x + r},${topY} H${x + wd - r} Q${x + wd},${topY} ${x + wd},${topY + r} V${b} Z` });
      });
      const hit = f.s.add('rect', { class: 'hit', x: f.padL + i * bw, y: f.padT, width: bw, height: f.ih });
      bindTip(hit, () => seriesTip(keys, series, i));
    });
    xLabels(f, keys, bw, true);
    return el('div', { class: 'c-fill' }, series.length > 1 && showLegend ? legend(series.map((s) => ({ label: s.label }))) : null, f.s);
  }

  function lines(data, size, { area = false, stacked = false, legend: showLegend = true } = {}) {
    const { keys, series } = data;
    if (!keys.length) return empty('Aucune date disponible.');
    const H = size.h - (series.length > 1 && showLegend ? 26 : 0);
    const f = frame(data, { w: size.w, h: H }, { stacked: area && stacked });
    const step = keys.length > 1 ? f.iw / (keys.length - 1) : 0;
    const X = (i) => f.padL + (keys.length > 1 ? i * step : f.iw / 2);
    const base = keys.map(() => 0);
    const layers = series.map((se) => {
      const lo = base.slice();
      const hi = se.values.map((v, i) => (area && stacked ? (base[i] += v) : v));
      return { lo, hi };
    });
    // les aires d'abord (dessous), puis les lignes
    if (area) {
      layers.forEach((L, j) => {
        const top = L.hi.map((v, i) => `${X(i)},${f.y(v)}`);
        const bot = L.lo.map((v, i) => `${X(i)},${f.y(stacked ? v : 0)}`).reverse();
        f.s.add('polygon', { points: [...top, ...bot].join(' '), class: 'area', style: `fill:${color(j)}` });
      });
    }
    layers.forEach((L, j) => {
      f.s.add('polyline', { points: L.hi.map((v, i) => `${X(i)},${f.y(v)}`).join(' '), class: 'line', style: `stroke:${color(j)}` });
    });
    const cross = f.s.add('line', { class: 'cross', x1: 0, x2: 0, y1: f.padT, y2: f.padT + f.ih, visibility: 'hidden' });
    const dots = layers.map((L, j) => f.s.add('circle', { r: 4, class: 'dot-m', style: `fill:${color(j)}`, visibility: 'hidden' }));
    const hitW = keys.length > 1 ? step : f.iw;
    keys.forEach((k, i) => {
      const hit = f.s.add('rect', { class: 'hit', x: X(i) - hitW / 2, y: f.padT, width: hitW, height: f.ih });
      bindTip(hit, () => {
        cross.setAttribute('x1', X(i)); cross.setAttribute('x2', X(i)); cross.setAttribute('visibility', 'visible');
        dots.forEach((d, j) => { d.setAttribute('cx', X(i)); d.setAttribute('cy', f.y(layers[j].hi[i])); d.setAttribute('visibility', 'visible'); });
        return seriesTip(keys, series, i);
      });
      hit.addEventListener('pointerleave', () => { cross.setAttribute('visibility', 'hidden'); dots.forEach((d) => d.setAttribute('visibility', 'hidden')); });
    });
    const every = Math.max(1, Math.ceil(keys.length / Math.max(2, Math.floor(f.iw / 62))));
    keys.forEach((k, i) => { if (!(i % every)) f.s.add('text', { class: 'axis-t', x: X(i), y: f.padT + f.ih + 16, 'text-anchor': 'middle' }, periodLabel(k)); });
    return el('div', { class: 'c-fill' }, series.length > 1 && showLegend ? legend(series.map((s) => ({ label: s.label }))) : null, f.s);
  }

  // Carte de chaleur : une ligne par série, une colonne par période, rampe séquentielle
  function heatmap({ keys, series }, { w, h }) {
    if (!keys.length) return empty('Aucune date disponible.');
    const padL = Math.min(140, Math.max(60, Math.max(...series.map((s) => (s.label || 'Série').length)) * 6.6 + 10)), padT = 4, padB = 22;
    const rowH = Math.max(16, Math.min(44, (h - padT - padB - 24) / series.length));
    const H = padT + rowH * series.length + padB;
    const cw = (w - padL - 4) / keys.length;
    const s = svg(w, H, 'Carte de chaleur');
    const max = Math.max(1, ...series.flatMap((se) => se.values));
    series.forEach((se, j) => {
      s.add('text', { class: 'axis-t', x: padL - 8, y: padT + j * rowH + rowH / 2 + 4, 'text-anchor': 'end' }, se.label || 'Série');
      se.values.forEach((v, i) => {
        const step = v === 0 ? null : SEQ[Math.min(SEQ.length - 1, Math.ceil((v / max) * SEQ.length) - 1)];
        const cell = s.add('rect', { x: padL + i * cw + 1, y: padT + j * rowH + 1, width: Math.max(1, cw - 2), height: rowH - 2, rx: 2,
          class: 'cell', style: step ? `fill:var(${step})` : 'fill:var(--surface-2)' });
        bindTip(cell, () => `<b>${periodLabel(keys[i], true)}</b><br>${esc(se.label || 'Série')} : ${fmt(v)}`);
      });
    });
    const every = Math.max(1, Math.ceil(keys.length / Math.max(2, Math.floor((w - padL) / 62))));
    keys.forEach((k, i) => { if (!(i % every)) s.add('text', { class: 'axis-t', x: padL + i * cw + cw / 2, y: H - 6, 'text-anchor': 'middle' }, periodLabel(k)); });
    const scale = el('div', { class: 'seq-lg' }, el('span', {}, '0'), SEQ.map((v) => el('i', { style: `background:var(${v})` })), el('span', {}, fmt(max)));
    return el('div', { class: 'c-fill' }, s, scale);
  }

  // ---------------------------------------------------------------------------
  // Carte du monde (fond vectoriel embarqué, aucune tuile)
  // ---------------------------------------------------------------------------
  const normName = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim();
  function matchCountry(entity, name) {
    const W = OD.world;
    if (!W) return null;
    if (!W._idx) {
      W._idx = new Map();
      W.countries.forEach((c, i) => [c.a3, c.a2, normName(c.fr), normName(c.en)].filter(Boolean).forEach((k) => W._idx.has(k) || W._idx.set(k, i)));
    }
    const keys = [...((entity && entity.x_opencti_aliases) || []).map((a) => String(a).toUpperCase()), normName(name || entity?.name || entity?.representative?.main)];
    for (const k of keys) if (W._idx.has(k)) return W._idx.get(k);
    return null;
  }

  /** Couleurs de la palette « thème » lues dans le CSS (elles suivent le mode clair / sombre). */
  function themeStops() {
    try {
      const cs = getComputedStyle(document.documentElement);
      return SEQ.slice(1).map((v) => cs.getPropertyValue(v).trim()).filter(Boolean);
    } catch { return null; }
  }

  /** Légende de la carte : classes (pastille + bornes au survol) ou dégradé continu. */
  function choroLegend(sc) {
    if (sc.continuous) {
      return el('div', { class: 'seq-lg' }, el('span', {}, fmt(sc.min)),
        el('i', { class: 'grad', style: `background:linear-gradient(90deg, ${sc.gradient.join(', ')})` }), el('span', {}, fmt(sc.max)));
    }
    // Une pastille par classe, avec ses bornes (et le nombre de pays au survol)
    return el('div', { class: 'seq-lg cls' }, sc.classes.map((c) => {
      const item = el('span', { class: 'cl' }, el('i', { style: `background:${c.color}` }), OD.choro.classLabel(c, fmt));
      bindTip(item, () => `<b>${esc(OD.choro.classLabel(c, fmt))}</b><br>${c.count} pays`);
      return item;
    }));
  }

  function worldMap(groups, { w, h }, { colors = null } = {}) {
    const W = OD.world;
    if (!W) return empty('Fond de carte absent (vendor/world-110m.js).');
    const values = new Map();
    const unmatched = [];
    groups.forEach((g) => {
      const i = matchCountry(g.entity, g.key);
      if (i === null) unmatched.push(g.key); else values.set(i, (values.get(i) || 0) + g.count);
    });
    const sc = OD.choro.scale([...values.values()].filter((v) => v > 0), colors || {}, { themeStops: themeStops() });
    const s = svg(W.width, W.height, 'Carte du monde');
    s.setAttribute('width', '100%');
    s.setAttribute('height', '100%');
    s.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    const g = s.add('g', {});
    if (W.sphere) s.add('path', { d: W.sphere, class: 'sphere' }, undefined, g);
    W.countries.forEach((c, i) => {
      const v = values.get(i);
      const p = s.add('path', { d: c.d, class: v ? 'ctry on' : 'ctry', style: v ? `fill:${sc.color(v)}` : null }, undefined, g);
      bindTip(p, () => `<b>${esc(c.fr)}</b>${v ? ` : ${fmt(v)}` : ''}`);
    });
    // zoom / déplacement : molette, glisser, pincer, boutons
    let k = 1, tx = 0, ty = 0;
    const apply = () => {
      k = Math.max(1, Math.min(12, k));
      tx = Math.min(0, Math.max(W.width * (1 - k), tx));
      ty = Math.min(0, Math.max(W.height * (1 - k), ty));
      g.setAttribute('transform', `translate(${tx},${ty}) scale(${k})`);
      g.style.setProperty('--sw', String(0.6 / k));
    };
    const toLocal = (cx, cy) => { const r = s.getBoundingClientRect(); const f = Math.max(W.width / r.width, W.height / r.height); return [(cx - r.left) * f - (r.width * f - W.width) / 2, (cy - r.top) * f - (r.height * f - W.height) / 2]; };
    const zoomAt = (factor, px, py) => { const nk = Math.max(1, Math.min(12, k * factor)); tx = px - ((px - tx) * nk) / k; ty = py - ((py - ty) * nk) / k; k = nk; apply(); };
    s.addEventListener('wheel', (e) => { if (!e.ctrlKey && !e.metaKey && k === 1 && e.deltaY > 0) return; e.preventDefault(); const [x, y] = toLocal(e.clientX, e.clientY); zoomAt(e.deltaY < 0 ? 1.25 : 0.8, x, y); }, { passive: false });
    const pts = new Map(); let last = null;
    s.addEventListener('pointerdown', (e) => { pts.set(e.pointerId, [e.clientX, e.clientY]); last = null; });
    s.addEventListener('pointermove', (e) => {
      if (!pts.has(e.pointerId)) return;
      const prev = pts.get(e.pointerId);
      pts.set(e.pointerId, [e.clientX, e.clientY]);
      if (pts.size === 2) {
        const [a, b] = [...pts.values()];
        const dist = Math.hypot(a[0] - b[0], a[1] - b[1]);
        if (last) { const [x, y] = toLocal((a[0] + b[0]) / 2, (a[1] + b[1]) / 2); zoomAt(dist / last, x, y); }
        last = dist; e.preventDefault();
      } else if (pts.size === 1 && k > 1) {
        const r = s.getBoundingClientRect(); const f = Math.max(W.width / r.width, W.height / r.height);
        tx += (e.clientX - prev[0]) * f; ty += (e.clientY - prev[1]) * f; apply(); hideTip();
      }
    });
    const up = (e) => { pts.delete(e.pointerId); last = null; };
    s.addEventListener('pointerup', up); s.addEventListener('pointercancel', up);
    s.style.touchAction = 'none';
    apply();
    const btn = (label, title, fn) => { const b = el('button', { type: 'button', class: 'btn small', title, 'aria-label': title }, label); b.addEventListener('click', fn); return b; };
    const ctl = el('div', { class: 'map-ctl' },
      btn('+', 'Zoomer', () => zoomAt(1.5, W.width / 2, W.height / 2)),
      btn('−', 'Dézoomer', () => zoomAt(1 / 1.5, W.width / 2, W.height / 2)),
      btn('⟲', 'Vue initiale', () => { k = 1; tx = 0; ty = 0; apply(); }));
    const foot = el('div', { class: 'map-foot' }, values.size ? choroLegend(sc) : el('span'),
      unmatched.length ? el('span', { class: 'muted', title: unmatched.join(', ') }, `${unmatched.length} hors carte`) : null);
    return el('div', { class: 'map', style: `height:${h}px` }, el('div', { class: 'map-svg', style: `height:${Math.max(80, h - 30)}px` }, s, ctl), foot);
  }

  OD.charts = { donut, polar, radar, hbars, distList, treemap, wordcloud, columns, lines, heatmap, worldMap, matchCountry, choroLegend, bindTip, hideTip, legend, periodLabel, fold, color, empty, el };
})(typeof window !== 'undefined' ? window : globalThis);
