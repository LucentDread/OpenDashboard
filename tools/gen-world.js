#!/usr/bin/env node
/*
 * Génère vendor/world-110m.js : fond de carte vectoriel embarqué (air-gap).
 * Données : world-atlas 2.0.2 (Natural Earth 1:110m, domaine public, paquet ISC),
 * codes et noms français : i18n-iso-countries (MIT).
 * Projection Natural Earth I précalculée : aucun calcul géographique ni tuile au runtime.
 */
const fs = require('fs');
const path = require('path');
const topojson = require('topojson-client');
const countries = require('i18n-iso-countries');
countries.registerLocale(require('i18n-iso-countries/langs/fr.json'));
countries.registerLocale(require('i18n-iso-countries/langs/en.json'));

const topo = require('world-atlas/countries-110m.json');
const fc = topojson.feature(topo, topo.objects.countries);
const R = Math.PI / 180;
function project([lon, lat]) {
  const l = lon * R, p = lat * R, p2 = p * p, p4 = p2 * p2;
  const x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)));
  const y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)));
  return [x, y];
}
const SCALE = 160;                 // unités SVG par unité de projection
const X0 = 0.8707 * Math.PI;       // demi-largeur
const Y0 = 1.42;                   // demi-hauteur utile (~84°N)
const W = Math.round(2 * X0 * SCALE), H = Math.round((Y0 + 1.0) * SCALE); // sud coupé vers -60°
const toSvg = ([x, y]) => [(x + X0) * SCALE, (Y0 - y) * SCALE];
const EXTRA = { // entités sans code ISO numérique dans Natural Earth
  Kosovo: ['XK', 'XKX', 'Kosovo', 'Kosovo'],
  'N. Cyprus': ['', '', 'Chypre du Nord', 'Northern Cyprus'],
  Somaliland: ['', '', 'Somaliland', 'Somaliland'],
};
const out = [];
for (const f of fc.features) {
  if (f.properties.name === 'Antarctica') continue;
  let a2 = f.id ? countries.numericToAlpha2(f.id) : null;
  let a3 = a2 ? countries.alpha2ToAlpha3(a2) : null;
  let fr = a2 ? countries.getName(a2, 'fr') : null;
  let en = a2 ? countries.getName(a2, 'en') : null;
  if (!a2 && EXTRA[f.properties.name]) [a2, a3, fr, en] = EXTRA[f.properties.name];
  const polys = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates;
  let d = '';
  for (const poly of polys) for (const ring of poly) {
    let prev = null; let seg = '';
    ring.forEach((pt, i) => {
      const [x, y] = toSvg(project(pt)).map((v) => Math.round(v * 10) / 10);
      if (prev && prev[0] === x && prev[1] === y) return;
      seg += (i === 0 ? 'M' : 'L') + x + ',' + y;
      prev = [x, y];
    });
    d += seg + 'Z';
  }
  out.push({ a2: a2 || '', a3: a3 || '', fr: fr || f.properties.name, en: en || f.properties.name, d });
}
out.sort((a, b) => a.fr.localeCompare(b.fr));
const js = `/* Fond de carte embarqué — Natural Earth 1:110m (domaine public) via world-atlas 2.0.2 (ISC),
 * noms : i18n-iso-countries (MIT). Généré par tools/gen-world.js — ne pas modifier à la main. */
(function (root) {
  var OD = (root.OD = root.OD || {});
  OD.world = { width: ${W}, height: ${H}, scale: ${SCALE}, x0: ${X0}, y0: ${Y0}, projection: 'natural-earth-1',
    countries: ${JSON.stringify(out)} };
})(typeof window !== 'undefined' ? window : globalThis);
`;
fs.writeFileSync(path.join(__dirname, '..', 'vendor', 'world-110m.js'), js);
fs.writeFileSync(path.join(__dirname, '..', 'vendor', 'world-LICENSE'),
  'Natural Earth (https://www.naturalearthdata.com) : domaine public.\n' +
  'world-atlas 2.0.2 (Mike Bostock) : licence ISC.\n' +
  'i18n-iso-countries : licence MIT.\n');
console.log(`${out.length} pays, ${W}x${H}, ${(js.length / 1024).toFixed(0)} Ko`);
