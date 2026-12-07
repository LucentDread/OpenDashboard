#!/usr/bin/env node
/*
 * Génère vendor/world-110m.js : fond de carte vectoriel embarqué (air-gap).
 * Données : world-atlas 2.0.2 (Natural Earth 1:110m, domaine public, paquet ISC),
 * codes et noms français : i18n-iso-countries (MIT).
 * Projection Natural Earth I précalculée avec d3-geo (ISC), qui découpe proprement
 * l'antiméridien (Russie, Fidji…) et oriente les contours (trous) : aucun calcul
 * géographique ni tuile au runtime.
 */
const fs = require('fs');
const path = require('path');
const topojson = require('topojson-client');
const countries = require('i18n-iso-countries');
countries.registerLocale(require('i18n-iso-countries/langs/fr.json'));
countries.registerLocale(require('i18n-iso-countries/langs/en.json'));

const topo = require('world-atlas/countries-110m.json');
const fc = topojson.feature(topo, topo.objects.countries);
const EXTRA = { // entités sans code ISO numérique dans Natural Earth
  Kosovo: ['XK', 'XKX', 'Kosovo', 'Kosovo'],
  'N. Cyprus': ['', '', 'Chypre du Nord', 'Northern Cyprus'],
  Somaliland: ['', '', 'Somaliland', 'Somaliland'],
};
(async () => {
const d3 = await import('d3-geo');
const W = 960;
const projection = d3.geoNaturalEarth1();
// Cadre : le monde sans l'Antarctique (−60° à 84°N), mis à l'échelle sur W px de large.
const frame = { type: 'Polygon', coordinates: [[[-180, -60], [180, -60], [180, 84], [-180, 84], [-180, -60]]] };
projection.fitWidth(W, { type: 'Sphere' });
const [[, y0], [, y1]] = d3.geoPath(projection).bounds(frame);
projection.translate([projection.translate()[0], projection.translate()[1] - y0]);
const H = Math.ceil(y1 - y0);
const geoPath = d3.geoPath(projection).digits(1);
const sphere = geoPath({ type: 'Sphere' });
const out = [];
for (const f of fc.features) {
  if (f.properties.name === 'Antarctica') continue;
  let a2 = f.id ? countries.numericToAlpha2(f.id) : null;
  let a3 = a2 ? countries.alpha2ToAlpha3(a2) : null;
  let fr = a2 ? countries.getName(a2, 'fr') : null;
  let en = a2 ? countries.getName(a2, 'en') : null;
  if (!a2 && EXTRA[f.properties.name]) [a2, a3, fr, en] = EXTRA[f.properties.name];
  const d = geoPath(f);
  if (d) out.push({ a2: a2 || '', a3: a3 || '', fr: fr || f.properties.name, en: en || f.properties.name, d });
}
out.sort((a, b) => a.fr.localeCompare(b.fr));
const js = `/* Fond de carte embarqué — Natural Earth 1:110m (domaine public) via world-atlas 2.0.2 (ISC),
 * noms : i18n-iso-countries (MIT). Généré par tools/gen-world.js — ne pas modifier à la main. */
(function (root) {
  var OD = (root.OD = root.OD || {});
  OD.world = { width: ${W}, height: ${H}, projection: 'natural-earth-1', sphere: ${JSON.stringify(sphere)},
    countries: ${JSON.stringify(out)} };
})(typeof window !== 'undefined' ? window : globalThis);
`;
fs.writeFileSync(path.join(__dirname, '..', 'vendor', 'world-110m.js'), js);
fs.writeFileSync(path.join(__dirname, '..', 'vendor', 'world-LICENSE'),
  'Natural Earth (https://www.naturalearthdata.com) : domaine public.\n' +
  'world-atlas 2.0.2 (Mike Bostock) : licence ISC.\n' +
  'd3-geo (projection, génération uniquement) : licence ISC.\n' +
  'i18n-iso-countries : licence MIT.\n');
console.log(`${out.length} pays, ${W}x${H}, ${(js.length / 1024).toFixed(0)} Ko`);
})();
