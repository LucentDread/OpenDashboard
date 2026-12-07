# Changements

## 0.1.0 — 2026-12-07

Premier POC utilisable.

### Requêtes en profondeur
- DSL de requêtes imbriquées (`relatedTo`, `containedIn`, `contains`, `all`/`any`, négation), compilées en `FilterGroup` OpenCTI 6.7.
- Constructeur visuel et édition JSON, phrase en français, plan d’exécution, journal GraphQL (JSON / `curl`).
- Listes proposées par l’instance : relations prévues par le schéma (avec repli embarqué 6.7.7), libellés, marquages, auteurs, vocabulaires, noms d’entités.
- Deux stratégies de relation : filtre `regardingOf` ou parcours des relations.

### Tableaux de bord
- Plusieurs tableaux personnalisables, stockés dans le navigateur, avec duplication, copie de widgets, import/export JSON.
- Les 18 visualisations d’OpenCTI 6.7 (nombre, liste, chronologie, répartitions, anneau, radar, aire polaire, nuage de mots, barres, treemap, carte, courbes, aires, carte de chaleur, favoris, texte, attribut).
- Répartition par attribut ou par entité liée (perspective « relations »).
- Mise en page libre sur une grille de 12 colonnes (déplacement, redimensionnement, souris ou tactile).
- Temporalité globale ou par widget : choix de la date (création plateforme ou STIX, publication, mise à jour, observations…), dates relatives (minutes → années) ou précises, intervalle, avant, après, jour précis.

### Recherche
- Recherche plein texte, facettes par type, filtres libellés / marquages / auteurs / date, tri, pagination.
- Fiche entité : attributs, relations groupées, conteneurs, liens vers l’explorateur et vers OpenCTI.

### Air-gap
- Aucune ressource externe : polices, graphql-js et fond de carte embarqués.
- Fond de carte Natural Earth 1:110m projeté avec d3-geo au moment du build (pays traversant l’antiméridien, comme la Russie ou les Fidji, correctement dessinés).

### Déploiement
- `config.js` pour fixer les réglages par défaut d’un déploiement ; URL vide = même origine que la page.
- `tools/serve.js` : option `--host` pour servir d’autres postes.
- `npm run package` : archives de release `.zip` et `.tar.gz`.
