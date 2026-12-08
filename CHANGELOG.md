# Changements

## 0.3.0 — 2026-12-08

### Nouveautés
- Recherche : mode **Requête en profondeur**. Le constructeur de requêtes imbriquées de l’explorateur, avec les résultats sous forme de recherche (liste, facettes par type, tri, fiche entité) et le plan d’exécution, pour tester la pertinence d’une requête avant d’en faire un widget.
- Transfert de la requête testée : **Créer un widget**, **Mettre dans un widget…** (remplacer la requête ou une série d’un widget existant, ou ajouter une série), **Ouvrir dans l’explorateur**.
- Éditeur de widget : **Tester dans la recherche** sur chaque sélection de données, avec retour à l’éditeur après validation.

### Corrections
- « Enregistrer comme widget » depuis l’explorateur ou la recherche, sans être passé par l’onglet Tableaux de bord depuis l’ouverture de la page : l’éditeur ne s’ouvrait pas.
- Les éléments masqués (bandeau d’édition de l’explorateur, notamment) pouvaient rester affichés quand leur style imposait un affichage.

## 0.2.2 — 2026-12-08

### Corrections
- Erreur CORS alors que la page est servie par `tools/serve.js` : une URL d’instance enregistrée dans les Réglages (par exemple d’une version précédente) faisait appeler OpenCTI directement, sur une autre origine. Le relais se signale maintenant à la page, qui envoie toujours ses requêtes `/graphql` au relais, quelle que soit l’URL saisie. La barre du haut affiche « OpenCTI · relais … → … ».
- Un appel bloqué par le navigateur affiche désormais les deux origines en cause (page et API) et la marche à suivre, au lieu d’un « Failed to fetch ».

## 0.2.1 — 2026-12-08

### Corrections
- Graphiques temporels : les dates sont rangées par jour, semaine, mois, trimestre ou année **en heure locale**, comme les dates affichées et les bornes de la temporalité. Avant, le découpage se faisait en UTC : à Paris, une période « du 1er janvier au 31 mars » affichait une colonne de décembre en trop, et à l’ouest de Greenwich, une colonne d’avril. Une date proche de minuit pouvait aussi tomber dans le mauvais mois ou la mauvaise semaine.
- Tests : ils passent dans n’importe quel fuseau horaire (vérifiés de UTC−11 à UTC+14). `npm test` exécute de nouveau toutes les suites.

## 0.2.0 — 2026-12-08

Validé sur une vraie instance OpenCTI 6.7.7.

### Validation sur une vraie instance
- `tools/opencti-local` : OpenCTI 6.7.7 en Docker, chargé avec le jeu de données du mock (`seed.js`).
- `npm run test:live` : compare le mock et l'instance (données, requêtes d'exemple, widgets des tableaux par défaut, recherche, suggestions).

### Tableaux de bord
- Un clic sur une entité d’un widget ouvre sa page dans OpenCTI (nouvel onglet) en mode instance ; la fiche Recherche reste utilisée en mode mock.
- `tools/serve.js` redirige `/dashboard/…` vers l’instance, pour que ces liens marchent avec une URL vide.
- Le lien « Ouvrir dans OpenCTI » de la fiche marche aussi quand l’URL est vide (même serveur).

### Recherche
- Filtre sur tout attribut à vocabulaire (motivation, types de rapport, de malware, d’outil, d’acteur, niveau de ressource, contexte), avec les valeurs existantes lues dans l’instance.

### Libellés
- Un même champ porte le même nom partout (temporalité, widgets, explorateur, phrases, recherche, fiche) : celui de l’interface française d’OpenCTI 6.7.7 (ex. « Date de création originale » pour `created`, « Date de création de la plate-forme » pour `created_at`, « Motivation première »). Source unique : `js/labels.js`.
- La fiche entité affiche séparément les deux dates de création au lieu de les confondre.

### Corrections
- Négation sur une liste d'identifiants (`containedIn` / `relatedTo` avec `negate`) : OpenCTI refusait la requête ou ignorait le filtre. Le moteur utilise maintenant la clé `id`.
- Mock plus fidèle : même règle pour `ids`, représentation « [ID MITRE] nom » des techniques, `created` d'un rapport égal à sa publication, vocabulaires par défaut d'OpenCTI.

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
