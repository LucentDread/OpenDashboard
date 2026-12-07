# OpenDashboard

Requêtes en profondeur et widgets pour **OpenCTI 6.7.x**, là où les filtres natifs s’arrêtent.

OpenCTI sait filtrer une liste d’entités avec des groupes ET/OU, mais un filtre ne peut pas porter sur le *résultat d’une autre recherche*. Par exemple :

> les modes opératoires (MOA) contenus dans des rapports dont le nom contient X **ou** qui contiennent X, **et** eux-mêmes liés à X.

OpenDashboard exécute d’abord les sous-requêtes, puis réinjecte leurs résultats (des listes d’identifiants) comme filtres natifs dans la requête parente. La requête finale envoyée à OpenCTI reste un `FilterGroup` standard.

Ce dépôt est un **POC** : une page HTML autonome, sans framework ni build. Elle fonctionne contre une vraie instance ou contre un **mock intégré** qui simule l’API GraphQL d’OpenCTI 6.7.7 dans le navigateur.

## Air-gap

Le projet est fait pour tourner sur un réseau isolé. La page ne charge **aucune ressource externe** :

- pas de CDN ;
- polices IBM Plex dans `vendor/fonts` ;
- graphql-js dans `vendor/` ;
- fond de carte vectoriel dans `vendor/world-110m.js` (Natural Earth 1:110m, domaine public, projection précalculée) : les widgets carte n’ont besoin d’**aucun serveur de tuiles**.

Au moment de l’exécution, seuls deux appels réseau existent, tous deux vers l’instance OpenCTI :

- les requêtes GraphQL ;
- la table des relations `schemaRelationsTypesMapping`. Si elle est indisponible, la page utilise la copie embarquée `js/opencti-relations.js`.

Pour déployer, il suffit de copier le dossier. `node_modules` n’est pas nécessaire : npm ne sert qu’aux tests et aux outils de génération. Deux façons de servir la page :

- `node tools/serve.js` (Node seul, sans dépendance) ;
- n’importe quel serveur web, par exemple derrière le même nginx qu’OpenCTI pour partager l’origine :

```nginx
location /opendashboard/ { alias /opt/opendashboard/; }
# /graphql est déjà servi par OpenCTI sur la même origine
```

Avec cette configuration, mettre l’URL de la plateforme (ex. `https://opencti.interne`) dans les Réglages.

## Démarrage

### Avec le mock (aucune instance nécessaire)

```bash
node tools/serve.js          # puis ouvrir http://localhost:8080
```

Ouvrir `index.html` directement depuis le disque marche aussi. Le mock tourne entièrement dans la page, avec un jeu de données fictif d’une centaine d’entités et de rapports.

### Avec une instance OpenCTI

```bash
node tools/serve.js --target https://opencti.exemple.fr   # --insecure si certificat auto-signé
```

Ensuite, dans **Réglages** :

1. Choisir le mode « Instance OpenCTI ».
2. Mettre l’URL `http://localhost:8080`.
3. Coller votre jeton API (Profil → Jeton d’API).

`tools/serve.js` relaie `/graphql` vers l’instance, donc la page et l’API partagent la même origine et aucune configuration CORS n’est nécessaire. Le jeton n’est transmis qu’à OpenCTI. La page ne le garde que si vous cochez « Mémoriser ».

Si vous appelez l’instance directement, sans le relais, le navigateur exigera que l’instance renvoie les en-têtes CORS adéquats.

## Composer une requête

L’**explorateur** propose un constructeur visuel et l’édition directe du JSON. Briques disponibles :

| Condition | Effet | Traduction OpenCTI |
|---|---|---|
| `field` | attribut : nom, alias, dates, confiance… | filtre natif |
| `label`, `author`, `marking` | libellé, auteur, marquage (par nom) | résolu en id → `objectLabel` / `createdBy` / `objectMarking` |
| `relatedTo` | relation avec le résultat d’une sous-requête ; `relationship` (types) et `direction` (`out` : l’entité est la source, `in` : elle est la cible, `both` par défaut) facultatifs | `both` : `regardingOf` ; `out`/`in` : `stixCoreRelationships(toId / fromId)` |
| `containedIn` | l’entité figure dans un conteneur (rapport, grouping…) issu d’une sous-requête | lecture de `objects` des conteneurs → `ids` |
| `contains` | le conteneur contient un résultat d’une sous-requête | `objects` |
| `all` / `any` | ET / OU, imbriquables | `FilterGroup` |

Chaque condition accepte `"negate": true` (exclure). Exemple, la requête de l’introduction :

```json
{
  "type": "Intrusion-Set",
  "where": { "all": [
    { "containedIn": { "type": "Report", "where": { "any": [
      { "field": "name", "op": "contains", "value": "QuartzLoader" },
      { "contains": { "type": "Stix-Domain-Object", "where": { "field": "name", "op": "eq", "value": "QuartzLoader" } } }
    ] } } },
    { "relatedTo": { "type": "Stix-Domain-Object", "where": { "field": "name", "op": "eq", "value": "QuartzLoader" } } }
  ] }
}
```

### Listes proposées par l’interface

- **Relations** : la liste ne montre que les relations prévues par le schéma OpenCTI entre le type cherché et le type de la sous-requête, groupées par sens. Par exemple « mode opératoire —uses→ malware » ou « malware —authored-by→ mode opératoire ». La table vient de `schemaRelationsTypesMapping` sur l’instance, sinon de la copie embarquée générée depuis le code source 6.7.7 (`npm run build:world      # régénère vendor/world-110m.js (fond de carte)
npm run build:relations`).
- **Libellés, marquages, auteurs** : les valeurs sont celles qui existent en base. Elles viennent de `labels`, `markingDefinitions` et `identities`, avec recherche, comme dans l’interface d’OpenCTI.
- **Champs à vocabulaire** (type de rapport, motivation, type de malware…) : valeurs issues de `vocabularies(category)`.
- **Nom / alias** avec « est » : recherche parmi les entités du type courant. Une saisie libre reste possible.

Le **plan d’exécution** affiche chaque étape avec son nombre de résultats. Le **journal GraphQL** liste toutes les requêtes envoyées, copiables en JSON ou en `curl`, pour les rejouer dans le playground d’OpenCTI.

## Recherche

L’onglet **Recherche** sert uniquement à retrouver une entité :

- recherche plein texte (nom, alias, description), comme la barre de recherche d’OpenCTI ;
- facettes par type, comptées par `stixCoreObjectsDistribution` ;
- filtres libellés, marquages, auteurs et date de création, avec tri et pagination ;
- fiche de l’entité : attributs, relations groupées par type et par sens, conteneurs qui la contiennent ;
- depuis la fiche, ouverture dans l’explorateur des entités liées ou des rapports qui la contiennent, et lien vers OpenCTI en mode instance.

Un clic sur une entité dans un widget ouvre aussi sa fiche.

## Tableaux de bord

Plusieurs tableaux de bord, chacun avec :

- titre, description et **temporalité** appliquée à tous ses widgets (voir plus bas) ;
- mise en page libre sur une grille de 12 colonnes : en mode « Mise en page », on déplace un widget par sa poignée ⠿ et on le redimensionne par son coin (souris ou doigt) ;
- duplication, copie d’un widget vers un autre tableau, export et import JSON (un tableau ou tous).

Les **18 visualisations d’OpenCTI 6.7** sont disponibles, avec les mêmes limites de sélections de données :

| Type | Sélections | Paramètres |
|---|---|---|
| Nombre | 1 | comparaison avec la période précédente |
| Liste, Chronologie | 1 | date de tri ; la Chronologie est, comme dans OpenCTI, une liste d’entités sur une frise |
| Liste (répartition), Anneau, Radar, Aire polaire, Nuage de mots | 1 | attribut de répartition |
| Barres horizontales | 2 | attribut de répartition |
| Treemap | 1 | attribut, une couleur par case |
| Carte | 1 | relation vers les pays, ou requête sur des pays |
| Barres verticales, Courbes, Aires, Carte de chaleur | 5 | comptage dans le temps : date de l’axe, intervalle (jour, semaine, mois, trimestre, année), empilé, légende |
| Favoris | 1 | favoris OpenCTI (`bookmarks`) restreints par la requête |
| Texte | 0 | Markdown |
| Attribut | 1 | attributs de la première entité |

Chaque sélection de données est une requête en profondeur, modifiable dans l’explorateur. La répartition peut porter sur un attribut ou sur l’**entité liée par une relation** (ex. pays ciblés par les MOA, techniques utilisées par les malwares). C’est l’équivalent de la perspective « relations » d’OpenCTI, appliqué au résultat d’une requête en profondeur.

Pour compter des entités **par mois** (ou par jour, semaine…), utilisez Barres verticales, Courbes, Aires ou Carte de chaleur, puis choisissez la date de l’axe et l’intervalle dans l’éditeur du widget. Dans les versions précédentes du POC, cette vue s’appelait « Chronologie ».

La carte reconnaît les pays par leurs codes ISO dans `x_opencti_aliases` (comme OpenCTI), sinon par leur nom en français ou en anglais.

### Temporalité

Comme les filtres de date d’OpenCTI, une temporalité se règle :

- **sur le tableau** (bouton ⏱) : elle s’applique à tous ses widgets ;
- **sur un widget** (éditeur du widget) : celle du tableau, une temporalité propre, ou aucune.

On choisit :

- **la date filtrée** : création dans la plateforme (`created_at`), création originale STIX (`created`), publication, mise à jour, modification STIX, première ou dernière observation. Pour le tableau, « date de référence de chaque widget » laisse chaque widget utiliser la sienne ;
- **la condition** : les N dernières minutes, heures, jours, semaines, mois ou années ; après ; avant ; entre deux dates ; ou un jour précis ;
- **chaque borne** : une date précise (heure facultative) ou une date relative à maintenant (« il y a 3 heures »).

Les dates relatives sont recalculées à chaque exécution. OpenCTI reçoit des dates ISO ordinaires (`gte` / `lte`), ajoutées à la requête du widget. Sur une période qui a un début, le widget Nombre affiche l’écart avec la période précédente de même durée, et les graphiques temporels couvrent toute la période.

Les tableaux sont gardés dans le navigateur (`localStorage`). Un tableau d’une version antérieure du POC est converti automatiquement.

## Structure

```
index.html            page, styles
js/engine.js          moteur : transport, compilation du DSL, exécution, agrégations
js/ui.js              socle de l’interface : explorateur, journal, réglages, routage
js/dash.js            tableaux de bord : gestion, mise en page, temporalité, éditeur de widget
js/time.js            temporalité : dates relatives ou précises, intervalles, résumés
js/widgets.js         catalogue des 18 widgets, calcul des données, rendu
js/charts.js          graphiques SVG sans dépendance (anneau, radar, treemap, carte…)
js/search.js          page Recherche et fiche entité
js/main.js            démarrage
js/examples.js        requêtes d’exemple et tableaux de bord par défaut
js/phrase.js          traduction d’une requête en phrase française (articles, accords, verbes des relations, négations)
js/mock-server.js     mock GraphQL (sous-ensemble du schéma OpenCTI 6.7.7 + sémantique des filtres)
js/mock-data.js       jeu de données fictif
js/opencti-relations.js  table des relations OpenCTI 6.7.7 (générée, repli hors ligne)
vendor/               graphql-js 16.9.0 (mock uniquement), polices IBM Plex (OFL), fond de carte (Natural Earth)
tools/serve.js        serveur local + relais /graphql
tests/                tests du moteur, des tableaux de bord, de la recherche, de la temporalité et des phrases (npm test)
```

## Développement

```bash
npm install
npm test                 # moteur + mock, avec les deux stratégies de relation
npm run build:artifact   # dist/artifact.html pour la publication en aperçu claude.ai
npm run build:vendor     # régénère vendor/graphql-16.9.0.min.js
npm run build:fonts      # régénère vendor/fonts
npm run build:relations  # régénère js/opencti-relations.js depuis le code OpenCTI (accès GitHub requis)
```

## Points à valider sur une vraie instance

Le mock reprend les noms exacts du schéma 6.7.7 (types, arguments, clés de filtre `objects`, `regardingOf`, `ids`, `objectLabel`…). Sa sémantique reste une approximation. À vérifier en priorité :

- **`regardingOf`** : il n’est utilisé que pour « Lié à » sans contrainte de sens, car ce filtre OpenCTI ignore le sens. L’exclusion passe par l’opérateur porté par la valeur `id`, comme dans `database/engine.js`. En cas d’erreur ou de résultats inattendus, passer en « Parcours des relations » dans les Réglages. Cette stratégie n’utilise que `stixCoreRelationships(fromOrToId | fromId | toId, relationship_type)`.
- **Droits** : `vocabularies`, `labels` et `markingDefinitions` demandent les capacités KNOWLEDGE (ou équivalentes) côté OpenCTI. Un jeton trop restreint vide les listes proposées, mais les requêtes fonctionnent toujours.
- **Opérateur `eq` sur `name`** : la sensibilité à la casse peut différer du mock, qui ignore la casse.
- **Volumétrie** : les listes d’identifiants injectées dans les filtres peuvent devenir longues. Le garde-fou « éléments max. par étape » est à ajuster selon votre instance.
- **Recherche** : `stixCoreObjectsDistribution` (facettes), `orderBy` et `bookmarks` sont repris du schéma 6.7.7 ; à confirmer sur l’instance.
- **Agrégations** : les widgets agrègent côté navigateur le résultat complet de la requête. Au-delà du garde-fou « éléments max. par étape », les chiffres sont tronqués.
- **Champs par type** : seuls les types courants sont couverts par les fragments d’affichage (`js/engine.js`, `DISPLAY_FIELDS`).

## Données du mock

Les MOA, malwares, campagnes, rapports et auteurs du mock sont **fictifs**. Les techniques ATT&CK, CVE, pays et secteurs sont réels, mais leurs relations avec les entités fictives sont inventées.
