# OpenDashboard

Requêtes en profondeur, tableaux de bord et recherche pour **OpenCTI 6.7.x**, là où les filtres natifs s’arrêtent.

OpenCTI sait filtrer une liste d’entités avec des groupes ET/OU, mais un filtre ne peut pas porter sur le *résultat d’une autre recherche*. Par exemple :

> les modes opératoires (MOA) contenus dans des rapports dont le nom contient X **ou** qui contiennent X, **et** eux-mêmes liés à X.

OpenDashboard exécute d’abord les sous-requêtes, puis réinjecte leurs résultats (des listes d’identifiants) comme filtres natifs dans la requête parente. La requête envoyée à OpenCTI reste un `FilterGroup` standard.

**Le côté le plus restreint d’abord.** Avant chaque sous-requête, OpenDashboard compte (une requête légère chacun) les résultats de la requête avec ses conditions directes (nom, date, libellé…) et ceux de la sous-requête. Si la sous-requête est la plus petite, elle est résolue d’abord. Sinon, la requête est lue d’abord et la sous-requête est limitée à ce qui la concerne : « rapports dont le nom contient X et qui contiennent des indicateurs » lit les rapports X, puis les indicateurs de ces rapports, au lieu de tous les indicateurs de la base (liste tronquée au garde-fou, et résultat faux). La règle vaut pour *contient*, *contenu dans*, *lié à*, la source et la cible des relations et « ne contient pas le texte », à chaque niveau, dans l’explorateur, les widgets et la page Recherche. Les étapes « # Estimation » et « Candidats » du plan d’exécution montrent l’ordre choisi.

Même idée pour les **motifs de texte** (« contient », « commence par », « finit par » sur le nom, les alias, l’ID MITRE, la valeur d’un observable) : coûteux pour OpenCTI, qui parcourt tous les noms de la base pour chaque mot. Si les autres conditions de la requête laissent au plus 2000 résultats, ceux-ci sont lus d’abord et les motifs sont testés dans le navigateur (sans tenir compte de la casse).

C’est une **page HTML autonome** (HTML + JavaScript, sans framework, sans étape de build), qui parle à l’API GraphQL d’OpenCTI avec le jeton de l’utilisateur. Elle contient aussi un **mock** qui simule l’API d’OpenCTI 6.7.7 dans le navigateur, pour l’essayer sans instance.

Version actuelle : **1.2.0** (pour OpenCTI 6.7.7 ; recherche des relations, filtres sur tous les attributs ; mock comparé à une instance 6.7.7, voir [CHANGELOG.md](CHANGELOG.md)).

## Ce que fait l’outil

| Onglet | Rôle |
|---|---|
| **Tableaux de bord** | plusieurs tableaux personnalisables, les 18 types de widgets d’OpenCTI, temporalité globale ou par widget, mise en page libre, import/export JSON |
| **Recherche** | recherche plein texte, filtres ajoutés à la demande (type d’entité, libellé, lié à…), fiche d’une entité ou d’une relation (attributs, relations, conteneurs) |
| **Explorateur** | constructeur de requêtes en profondeur, plan d’exécution, phrase en français, résultats |
| **Journal** | toutes les requêtes GraphQL envoyées, copiables en JSON ou en `curl` |
| **Réglages** | mode mock / instance, URL, jeton, stratégie de relation, garde-fous |

## Utilisation

### En bref

| Je veux… | Comment | Serveur web ? |
|---|---|---|
| essayer avec les données fictives | double-cliquer sur `index.html` | **non** (`file://` suffit) |
| l’utiliser sur une vraie instance, pour une équipe | servir le dossier par le reverse proxy (nginx, Traefik…) placé devant OpenCTI, même origine | **oui**, le reverse proxy existant |
| l’utiliser sur une vraie instance sans reverse proxy (docker OpenCTI tel quel) | `node tools/serve.js --target https://opencti…` | **oui**, le mini-serveur fourni (Node seul) |
| ouvrir `index.html` en `file://` sur une vraie instance | possible seulement si OpenCTI autorise le CORS pour l’origine `null` | non, mais déconseillé |

Il n’y a **rien à installer** pour l’utiliser : pas de `npm install`, pas de base de données, pas de build. `node_modules` et `npm` ne servent qu’au développement (tests, régénération des fichiers `vendor/`).

### 1. Récupérer la release

Télécharger `opendashboard-1.1.0.zip` (ou `.tar.gz`) depuis la page [Releases](../../releases) du dépôt, puis le copier sur la machine cible. L’archive ne contient que les fichiers utiles :

```
opendashboard-1.1.0/
  index.html        la page
  config.js         réglages par défaut du déploiement (à adapter)
  js/  vendor/      scripts, polices, fond de carte, graphql-js (mock)
  tools/serve.js    mini-serveur facultatif (Node ≥ 18, sans dépendance)
  README.md  CHANGELOG.md
```

Le contenu de l’archive est identique au dépôt au tag `v1.1.0` ; un `git clone` puis `git checkout v1.1.0` convient aussi.

### 2. Choisir comment servir la page

#### Sans serveur, en `file://` (mock)

Double-cliquer sur `index.html`. Tout marche hors ligne avec les données fictives : tableaux de bord, recherche, explorateur. C’est le mode de démonstration.

En `file://`, la page a l’origine `null`. Pour appeler une vraie instance, le navigateur exige alors qu’OpenCTI renvoie des en-têtes CORS autorisant cette origine, ce qui n’est généralement pas le cas (et n’est pas souhaitable). Pour une instance, utilisez l’une des deux options suivantes.

#### Option A (recommandée en équipe) : derrière le reverse proxy d’OpenCTI

OpenCTI (image docker officielle) est servi directement par Node, sans nginx. Cette option s’applique si un reverse proxy est placé devant (cas courant en production, pour le TLS). Sinon, utilisez l’option B.

Copier le dossier sur le serveur (ex. `/opt/opendashboard/`) et ajouter un emplacement au reverse proxy ; exemple avec nginx :

```nginx
location /opendashboard/ {
    alias /opt/opendashboard/;
    index index.html;
}
# /graphql est déjà servi par OpenCTI sur la même origine : rien d’autre à faire
```

Les utilisateurs ouvrent `https://opencti.interne/opendashboard/`. La page et l’API ont la même origine : **pas de CORS**, le certificat est celui d’OpenCTI.

Dans `config.js`, mettre :

```js
window.OD_CONFIG = { mode: 'live', url: '' };   // url vide = même serveur que la page
```

Chaque utilisateur n’a plus qu’à coller son jeton dans **Réglages**.

N’importe quel autre serveur web statique (Apache, Caddy, IIS…) convient de la même façon, tant que `/graphql` est joignable sur la même origine.

#### Option B : le mini-serveur fourni

Sur une machine qui a Node 18 ou plus et qui joint OpenCTI :

```bash
node tools/serve.js --target https://opencti.interne              # poste local : http://localhost:8080
node tools/serve.js --target https://opencti.interne --host 0.0.0.0 --port 8080   # ouvert aux autres postes
# --insecure si le certificat d’OpenCTI est auto-signé ; OPENCTI_URL=… marche aussi à la place de --target
```

Le serveur sert les fichiers et relaie `/graphql` vers l’instance : même origine, pas de CORS. Le jeton passe tel quel vers OpenCTI et n’est jamais écrit sur disque. Le serveur parle en HTTP : pour un usage partagé, préférez l’option A (HTTPS) ou placez-le derrière un proxy TLS.

La page détecte qu’elle passe par ce relais : toutes les requêtes vont vers `/graphql` du relais, **quelle que soit l’URL** saisie dans Réglages (elle ne sert alors qu’aux liens « Ouvrir dans OpenCTI »). La barre du haut affiche « OpenCTI · relais … → … ».

### 3. Régler la page

Onglet **Réglages** :

1. Mode « Instance OpenCTI ».
2. URL de la plateforme, sans `/graphql`. Vide = le serveur qui sert la page.
3. Jeton API (dans OpenCTI : Profil → Jeton d’API). Les droits de l’utilisateur s’appliquent : la page ne voit que ce que son jeton voit.
4. « Tester la connexion ».

« Mémoriser le jeton sur cet appareil » le garde dans le navigateur ; sinon il est oublié au rechargement de la page.

`config.js` fixe les valeurs par défaut (`mode`, `url`, `strategy`, `pageSize`, `maxItems`) ; les choix faits dans Réglages par chaque utilisateur restent prioritaires.

### 4. Où sont mes tableaux de bord ?

Sur le **serveur** `tools/serve.js`, sous le **compte OpenCTI** de chaque utilisateur, jamais dans le navigateur. Le serveur identifie chaque appel par le jeton OpenCTI de l’utilisateur (requête `me` sur l’instance). Conséquences :

- chacun retrouve ses tableaux depuis n’importe quel poste ou navigateur, dès que son jeton est renseigné dans les Réglages (cochez « Mémoriser le jeton sur cet appareil » pour ne pas le ressaisir) ;
- chaque modification est **enregistrée automatiquement** (« ✓ Enregistré » à côté du titre). Si le même tableau a été modifié entre-temps dans un autre onglet ou sur un autre poste, la version la plus récente est rechargée et un message le signale ;
- le dernier tableau ouvert est retenu par le serveur ;
- **Exporter / importer** (menu Gérer ⋯) reste disponible : un tableau ou tous, en JSON, pour sauvegarder ou passer des tableaux d’un serveur à l’autre.

Sans `tools/serve.js` (page ouverte en `file://`, ou servie par un autre serveur web) ou sans jeton accepté, les tableaux ne sont **qu’en mémoire** et perdus à la fermeture de la page : « ⚠ non enregistré » s’affiche à côté du titre. Utilisez alors l’export JSON.

Sans `--target` (mock seul), le serveur n’a qu’un utilisateur, « Utilisateur local ».

**Première connexion.** Les tableaux d’exemple sont créés. Les tableaux gardés dans le navigateur par une version précédente sont repris sous votre compte (sauf les exemples non modifiés), puis effacés du navigateur.

#### Tableaux publics

Menu **Gérer ⋯ → Rendre public** : le tableau devient visible par **tous les utilisateurs de ce serveur**, dans le groupe « Publics, des autres utilisateurs » de leur liste. C’est **le même tableau** : aucune copie n’est créée, et chaque modification de son auteur est aussitôt visible par les autres (leur page le relit à l’ouverture puis chaque minute). **Rendre privé** le retire pour les autres.

- **En lecture seule** pour les autres. « Gérer ⋯ → Copier dans mes tableaux » en fait une copie modifiable, sous leur compte. La temporalité peut être changée le temps de la consultation.
- **Chacun voit les données selon ses propres droits OpenCTI.** Seule la *définition* du tableau est partagée (requêtes, widgets, mise en page), jamais les données ni le jeton de l’auteur.
- **Droits.** Seul l’auteur modifie ou supprime son tableau. Un administrateur OpenCTI (capacité `BYPASS` ou `SETTINGS_SETACCESSES`) peut rendre privé le tableau public d’un autre.
- **Lien direct.** Chaque tableau a une adresse partageable (`#tableau/<id>`), qui ne s’ouvre pour les autres que s’il est public.

**Stockage.** Fichier `data/dashboards.json` (modifiable avec `--dashboards <fichier>`). Le dossier `data/` n’est pas servi par le serveur. Sauvegardez ce fichier avec le reste du serveur. Il ne contient que des définitions de tableaux, jamais de jeton ni de données OpenCTI. Au premier démarrage, l’ancien fichier des tableaux publiés (`data/published-dashboards.json`, ou `--published <fichier>`) est repris : ses tableaux deviennent des tableaux publics de leur auteur.

### Mettre à jour

Remplacer les fichiers par ceux de la nouvelle version, en gardant votre `config.js` et le dossier `data/` (tableaux de bord). Les tableaux encore gardés dans les navigateurs par une ancienne version sont repris sur le serveur à la première connexion de chaque utilisateur.

## Air-gap

Le projet est fait pour un réseau isolé. La page ne charge **aucune ressource externe** :

- pas de CDN ;
- polices IBM Plex dans `vendor/fonts` ;
- graphql-js dans `vendor/` (utilisé uniquement par le mock) ;
- fond de carte vectoriel dans `vendor/world-110m.js` (Natural Earth 1:110m, domaine public, projection Natural Earth précalculée avec d3-geo) : les widgets carte n’ont besoin d’**aucun serveur de tuiles**.

À l’exécution, seuls deux appels réseau existent, tous deux vers OpenCTI : les requêtes GraphQL, et la table des relations `schemaRelationsTypesMapping` (si elle est indisponible, la copie embarquée `js/opencti-relations.js` prend le relais).

## Composer une requête

Le **plan d’exécution** affiche chaque étape avec son nombre de résultats. Le **journal GraphQL** liste toutes les requêtes envoyées, pour les rejouer dans le playground d’OpenCTI.


L’**explorateur** propose un constructeur visuel et l’édition directe du JSON. Briques disponibles :

| Condition | Effet | Traduction OpenCTI |
|---|---|---|
| `field` | attribut : nom, alias, dates, confiance, et **tout attribut filtrable** du type (opinion, notation, CVSS, CISA KEV, échéance, empreintes `hashes.SHA-256`…) | filtre natif |
| `field` sur `description` ou `content` (contenu principal) | texte : « contient le texte » / « ne contient pas le texte » | `search` (plein texte) ; l’exclusion passe par une sous-requête puis une exclusion d’identifiants |
| `label`, `author`, `marking` | libellé, auteur, marquage (par nom) | résolu en id → `objectLabel` / `createdBy` / `objectMarking` |
| `status` | statut du workflow, par nom de modèle (`NEW`, `IN_PROGRESS`…) | résolu en id de modèle → `workflow_id` (OpenCTI l’applique aux statuts de chaque type) |
| `relatedTo` | relation avec le résultat d’une sous-requête ; `relationship` (types) et `direction` (`out` : l’entité est la source, `in` : elle est la cible, `both` par défaut) facultatifs | `both` : `regardingOf` ; `out`/`in` : `stixCoreRelationships(toId / fromId)` |
| `containedIn` | l’entité figure dans un conteneur (rapport, grouping…) issu d’une sous-requête | lecture de `objects` des conteneurs → `ids` |
| `contains` | le conteneur contient un résultat d’une sous-requête | `objects` |
| `killChainPhase` | phase de kill chain, par nom (`initial-access`…) | résolu en id → `killChainPhases` |
| `citesRelation` | le conteneur cite une relation : `{ "relationship": ["targets"], "from": {…}, "to": {…} }` (sous-requêtes facultatives) | relations résolues (`stixCoreRelationships`) → `objects` |
| `all` / `any` | ET / OU, imbriquables | `FilterGroup` |

**Tous les attributs filtrables.** La liste des champs dépend du type cherché : les attributs usuels, puis « Autres attributs (OpenCTI) », tous ceux qu’OpenCTI permet de filtrer pour ce type (`filterKeysSchema`, copie embarquée dans `js/opencti-filters.js`, régénérée par `npm run build:filters` sur une instance). Les libellés sont ceux de l’interface française d’OpenCTI (un libellé qu’OpenCTI ne traduit pas reste en anglais). La saisie suit la nature du champ : date, nombre avec comparaison (=, ≠, >, ≥, <, ≤), Oui / Non, valeur du vocabulaire du type (la sévérité des incidents n’est pas celle des cas), texte. Exemples : `{ "field": "opinion", "op": "eq", "value": "agree" }`, `{ "field": "x_opencti_cvss_base_score", "op": "gte", "value": 9 }`, `{ "field": "x_opencti_cisa_kev", "op": "eq", "value": "true" }`.

### Chercher les relations elles-mêmes

Le type **Toutes les relations** (`"type": "stix-core-relationship"`) renvoie les relations, comme la page *Données → Relations* d’OpenCTI ou les widgets en perspective « relations ». Conditions propres :

| Condition | Effet | Traduction OpenCTI |
|---|---|---|
| `relationshipType` | type de relation : `["uses", "targets"]` | `relationship_type` |
| `from`, `to`, `fromOrTo` | source, cible, ou l’une des deux extrémités : une sous-requête (une entité, ou une relation) | type seul : `fromTypes` / `toTypes` / `elementWithTargetTypes` ; avec conditions : identifiants → `fromId` / `toId` / `fromOrToId` |

Plus les attributs des relations (début et fin d’observation, confiance, description, dates), libellé, auteur, marquage, phase de kill chain et `containedIn` (relations citées dans des rapports). Toutes acceptent `"negate": true`. Inversement, `contains` accepte une sous-requête de relations : les rapports qui citent des relations « targets ».

```json
{ "type": "stix-core-relationship", "where": { "all": [
  { "relationshipType": ["uses"] },
  { "from": { "type": "Intrusion-Set" } },
  { "to": { "type": "Malware", "where": { "field": "name", "op": "eq", "value": "QuartzLoader" } } },
  { "field": "start_time", "op": "gte", "value": "2026-01-01T00:00:00.000Z" }
] } }
```

Un clic sur une relation ouvre sa **fiche** (page Recherche ; avec une instance, sa page dans OpenCTI) : source → type → cible, période d’observation, confiance, auteur, marquages, libellés, phases de kill chain, dates, relations qui la visent et conteneurs qui la citent. Depuis la fiche d’une entité, le bouton ⇄ à côté d’une entité liée ouvre la fiche de la relation.

Le tableau des résultats montre la source, le type, la cible, le début et la fin d’observation, la confiance, l’auteur et les marquages ; « Ouvrir dans OpenCTI » mène à *Données → Relations* filtrée sur la sélection. Dans les widgets, une requête de relations se répartit par type de relation, source, cible, type de la source ou de la cible, auteur, libellé, marquage, confiance, année ou phase de kill chain ; la carte montre les pays à l’une ou l’autre extrémité ; les courbes peuvent suivre le début ou la fin d’observation. La date par défaut est la date de création dans la plate-forme, comme dans OpenCTI.

**Plusieurs termes de recherche.** Pour les recherches textuelles (« contient », « ne contient pas », « commence par », « finit par » sur le nom, un alias, la description, le contenu principal…), la valeur se saisit **un terme par ligne**. Avec plusieurs termes :

- par défaut, **au moins un** des termes (`"value": ["a", "b"]`) ;
- **tous les termes** (`"mode": "and"`) : un filtre par terme, combinés par ET ;
- pour « ne contient pas » : **aucun** des termes.

**Libellés, marquages, statuts, auteurs : motifs et critères.** Le nom se compare avec **est**, **commence par**, **contient** ou **finit par** (`"match"`), sans tenir compte de la casse ni des accents. Des **critères sur l’objet** s’ajoutent ou remplacent le nom (`"props"`) :

| Objet | Critères (`props`) |
|---|---|
| libellé | `color` : couleurs (`#b91c1c`…) |
| marquage | `type` (`TLP`, `PAP`, `statement`…), `color`, `level` : `{ "op": "gte" \| "lte" \| "eq", "value": 3 }` (ordre `x_opencti_order`) |
| statut | `color` |
| auteur | `type` : `Organization`, `Individual`, `System` |

Exemples :
- `{ "label": ["apt:"], "match": "starts_with" }` : les entités qui portent un libellé commençant par « apt: » ;
- `{ "label": ["apt:", "secteur:"], "match": "starts_with", "mode": "and" }` : un libellé « apt:… » et un libellé « secteur:… » ;
- `{ "label": [], "props": { "color": ["#1d4ed8"] } }` : un libellé bleu ;
- `{ "marking": [], "props": { "type": ["TLP"], "level": { "op": "gte", "value": 3 } } }` : TLP:AMBER ou plus ;
- `{ "author": [], "props": { "type": ["Organization"] } }` : un auteur qui est une organisation.

L’éditeur affiche les objets de l’instance qui correspondent. Les motifs sont comparés dans le navigateur sur la liste des libellés ou marquages de l’instance (5 000 au plus) ; « est » reste filtré par OpenCTI. Pour les auteurs, le motif est envoyé à OpenCTI (filtre sur le nom des identités). La page **Recherche** propose les mêmes choix pour ses filtres Libellé, Marquage, Statut et Auteur, avec « exclure ».

**Plusieurs valeurs : OU / ET.** Les champs à bulles des libellés, marquages, alias et attributs à vocabulaire (types de rapport, de malware…) proposent, dès deux valeurs, **au moins une (OU)** ou **toutes (ET)** (`"mode": "and"`). Exemple : `{ "label": ["ransomware", "espionnage"], "mode": "and" }` → les entités qui portent les deux libellés. La page Recherche propose la même bascule. Avec « exclure », aucune des valeurs.

**Listes de choix.** Types, champs et valeurs proposées (libellés, marquages, statuts, auteurs, secteurs…) sont triés par ordre alphabétique ; les types et champs des observables sont regroupés à la fin (« Observables »). Dans un champ à bulles, cocher une valeur laisse la liste ouverte et garde la recherche saisie. La liste se ferme avec Échap, en cliquant ailleurs ou en passant à un autre champ.

**Copier des valeurs.** Les champs à bulles (noms, libellés, secteurs…) ont un bouton ⧉ qui copie leurs valeurs, une par ligne. Coller plusieurs lignes dans un champ à bulles (ou des valeurs séparées par des tabulations ou des points-virgules, comme depuis un tableur) ajoute une bulle par valeur.

**Dupliquer une condition.** Le bouton ⧉ d’une condition en insère une copie juste en dessous, sous-requêtes comprises.

**Réorganiser les conditions.** Chaque condition se déplace à l’intérieur de son bloc de requête :

- **glisser-déposer** par sa poignée ⠿, entre deux conditions ou sur la barre d’un groupe pour l’y ajouter à la fin ;
- **menu ⇅** (souris, clavier, tablette) : *Monter*, *Descendre*, *Vers le groupe n*, *Sortir du groupe*, *Nouveau groupe* (met la condition dans un groupe « au moins une »).

Un groupe vidé par un déplacement disparaît. Une condition ne passe pas d’un bloc à une sous-requête « Lié à… / Contenu dans… / Contient… » : elle porte sur le type de son bloc, et en changer reviendrait à changer son sens.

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

- **Relations** : la liste ne montre que les relations prévues par le schéma OpenCTI entre le type cherché et le type de la sous-requête, groupées par sens. Par exemple « mode opératoire —uses→ malware » ou « malware —authored-by→ mode opératoire ». La table vient de `schemaRelationsTypesMapping` sur l’instance, sinon de la copie embarquée, lue sur une instance 6.7.7 (`npm run build:relations`).
- **Libellés, marquages, auteurs** : les valeurs sont celles qui existent en base. Elles viennent de `labels`, `markingDefinitions` et `identities`, avec recherche, comme dans l’interface d’OpenCTI.
- **Champs à vocabulaire** (type de rapport, motivation, type de malware…) : valeurs issues de `vocabularies(category)`.
- **Nom / alias** avec « est » : recherche parmi les entités du type courant. Une saisie libre reste possible.

## Recherche

L’onglet **Recherche** sert uniquement à retrouver une entité :

- au départ, une seule **recherche plein texte** (nom, alias, description), comme la barre de recherche d’OpenCTI, avec tri et pagination ;
- **+ Ajouter un filtre** ouvre un menu que l’on filtre en tapant (« lib », « pays », « motiv »…) ; chaque filtre ajouté se règle puis se retire d’un clic (✕) :
  - **type d’entité** : les types présents dans les résultats, avec leur nombre (`stixCoreObjectsDistribution`), plusieurs au choix ;
  - **libellé, marquage, statut, auteur** : est, commence par, contient, finit par, critères (couleur, type…), exclure ;
  - **lié à une entité** (secteur, pays, mode opératoire… par une relation) et **contenu dans un rapport**, avec exclure ;
  - **texte** de la description ou du **contenu principal** (onglet Contenu d’OpenCTI, pas les fichiers) ;
  - **date de création originale** (depuis le) ;
  - tout **attribut à vocabulaire** (motivation première, types de rapport, type de code malveillant, niveau de ressource…).
  Les valeurs proposées sont **lues dans l’instance** (ou dans le mock) : marquages TLP et PAP, libellés, valeurs de vocabulaire ;
- fiche de l’entité : attributs, relations groupées par type et par sens, conteneurs qui la contiennent ;
- depuis la fiche, ouverture dans l’explorateur des entités liées ou des rapports qui la contiennent, et lien vers OpenCTI en mode instance.

Un clic sur une entité dans un widget (ligne de liste, favori, part d’une répartition par entité liée…) ouvre **sa page dans OpenCTI**, dans un nouvel onglet, via la route `/dashboard/id/<id>` d’OpenCTI. L’adresse utilisée est l’URL des Réglages ; si elle est vide, c’est le serveur de la page (reverse proxy devant OpenCTI, ou `tools/serve.js`, qui redirige `/dashboard/…` vers l’instance). En mode mock, le clic ouvre la fiche de l’onglet Recherche.

## Tableaux de bord

Plusieurs tableaux de bord, chacun avec :

- titre, description et **temporalité** appliquée à tous ses widgets (voir plus bas) ;
- **requêtes en mémoire** : chaque requête GraphQL d’un widget n’est envoyée qu’une fois (et partagée entre widgets) jusqu’au prochain rafraîchissement (↻ du widget, rafraîchir le tableau, changement de mode ou d’URL). Modifier un réglage qui ne change pas les requêtes (couleurs, classes, intervalle, tri, colonnes, valeurs affichées…) recalcule le widget sans réinterroger OpenCTI ; il affiche alors « données en mémoire » ;
- mise en page libre sur une grille de 12 colonnes : en mode « Mise en page », on déplace un widget par sa poignée ⠿ et on le redimensionne par son coin (souris ou doigt) ;
- duplication, copie d’un widget vers un autre tableau, export et import JSON (un tableau ou tous).

Les **18 visualisations d’OpenCTI 6.7** sont disponibles, avec les mêmes limites de sélections de données :

| Type | Sélections | Paramètres |
|---|---|---|
| Nombre | 1 | comparaison avec la période précédente |
| Liste | 1 | date de tri, **colonnes** au choix et dans l’ordre voulu ; toutes les entités, tri par colonne, sélection vers OpenCTI (voir plus bas) |
| Chronologie | 1 | date de tri ; comme dans OpenCTI, une liste d’entités sur une frise |
| Liste (répartition), Anneau, Radar, Aire polaire, Nuage de mots | 1 | attribut de répartition |
| Barres horizontales | 2 | attribut de répartition |
| Treemap | 1 | attribut, une couleur par case |
| Carte | 1 | relation vers les pays, ou requête sur des pays |
| Barres verticales, Courbes, Aires, Carte de chaleur | 5 | comptage dans le temps : date de l’axe, intervalle (jour, semaine, mois, trimestre, année), empilé, légende |
| Favoris | 1 | favoris OpenCTI (`bookmarks`) restreints par la requête |
| Texte | 0 | Markdown |
| Attribut | 1 | attributs de la première entité |

**L’éditeur de widget** pose les mêmes questions, dans le même ordre, pour tous les types (les sections sans objet pour un type n’apparaissent pas) :

1. **Visualisation** : types regroupés (Chiffre, Listes, Répartitions, Évolution dans le temps, Autre), titre, tableau.
2. **Données : quelles entités ?** : une requête en profondeur, modifiable dans l’explorateur (jusqu’à 5 séries pour les graphiques dans le temps).
3. **Une valeur (barre, part…) par** (répartitions), **Pays affichés** (carte) ou **Axe du temps** (date placée sur l’axe, intervalle).
4. **Nombre affiché** : pour chaque valeur, pays ou intervalle. Les options sont rédigées avec les mots de la requête (« nombre de rapports qui citent une relation « targets » vers ce pays »).
5. **Valeurs affichées** (répartitions) : filtre, n plus grandes, « Autres », « (aucun) ».
6. **Affichage** : colonnes, attributs, séries empilées, légende, couleurs.
7. **Période** : la **date du widget** (période et tri) et la période (celle du tableau, propre au widget, ou aucune).
8. **Taille**.

**Une valeur par** porte sur :

- un **attribut des résultats** : type, auteur, libellé, marquage, statut, type de rapport… ;
- une **entité liée aux résultats** :
  - *par une relation* (ex. pays ciblés par les MOA, techniques utilisées par les malwares), comme la perspective « relations » d’OpenCTI ;
  - *rapport / conteneur qui les cite* (rapports, groupements… où figure chaque résultat) ;
  - *entité qu’ils contiennent*, quand les résultats sont des conteneurs (malwares, MOA… cités dans les rapports) ;
  - *entité au bout d’une relation qu’ils citent*, quand les résultats sont des conteneurs : les relations que le rapport cite (comme après un import STIX), avec le type de relation, le côté (cible, source, les deux) et le type de l’entité. Seules les relations présentes dans les résultats comptent, pas celles du reste de la plateforme.

Pour une entité liée, **Lien** précise la relation ou le type d’entité, et **Valeur retenue pour chaque entité** choisit :

- **son nom** : une valeur par entité liée. Exemple : requête « rapports au statut IN_PROGRESS », une valeur par « entité qu’ils contiennent : Malware » → nombre de rapports IN_PROGRESS qui citent chaque malware ;
- **un de ses attributs** (statut, libellé, marquage, auteur, type…) : une valeur par attribut. Exemple : requête « malwares », une valeur par « rapport qui les cite », valeur retenue : son statut → nombre de malwares cités dans des rapports de chaque statut.

Un résultat lié à plusieurs entités de valeurs différentes compte pour chacune. Les résultats sans entité liée n’apparaissent pas. Le nombre de conteneurs lus par entité est limité à 500 : au-delà, le widget signale « ⚠ comptes partiels ».

**Nombre affiché** (Nombre, répartitions, carte, séries temporelles) :

- **nombre de résultats** (par défaut) : chaque entité de la requête compte pour 1 ;
- **nombre de relations citées** (répartition ou carte « au bout d’une relation citée ») : chaque relation citée compte, une fois par rapport qui la cite ;
- **nombre de liens de ces résultats…** : chaque résultat compte pour ses liens, *ses relations* (sens, type de relation, type de l’entité liée), *les conteneurs qui le citent*, *les entités qu’il contient* ou *les relations qu’il cite*. Un résultat sans lien compte 0.

Exemple : requête « logiciels (observable) », Nombre affiché « nombre de liens de ces logiciels : ses relations, logiciel → entité liée, `has`, Vulnérabilités ». Le widget Nombre affiche le nombre de liens logiciel–vulnérabilité de la plateforme, et la répartition par éditeur affiche ces liens par éditeur. En barres verticales, il affiche ces liens par mois de création du logiciel. Quand la valeur porte sur le même lien que le nombre (une barre par vulnérabilité), chaque lien n’est compté qu’une fois.

Les **observables** (logiciels, IPv4, domaines, URL, fichiers…) se requêtent comme les autres entités : types « … (observable) », « Tous observables », « Toutes entités et observables ». Champs : valeur, score, éditeur, version, CPE.

**Valeurs affichées** (répartitions, sauf la carte) :

- **seulement** les valeurs qui…, ou **toutes sauf** celles qui… : le nom de la valeur est, commence par, contient ou finit par (sans casse ni accents). Pour une répartition par libellé, marquage, statut ou auteur, des critères sur l’objet s’y ajoutent : couleur, type de marquage, niveau, type d’auteur. Exemple : répartition des rapports par libellé, seulement les libellés qui commencent par « apt: » ;
- **masquer « (aucun) »** ;
- **au plus n valeurs** (les plus grandes), le reste regroupé dans **« Autres »** si on le souhaite.

Le filtre porte aussi sur les répartitions par entité liée (nom de l’entité, ou attribut retenu). Nouveaux attributs de répartition : **type de marquage** (TLP, PAP…) et **type d’auteur**.

Pour compter des entités **par mois** (ou par jour, semaine…), utilisez Barres verticales, Courbes, Aires ou Carte de chaleur, puis choisissez la date de l’axe et l’intervalle dans l’éditeur du widget. Dans les versions précédentes du POC, cette vue s’appelait « Chronologie ».

**Carte : pays à colorer.**

| Choix | Chaque pays compte | Exemple |
|---|---|---|
| liés par une relation | les résultats reliés au pays, d’après toutes les relations de la plateforme | MOA → cible → pays |
| au bout des relations citées dans les résultats | les rapports filtrés qui citent une relation vers le pays | pays ciblés dans les rapports « ransomware » |
| contenus dans les résultats | les rapports filtrés qui contiennent le pays | pays mentionnés dans les rapports |
| les résultats eux-mêmes | 1 par pays de la requête (ou ses liens, avec « nombre de liens ») | requête sur des pays |

L’éditeur de la carte pose deux questions :

1. **Pays affichés** : leur lien avec les résultats (tableau ci-dessus).
2. **Nombre affiché pour chaque pays** : par exemple, pour « pays au bout des relations citées » :
   - *nombre de rapports qui citent une relation « targets » vers ce pays* (par défaut). C’est le même nombre que « rapports qui contiennent ce pays » dans OpenCTI quand chaque pays cité est la cible d’une relation ;
   - *nombre de relations vers ce pays citées dans les rapports* : deux modes opératoires qui ciblent la France dans un même rapport comptent 2, et une relation citée dans trois rapports compte 3 ;
   - *nombre de liens d’un autre type de ces rapports* : chaque rapport compte pour ses liens d’un autre genre (ex. nombre de malwares qu’il contient).

Les répartitions par entité liée posent la même question (« Nombre affiché pour chaque valeur »). Le widget signale « ⚠ aucun lien trouvé » quand le nombre de liens choisi ne trouve aucun lien.

**Couleurs de la carte** (section Affichage de l’éditeur, `params.mapColors`) :

- **palette** : bleus du thème (par défaut, suivent le mode clair / sombre) ; séquentielles ColorBrewer (bleus, verts, rouges, oranges, violets, gris, jaune → rouge, jaune → bleu, rose → violet) ; viridis, magma, inferno, plasma, cividis ; divergentes (rouge → jaune → bleu, rouge → blanc → bleu, spectral, rose → vert) ; ou **personnalisée** (deux couleurs, ou trois avec une couleur intermédiaire) ;
- **inverser** la palette ;
- **répartition des valeurs en couleurs** : intervalles égaux, **quantiles** (2 à 10 classes : quartiles, quintiles, déciles…), **seuils naturels** (Jenks), **logarithmique**, **dégradé continu**, ou **seuils personnalisés** (ex. `5, 10, 20`).

La légende sous la carte donne les bornes de chaque classe (et le nombre de pays au survol). Exemple : `{ "palette": "ylorrd", "method": "quantile", "classes": 4 }`.

La carte reconnaît les pays par leurs codes ISO dans `x_opencti_aliases` (comme OpenCTI), sinon par leur nom en français ou en anglais. Elle se zoome et se déplace à la molette, au doigt ou avec ses boutons.

### Listes : toutes les entités, sélection et modifications en masse

Le widget Liste (et le tableau de résultats de l’explorateur) affiche **toutes** les entités de la requête, dans la limite du garde-fou « éléments max. par étape » des Réglages. Les données sont chargées en une fois ; seules les lignes sont ajoutées à la page par paquets de 60, au fil du défilement, ce qui reste léger pour le navigateur même avec des milliers d’entités. La Chronologie fonctionne de la même façon.

- Un clic sur un en-tête trie la liste (croissant, décroissant, puis ordre d’origine).
- Les cases à cocher sélectionnent des entités (la case d’en-tête : toutes, y compris celles pas encore affichées).
- **Ouvrir dans OpenCTI ↗** ouvre la **page de liste du type** dans OpenCTI (ex. *Analyses → Rapports* pour des rapports), filtrée sur la sélection (`?filters=` avec la clé `internal_id`). On y retrouve les entités cochées et la barre d’actions **propre à ce type** pour les modifications en masse (statut, libellés, marquages, auteur, ajout à un conteneur, suppression…).
  - Sélection de plusieurs types : un bouton par type (« Rapports (12) ↗ », « Modes opératoires (3) ↗ »…).
  - Les observables ouvrent *Observations → Observables* (les artefacts : *Observations → Artefacts*). Les types sans page dédiée sont regroupés sur *Données → Entités* (« Autres entités »).
  - La correspondance type → page (`TYPE_PAGES` dans `js/table.js`) suit les routes d’OpenCTI 6.7.
  - Le filtre utilise la clé `internal_id` et non `ids`. Avec `ids`, la page n’affiche bien que la sélection, mais quand on coche « tout sélectionner », OpenCTI retire cette clé du filtre de la tâche en masse. La tâche porte alors sur **toutes** les entités du type.
  - Avant de lancer une action en masse, vérifiez le nombre d’entités et les filtres dans la fenêtre de confirmation d’OpenCTI.
- Au-delà de 150 entités, la sélection est découpée en plusieurs liens par type (« Rapports 1–150 (150) ↗ », « Rapports 151–300 (150) ↗ »…) : chaque identifiant allonge l’URL (≈ 7 Ko pour 150), et OpenCTI (Node) refuse les requêtes dont la ligne et les en-têtes, cookies compris, dépassent 16 Ko.
- Le bouton n’est actif qu’en mode instance.

### Temporalité

Comme les filtres de date d’OpenCTI, une temporalité se règle :

- **sur le tableau** (bouton ⏱) : elle s’applique à tous ses widgets ;
- **sur un widget** (éditeur du widget) : celle du tableau, une temporalité propre, ou aucune.

On choisit :

- **la date filtrée** : date de création de la plate-forme (`created_at`), date de création originale (`created`), date de publication, date de modification (`updated_at`), date de modification originale (`modified`), première ou dernière observation. Ce sont les libellés d’OpenCTI. Pour le tableau, « date de chaque widget » laisse chaque widget utiliser la sienne ;
- **la condition** : les N dernières minutes, heures, jours, semaines, mois ou années ; après ; avant ; entre deux dates ; ou un jour précis ;
- **chaque borne** : une date précise (heure facultative) ou une date relative à maintenant (« il y a 3 heures »).

Les dates relatives sont recalculées à chaque exécution. OpenCTI reçoit des dates ISO ordinaires (`gte` / `lte`), ajoutées à la requête du widget. Sur une période qui a un début, le widget Nombre affiche l’écart avec la période précédente de même durée, et les graphiques temporels couvrent toute la période.

Les tableaux sont enregistrés par `tools/serve.js`, sous le compte OpenCTI de chaque utilisateur (voir « Où sont mes tableaux de bord ? »). Un tableau d’une version antérieure du POC est converti automatiquement.

## Structure

```
index.html            page, styles
config.js             réglages par défaut du déploiement
js/labels.js          libellés des champs (ceux de l’interface française d’OpenCTI 6.7.7), source unique
js/engine.js          moteur : transport, compilation du DSL, exécution, agrégations
js/ui.js              socle de l’interface : explorateur, journal, réglages, routage
js/dash.js            tableaux de bord : gestion, mise en page, temporalité, éditeur de widget
js/time.js            temporalité : dates relatives ou précises, intervalles, résumés
js/widgets.js         catalogue des 18 widgets, calcul des données, rendu
js/table.js           tableau d’entités : colonnes, rendu progressif, tri, sélection vers OpenCTI
js/charts.js          graphiques SVG sans dépendance (anneau, radar, treemap, carte…)
js/choro.js           palettes et classes de couleurs de la carte (quantiles, Jenks…)
js/search.js          page Recherche et fiche entité
js/main.js            démarrage
js/examples.js        requêtes d’exemple et tableaux de bord par défaut
js/phrase.js          traduction d’une requête en phrase française
js/mock-server.js     mock GraphQL (sous-ensemble du schéma OpenCTI 6.7.7 + sémantique des filtres)
js/mock-data.js       jeu de données fictif
js/opencti-relations.js  table des relations OpenCTI 6.7.7 (générée, repli hors ligne)
js/opencti-filters.js    attributs filtrables par type et leurs libellés français (générés depuis filterKeysSchema)
vendor/               graphql-js 16.9.0 (mock), polices IBM Plex (OFL), fond de carte (Natural Earth)
tools/serve.js        mini-serveur + relais /graphql (production facultative)
tools/opencti-local/  OpenCTI 6.7.7 en Docker + chargement du jeu du mock (tests)
tools/restaurer-statuts.js  remet aux rapports leur statut d’avant une fenêtre de temps, d’après l’historique (simulation par défaut)
tools/                générateurs (artefact, vendor, polices, carte, relations, attributs filtrables, archive de release)
tests/                tests du moteur, des tableaux de bord, de la recherche, de la temporalité et des phrases
```

## Développement

Node 18 ou plus.

```bash
npm install
npm test                 # moteur, widgets, recherche, temporalité, phrases (sur le mock)
npm run test:live        # compare le mock et une instance OpenCTI 6.7.7 locale (voir tools/opencti-local)
npm start                # = node tools/serve.js
npm run package          # dist/opendashboard-<version>.zip et .tar.gz (archive de release)
npm run build:artifact   # dist/artifact.html pour la publication en aperçu claude.ai
npm run build:world      # régénère vendor/world-110m.js (fond de carte)
npm run build:vendor     # régénère vendor/graphql-16.9.0.min.js
npm run build:fonts      # régénère vendor/fonts
npm run build:relations  # régénère js/opencti-relations.js depuis le code OpenCTI (accès GitHub requis)
```

Publier une version : mettre à jour `version` dans `package.json` et `CHANGELOG.md`, `npm test`, `npm run package`, créer le tag `vX.Y.Z` et une release GitHub avec les deux archives.

## Points à valider sur une vraie instance

Le mock reprend les noms exacts du schéma 6.7.7 (types, arguments, clés de filtre `objects`, `regardingOf`, `ids`, `objectLabel`…).

**Validé sur OpenCTI 6.7.7** (`tools/opencti-local`, `npm run test:live`) avec le même jeu de données : les requêtes d'exemple, tous les widgets des tableaux par défaut, la recherche, la fiche entité, les favoris et les suggestions donnent le même résultat sur le mock et sur l'instance. Les seules différences restantes sont la date de création de la plate-forme (`created_at`), la recherche plein texte d'OpenCTI (par mots, avec Elasticsearch) et les marquages PAP / TLP:AMBER+STRICT propres à OpenCTI. Cette comparaison a corrigé :

- la négation sur une liste d'identifiants (« absents de tout rapport ») : OpenCTI refuse `ids` + `not_eq` en mode `and` et l'ignore en mode `or`, donc le moteur utilise la clé `id` ;
- le mock : techniques représentées par « [T1059.001] PowerShell », `created` d'un rapport égal à sa date de publication, vocabulaires par défaut d'OpenCTI.

Les valeurs absentes d'un vocabulaire (ex. `primary_motivation: espionage`) sont **supprimées sans erreur** par OpenCTI à l'écriture. Ce n'est pas un problème de requête, mais il faut en tenir compte quand on filtre sur ces champs.

Restent à vérifier sur une instance de production :

- **`regardingOf`** : il n’est utilisé que pour « Lié à » sans contrainte de sens, car ce filtre OpenCTI ignore le sens. L’exclusion passe par l’opérateur porté par la valeur `id`, comme dans `database/engine.js`. En cas d’erreur ou de résultats inattendus, passer en « Parcours des relations » dans les Réglages. Cette stratégie n’utilise que `stixCoreRelationships(fromOrToId | fromId | toId, relationship_type)`.
- **Droits** : `vocabularies`, `labels` et `markingDefinitions` demandent les capacités KNOWLEDGE (ou équivalentes) côté OpenCTI. Un jeton trop restreint vide les listes proposées, mais les requêtes fonctionnent toujours.
- **Opérateur `eq` sur `name`** : la sensibilité à la casse peut différer du mock, qui ignore la casse.
- **Volumétrie** : les listes d’identifiants injectées dans les filtres peuvent devenir longues. Le garde-fou « éléments max. par étape » est à ajuster selon votre instance.
- **Recherche** : `stixCoreObjectsDistribution` (facettes), `orderBy` et `bookmarks` sont repris du schéma 6.7.7 ; à confirmer sur l’instance.
- **Agrégations** : les widgets agrègent côté navigateur le résultat complet de la requête. Au-delà du garde-fou « éléments max. par étape », les chiffres sont tronqués.
- **Champs par type** : seuls les types courants sont couverts par les fragments d’affichage (`js/engine.js`, `DISPLAY_FIELDS`).
- **Texte dans la description et le contenu principal** : OpenCTI cherche `contains` dans le sous-champ `.keyword`, qui n’existe pas pour la description et s’arrête à 512 caractères pour le contenu. OpenDashboard utilise donc l’opérateur `search` (plein texte, insensible à la casse) : un mot simple trouve les mots qui commencent ainsi (« hyperviseur » → « hyperviseurs ») ; tout autre texte (plusieurs mots, tirets, apostrophes) est cherché comme expression exacte. Les accents comptent (analyseur standard d’Elasticsearch). À vérifier sur l’instance.
- **Statut** : d’après le code 6.7.7 (`filtering-resolution.ts`), `workflow_id` accepte l’identifiant d’un modèle de statut et le convertit en statuts de chaque type ; les modèles sont lus par `statusTemplates`. Non encore vérifié sur l’instance locale : `tools/opencti-local/seed.js` ne crée pas de workflow.

## Données du mock

Les MOA, malwares, campagnes, rapports et auteurs du mock sont **fictifs**. Les techniques ATT&CK, CVE, pays et secteurs sont réels, mais leurs relations avec les entités fictives sont inventées.
