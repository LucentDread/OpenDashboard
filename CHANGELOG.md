# Changements

## Non publié

### Sous-requêtes : le côté le plus restreint d’abord
- Une sous-requête n’est plus toujours exécutée en premier. Le moteur compte d’abord, en une requête légère chacun, les résultats de la requête (conditions directes : nom, dates, libellés…) et ceux de la sous-requête, puis commence par le plus petit. « Rapports dont le nom contient X et qui contiennent des indicateurs » lit les rapports X, puis seulement les indicateurs qu’ils contiennent ; avant, tous les indicateurs de la base étaient lus, la liste était tronquée au garde-fou et la recherche ne renvoyait rien.
- Vaut pour *contient*, *contenu dans*, *lié à* (dans les deux sens), la source, la cible ou l’une des extrémités d’une relation et « ne contient pas le texte », exclusions comprises, à tous les niveaux d’imbrication : explorateur, widgets et page Recherche (filtres « Lié à une entité », « Contenu dans un rapport »).
- Plan d’exécution : étapes « # Estimation » (comptes) et « Candidats » (résultats lus avant la sous-requête).
- **Motifs de texte** (« contient », « commence par », « finit par » et leurs négations, sur le nom, les alias, l’ID MITRE ou la valeur d’un observable) : OpenCTI les évalue en parcourant tous les noms de la base, une fois par mot, ce qui peut prendre des minutes avec des dizaines de mots. Quand les autres conditions de la requête laissent au plus 2000 résultats (statut, dates, libellés…), ces résultats sont lus d’abord et les motifs sont testés dans le navigateur, sans tenir compte de la casse. Exemple : rapports au statut NEW dont le nom contient l’un de 51 mots, ou qui contiennent l’un de 24 malwares : une requête de 2 minutes remplacée par quelques requêtes légères.

## 1.2.0 — 2026-12-09

### Chercher les relations elles-mêmes
- Nouveau type de requête **Toutes les relations** (`stix-core-relationship`), comme la page *Données → Relations* d’OpenCTI : filtres sur le **type de relation**, la **source**, la **cible** ou **l’une des deux extrémités** (sous-requête : type seul, ou entités filtrées), les attributs (début et fin d’observation, confiance, description, dates), libellé, auteur, marquage, phase de kill chain, et « contenu dans » (relations citées dans des rapports). Exclusion possible partout.
- Les conteneurs peuvent être filtrés sur les relations qu’ils contiennent (« rapports qui contiennent des relations « targets » »).
- Résultats : colonnes Source, Type de relation, Cible, Début d’obs., Fin d’obs., confiance, auteur, marquages ; « Ouvrir dans OpenCTI » mène à *Données → Relations*.
- Widgets : répartition par type de relation, source, cible, type de la source ou de la cible ; carte des pays aux extrémités ; courbes sur le début ou la fin d’observation.
- **Fiche d’une relation** (page Recherche, en mode mock comme avec une instance), comme sa vue d’ensemble dans OpenCTI : source → type → cible (cliquables, y compris quand une extrémité est elle-même une relation), marquages, libellés, description, début et fin d’observation, confiance, auteur, phases de kill chain, dates, identifiant STIX, relations qui la visent, conteneurs qui la citent ; boutons « Relations du même type dans l’explorateur » et « Rapports qui la citent ». Elle s’ouvre d’un clic sur une relation dans l’explorateur ou un widget Liste, et depuis la fiche d’une entité (bouton ⇄ à côté de chaque entité liée).
- Phrases en français : « les relations de type « uses », qui partent de modes opératoires et qui pointent vers des malwares… ».

### Filtres sur tous les attributs
- L’explorateur propose, pour chaque type, **tous les attributs qu’OpenCTI permet de filtrer** (`filterKeysSchema` de l’instance 6.7.7, copie embarquée `js/opencti-filters.js`, `npm run build:filters`) : opinion, notation, nombre d’observations, types de demande, couches de collecte, type de plateforme, résultat d’analyse, CVSS, CISA KEV, EPSS, échéance, empreintes…
- Saisie selon la nature du champ : date, nombre avec comparaison, Oui / Non, vocabulaire du type (catégorie propre à chaque type : sévérité des incidents ≠ des cas), texte.
- Libellés identiques à l’interface française d’OpenCTI (dictionnaire du front 6.7.7) ; ceux qu’OpenCTI ne traduit pas restent en anglais.
- Nouvelle condition **phase de kill chain** (techniques, malwares, outils, indicateurs, infrastructures, relations).

### Mock
- Relations : nom affiché « source ➡️ cible », recherche par mot-clé, conteneurs qui les citent ; requête `killChainPhases` ; filtres sur les booléens, nombres, dates de tout attribut, `hashes.*`, `computed_reliability`, `elementWithTargetTypes`.
- `npm run test:live` : 140 vérifications identiques, 11 écarts connus, aucun écart inattendu (avec trois nouveaux exemples : relations et vulnérabilités).

## 1.1.1 — 2026-12-09

### Jeu de données du mock complet
- **Tous les types d’objets d’OpenCTI 6.7.7** sont présents (au moins deux de chaque) : les 19 types d’entités, les 10 conteneurs (rapports, groupements, notes, opinions, données observées, cas d’incident, demandes d’information et de retrait, commentaires, tâches), les 5 identités, les 5 lieux et les 32 types d’observables (logiciels, fichiers, processus, trafic réseau, comptes, certificats, cartes de paiement, personas…).
- **Au moins une relation de chaque sorte autorisée** par OpenCTI (les 517 de la table de l’instance), y compris celles dont une extrémité est une relation (« la relation cible est située dans… »), plus des relations « liée à ».
- **Objets entièrement renseignés** : chaque attribut du type est rempli avec des valeurs des vocabulaires par défaut d’OpenCTI (première / dernière observation, confiance, auteur, marquages, libellés, phases de kill chain, CVSS 3 / 4 / 2, CWE, KEV et EPSS réels des CVE, tactiques ATT&CK réelles, coordonnées des lieux, empreintes des fichiers…). **Relations entièrement renseignées** : période (début ≤ fin), description, confiance, dates de création et de modification, auteur, marquages, phases de kill chain pour les techniques utilisées.
- Les objets et relations du scénario de démonstration (QuartzLoader…) gardent leurs valeurs ; seuls leurs attributs vides sont complétés.
- Le mock calcule le **nom affiché** comme OpenCTI (« Apache Log4j (2.14.1) » pour un logiciel, empreinte SHA-256 pour un fichier, « [T1078] Valid Accounts » pour une technique…) et renvoie les empreintes, les phases de kill chain et la source de données des composants.
- Vocabulaires : toutes les listes par défaut d’OpenCTI 6.7.7, avec le décompte des usages.
- Schéma du mock généré depuis le schéma GraphQL d’OpenCTI 6.7.7 (`npm run build:mock-schema`) ; table des relations lue sur l’instance (`npm run build:relations`, en JavaScript).

### Interface
- Les nouveaux types sont proposés dans les listes de types (opinions, données observées, demandes d’information et de retrait, commentaires, tâches, langues, sources et composants de données, analyses de code malveillant, systèmes, plateformes de sécurité, positions, zones, tous les observables), avec leurs attributs dans les widgets (opinion, notation, nombre d’observations, types de demande, couches de collecte, type de plateforme, résultat d’analyse…).

### Instance locale de test
- `tools/opencti-local/seed.js` charge tout le jeu : les champs envoyés sont lus sur l’instance (entrée de création de chaque type), les attributs qu’elle ignore sont posés ensuite, les relations et conteneurs sont créés dès que leur contenu existe.
- `npm run test:live` compare, pour chaque type, tous les attributs exposés par l’instance, et toutes les relations avec leurs dates. Sur une instance vide chargée par `seed.js` : 137 vérifications identiques, 11 écarts connus (date d’ajout à la plateforme, recherche plein texte, TLP:AMBER+STRICT, décompte des usages), aucun écart inattendu.

### Corrections
- Mock : les libellés des relations sont renvoyés (la liste était toujours vide).

## 1.1.0 — 2026-12-09

### Tableaux enregistrés sur le serveur
- **Plus rien dans le navigateur** : les tableaux sont enregistrés par `tools/serve.js` (`/api/dashboards`, fichier `data/dashboards.json`, option `--dashboards`), sous le compte OpenCTI de l’utilisateur (identifié par son jeton). Chacun les retrouve depuis n’importe quel poste.
- **Enregistrement automatique** de chaque modification (« ✓ Enregistré » à côté du titre) ; modification concurrente (autre onglet, autre poste) détectée : la version la plus récente est rechargée.
- **Public / privé** remplace la publication : un tableau public est le même objet, sans copie ; les modifications de l’auteur sont visibles aussitôt par les autres (relu à l’ouverture puis chaque minute), en lecture seule. Un administrateur OpenCTI peut rendre privé le tableau d’un autre.
- Reprise automatique des anciens tableaux publiés (`data/published-dashboards.json`) et, à la première connexion, des tableaux gardés dans le navigateur par une version précédente.
- Sans serveur ou sans jeton : tableaux en mémoire seulement, « ⚠ non enregistré » ; l’export / import JSON reste disponible.
- Sans `--target` (mock seul), un utilisateur unique « Utilisateur local ».

### Attributs selon le type d’entité
- **« Valeur retenue pour chaque … »** (répartition par entité liée) ne propose plus que les attributs du type de l’entité liée : pour un logiciel, son éditeur, sa version, le nom du produit, ses langues. Sans type précis, les attributs propres à certains types restent proposés, suivis des types concernés (« Éditeur (logiciels) »).
- Même règle pour **« Une valeur par »** (attributs des résultats), les **attributs du widget Attribut** et les **colonnes du widget Liste**. Un réglage déjà choisi qui ne s’applique plus au type reste affiché, signalé « sans objet ».
- Nouveaux attributs, pour tous les types pris en charge : phases de kill chain, systèmes d’exploitation, gravité CVSS3 / CVSS4, CISA KEV, CWE, type de motif et types d’indicateur, types d’infrastructure, de canal, de narratif, d’événement, de note, sévérité et priorité, sophistication et rôles des acteurs, capacités et langages des malwares, version de l’outil, type d’organisation, fiabilité, type MIME, RIR, type de compte, émetteur des certificats… Libellés de l’interface française d’OpenCTI 6.7.7.
- Les requêtes ont été validées contre le schéma GraphQL d’OpenCTI 6.7.7 ; le schéma du mock reprend ces types et ces champs.

### Confort
- Widgets : une modification qui ne change pas les requêtes ne réinterroge plus OpenCTI, pour tous les types et tous les réglages. Les requêtes GraphQL des widgets sont gardées en mémoire (même texte et mêmes variables → même réponse) jusqu’au prochain rafraîchissement (↻, « Rafraîchir le tableau », changement de mode ou d’URL) ; les périodes relatives gardent les bornes du dernier chargement. Les couleurs, la légende, les colonnes… ne font que redessiner ; les « valeurs affichées » remettent en forme les comptes déjà lus. Les widgets qui partagent une requête ne l’envoient qu’une fois. Sous le widget, « données en mémoire » remplace le nombre de requêtes quand rien n’a été envoyé.
- `tools/serve.js` : les fichiers de l’application sont revalidés à chaque chargement (`ETag`, `Cache-Control: no-cache`) ; le navigateur ne garde plus d’anciens scripts après une mise à jour.

## 1.0.0 — 2026-12-08

### Tableaux publiés
- **Publier** un tableau (menu Gérer ⋯) : visible par tous les utilisateurs du serveur `tools/serve.js`, en lecture seule. Mise à jour, retrait, copie locale et lien direct.
- `tools/serve.js` : API `/api/published`, authentifiée par le jeton OpenCTI de chaque utilisateur. Seuls l’auteur ou un administrateur OpenCTI peuvent modifier une publication. Stockage dans `data/published-dashboards.json` (`--published`).

### Éditeur de widget plus simple
- Mêmes sections numérotées, dans le même ordre, pour tous les types : Visualisation, Données, Une valeur par / Pays affichés / Axe du temps, Nombre affiché, Valeurs affichées, Affichage, Période, Taille.
- **Nombre affiché** remplace « Compter » partout, en un seul choix formulé avec les mots de la requête ; le calcul « nombre de liens » s’ouvre en dessous au lieu d’un second menu.
- « Répartir par » devient **Une valeur par** ; « Compter par » devient **Valeur retenue pour chaque entité liée**, sous le lien.
- « Date de référence » devient **Date du widget**, rangée avec la période ; pour les graphiques dans le temps, **Axe du temps** regroupe la date de l’axe et l’intervalle.
- Types de widget regroupés (Chiffre, Listes, Répartitions, Évolution dans le temps, Autre). Textes d’aide raccourcis.
- Les tableaux enregistrés s’ouvrent sans changement : seuls les libellés et la disposition changent.

### Recherche plus simple
- La page s’ouvre sur la seule recherche textuelle. **+ Ajouter un filtre** ouvre un menu cherchable ; chaque filtre s’ajoute à la demande et se retire d’un clic.
- Nouveau filtre **Type d’entité** (plusieurs types, avec le nombre de résultats de chacun) à la place des bulles de types.
- Nouveaux filtres **Lié à une entité** (secteur, pays, mode opératoire…) et **Contenu dans un rapport**, avec « exclure ».

### Couleurs de la carte
- **Palettes** : bleus du thème (par défaut), 15 palettes séquentielles et divergentes (ColorBrewer, viridis, magma, cividis…), ou personnalisée (2 ou 3 couleurs) ; **inverser**.
- **Répartition des valeurs** : intervalles égaux, quantiles (quartiles, quintiles, déciles…), seuils naturels de Jenks, logarithmique, dégradé continu, seuils personnalisés.
- Légende avec les bornes de chaque classe. Nouveau module `js/choro.js`.

### Confort
- Favicon (barres et loupe aux couleurs de l’application), intégré à la page : aucun fichier ni accès réseau.
- Éditeur de widget : changer un réglage ne fait plus remonter le panneau en haut (position de défilement et champ actif conservés).
- Champs à choix multiples : en quittant le champ (clic ailleurs, Tab), le texte de recherche s’efface et seules les bulles restent.
- Puces de marquage TLP : texte centré verticalement.

### Nouveautés
- **Relations citées dans les rapports** : nouvelle dimension « entité au bout d’une relation citée » pour la carte, les répartitions et la mesure « Compter ». Exemple : pays ciblés (`targets`) d’après les seules relations des rapports filtrés, au lieu des relations de toute la plateforme. La carte propose aussi les pays **contenus** dans les résultats.
- **Condition « Cite une relation… »** (`citesRelation`) : conteneurs qui citent une relation, avec source et cible en sous-requêtes. Exemple : rapports qui citent « mode opératoire → targets → France ».
- Mock : les conteneurs citent les relations entre les entités qu’ils contiennent (comme un import STIX).
- **Libellés, marquages, statuts, auteurs : est, commence par, contient, finit par** (`"match"`), dans l’explorateur et la Recherche, sans tenir compte de la casse ni des accents, exclusion et OU/ET comprises. **Critères sur l’objet** (`"props"`) : couleur (libellés, marquages, statuts), type et niveau de marquage, type d’auteur ; le nom peut être omis (ex. « un libellé bleu »). Aperçu des objets correspondants dans l’éditeur.
- **Répartitions : valeurs affichées.** Seulement / toutes sauf les valeurs dont le nom correspond à un motif, ou dont l’objet (libellé, marquage…) remplit des critères. Masquer « (aucun) », n premières valeurs avec « Autres ». Nouveaux attributs : type de marquage, type d’auteur.
- Mock : libellés préfixés (`apt:…`, `secteur:…`) et marquages PAP sur une partie des rapports.
- **OU / ET pour les champs à plusieurs valeurs** (libellés, marquages, alias, attributs à vocabulaire), dans l’explorateur et la Recherche : « au moins une » ou « toutes » (`"mode": "and"`).
- **Listes triées par ordre alphabétique** : types, champs, attributs de répartition et valeurs proposées (libellés, marquages, statuts, auteurs, entités…). Observables regroupés à la fin.
- Champs à bulles : cocher une valeur ne ferme plus la liste et ne vide plus la recherche saisie.
- **Compter les liens** (Nombre, répartitions, barres, courbes, aires, carte de chaleur) : option « Compter : leurs liens ». Chaque résultat compte pour le nombre d’entités qui lui sont liées, par une relation, par les conteneurs qui le citent ou par son contenu. Exemple : nombre de fois où un logiciel est lié à une vulnérabilité par `has`, au total, par éditeur ou par mois.
- **Observables** dans le constructeur de requêtes : logiciels, IPv4/IPv6, domaines, URL, fichiers, artefacts… (« Tous observables », « Toutes entités et observables »). Champs valeur, score, éditeur, version et CPE ; répartition par éditeur et par score. « Ouvrir dans OpenCTI » ouvre *Observations → Observables*. Le mock contient des logiciels liés à des CVE, des IP et des domaines.
- **Répartitions par conteneur et par entité contenue** (barres, anneau, liste de répartition…) : « conteneur qui les cite » et « entité contenue », en plus des relations. **Compter par** un attribut de l’entité liée (statut, libellé, marquage, auteur, type…). Exemples : nombre de rapports d’un statut qui citent chaque malware ; malwares par statut des rapports qui les citent.
- **Plusieurs termes** pour les recherches textuelles du constructeur (nom, alias, description, contenu principal…) : un terme par ligne, « au moins un » ou « tous les termes » (`"mode": "and"`), « aucun » pour les exclusions.
- **Copier / coller les valeurs** des champs à bulles : bouton ⧉ (une valeur par ligne) ; coller plusieurs lignes ajoute une bulle par valeur.
- **Dupliquer une condition** juste en dessous (bouton ⧉).
- **Déplacer les conditions** du constructeur de requêtes : glisser-déposer par la poignée ⠿ ou menu ⇅ (monter, descendre, vers un groupe, sortir du groupe, nouveau groupe), à l’intérieur d’un même bloc de requête.
- **Statut du workflow** (rapports, et tout type pour lequel un workflow est configuré dans OpenCTI) :
  - condition « Statut » dans le constructeur de requêtes (`{ "status": ["NEW", "IN_PROGRESS"] }`, exclusion possible). Les noms de modèles sont résolus en identifiants de modèle et envoyés sur `workflow_id` : un même filtre couvre les statuts de tous les types ;
  - filtre « Statuts » dans la Recherche, statut affiché sur les résultats, la fiche entité et les tableaux de résultats ;
  - widgets : répartition par statut, attribut « Statut ».
- **Texte dans la description et le contenu principal** (onglet Contenu d’OpenCTI) :
  - constructeur : champ « Contenu principal », opérateurs « contient le texte » / « ne contient pas le texte » pour ces deux champs ;
  - Recherche : filtre « Texte (description, contenu) » ; la fiche entité affiche le contenu principal (en texte brut).
- **Widget Liste** :
  - colonnes au choix et dans l’ordre voulu (éditeur du widget), tri par clic sur l’en-tête ;
  - toutes les entités de la requête, au lieu des seules lignes qui tenaient dans la hauteur du widget : les lignes sont ajoutées au fil du défilement. Même chose pour la Chronologie (60 entités au plus jusqu’ici) ;
  - sélection par cases à cocher et **Ouvrir dans OpenCTI ↗** : page de liste **du type** (ex. *Analyses → Rapports*) filtrée sur la sélection, avec les actions en masse propres au type (statut…) ; un bouton par type si la sélection est mélangée, *Données → Entités* pour les types sans page dédiée (par lots de 150).

### Corrections
- Carte et répartitions par entité liée : « Compter » devient **« Nombre affiché pour chaque pays / valeur »**, avec des choix explicites (nombre de rapports qui citent une relation vers ce pays, nombre de relations citées, autre calcul avancé), sans répéter les réglages du lien. « Pays à colorer » devient « Pays affichés : leur lien avec les résultats ».
- **Compter : leurs liens** sur une carte ou une répartition par entité liée : le réglage reprend désormais le lien de la répartition, au lieu de « relations des résultats », qui donnait 0 pour des rapports. Sur la carte, la mesure ne pondérait plus chaque rapport par l’ensemble de ses pays : avec le même lien, elle compte les relations citées vers chaque pays. Avertissement « aucun lien trouvé » quand la mesure vaut 0 partout.
- Échap dans une liste à bulles de l’éditeur de widget fermait tout l’éditeur.
- Recherche dans les marquages (et les statuts) : sans effet sur une vraie instance ; la liste est maintenant filtrée dans le navigateur.
- Phrase en français : les termes exclus d’une recherche plein texte (« ne contient pas le texte … ni … ») n’étaient pas entre guillemets.
- Copier dans le presse-papiers fonctionne aussi sur une page en `http://` ouverte depuis un autre poste (le navigateur y refuse l’API presse-papiers).
- **Ouvrir dans OpenCTI, actions en masse appliquées à toutes les entités du type** : avec « tout sélectionner », OpenCTI retirait le filtre `ids` de la tâche en masse. Le statut, les libellés ou l’ajout à un groupement visaient alors tous les rapports, ou toutes les entités sur *Données → Entités*. Les liens filtrent désormais sur `internal_id`, une clé conservée dans les tâches.
- « Description contient … » ne trouvait rien sur une vraie instance : OpenCTI cherche `contains` dans le sous-champ `.keyword`, absent pour la description. Ces conditions passent désormais par l’opérateur plein texte `search`. Le mock reproduit ce comportement d’OpenCTI.

### Autres
- Explorateur : même tableau pour les résultats (tous les résultats au lieu de 500, tri, sélection vers OpenCTI, clic sur une ligne).

## 0.2.3 — 2026-12-08

### Corrections
- « Enregistrer comme widget » depuis l’explorateur, sans être passé par l’onglet Tableaux de bord depuis l’ouverture de la page : l’éditeur du widget ne s’ouvrait pas.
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
