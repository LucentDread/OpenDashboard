# Instance OpenCTI 6.7.7 locale (tests)

Une vraie instance OpenCTI chargée avec **le même jeu de données que le mock** (`js/mock-data.js`), pour comparer le comportement du mock et celui d'OpenCTI.

Prérequis : Docker avec Compose, environ 6 Go de RAM libres, `vm.max_map_count ≥ 262144` (Elasticsearch).

```bash
cd tools/opencti-local
cp .env.example .env               # puis remplacer les « changeme » (le jeton doit être un UUID)
docker compose up -d --wait        # 2 à 3 min au premier démarrage
cd ../..
node tools/opencti-local/seed.js   # charge le jeu du mock (environ 10 s, idempotent)
npm run test:live                  # compare le mock et l'instance
```

- Interface OpenCTI : <http://localhost:8088> (identifiants : `OPENCTI_ADMIN_EMAIL` / `OPENCTI_ADMIN_PASSWORD` du `.env`). Elle n'écoute que sur 127.0.0.1.
- OpenDashboard branché sur l'instance : `node tools/serve.js --target http://localhost:8088`, puis <http://localhost:8080>, Réglages → « Instance OpenCTI », URL vide, jeton `OPENCTI_ADMIN_TOKEN`.
- Repartir de zéro : `docker compose down -v`, puis `up` et `seed.js`.
- Arrêter sans perdre les données : `docker compose stop`.

`minio/minio` n'est plus publié sur Docker Hub : le compose utilise le fork communautaire `pgsty/minio`, avec le même binaire.

## Ce que fait le chargement

`seed.js` exécute `OD.mockData.build()` et recrée tout le jeu par l'API GraphQL : libellés, valeurs de vocabulaire manquantes, auteurs, entités (avec `created`, `confidence`, marquages, libellés, auteur), relations, contenu des rapports et du grouping, favoris de l'admin. Les marquages TLP sont ceux d'OpenCTI.

## Ce que compare `tests/live-compare.js`

Mêmes appels au moteur des deux côtés, avec comparaison par nom (les identifiants diffèrent forcément) et une date du jour figée :

- attributs de chaque entité, par type, et l'ensemble des relations ;
- les requêtes d'exemple de l'explorateur ;
- chaque widget des tableaux par défaut, en « toutes dates » et en « 6 derniers mois » ;
- la recherche plein texte et ses facettes, la fiche entité ;
- les suggestions (libellés, marquages, auteurs, vocabulaires et leurs usages).

Écarts attendus, signalés « connu » :

| Écart | Raison |
|---|---|
| période sur `created_at` | sur l'instance, c'est la date du chargement (non modifiable par l'API) |
| recherche « CVE-2021 » | le mock fait un « contient » ; OpenCTI fait une recherche Elasticsearch par mots (CVE, 2021…) |
| marquages proposés | OpenCTI a aussi TLP:AMBER+STRICT et les PAP |

`--verbose` affiche les deux valeurs complètes pour chaque écart.
