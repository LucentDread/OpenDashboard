/*
 * OpenDashboard — moteur de requêtes en profondeur sur l'API GraphQL d'OpenCTI.
 *
 * OpenCTI sait filtrer une liste d'entités avec un FilterGroup (ET/OU imbriqués),
 * mais un filtre ne peut pas porter sur le résultat d'une autre recherche.
 * Le moteur comble ce manque : chaque sous-requête est exécutée d'abord, son
 * résultat (une liste d'identifiants) est réinjecté comme filtre natif dans la
 * requête parente. La requête finale reste un unique FilterGroup OpenCTI.
 *
 * ---------------------------------------------------------------------------
 * DSL (JSON)
 * ---------------------------------------------------------------------------
 * Requête :  { "type": "Intrusion-Set" | ["Malware","Tool"], "where": Condition?, "search": "texte"? }
 *
 * Condition :
 *   { "all": [Condition, ...] }                       ET
 *   { "any": [Condition, ...] }                       OU
 *   { "field": "name", "op": "contains", "value": "X" }
 *        champ natif OpenCTI (name, description, alias, confidence, created,
 *        published, report_types, x_mitre_id, ...). value peut être une liste.
 *        op : eq, not_eq, contains, not_contains, starts_with, ends_with,
 *             gt, gte, lt, lte, nil, not_nil, search
 *        search : plein texte (champ analysé) — un mot = mots qui commencent ainsi,
 *        plusieurs mots = l'expression exacte. Pour description et content
 *        (contenu principal), contains / not_contains sont traduits en search :
 *        OpenCTI cherche « contains » dans le sous-champ keyword, absent pour la
 *        description et limité à 512 caractères pour le contenu.
 *   { "label": ["ransomware"], "op": "eq" }           libellés (résolus en id)
 *   { "author": ["CERT-Lumen"] }                      auteur (createdBy, résolu en id)
 *   { "marking": ["TLP:RED"], "op": "eq" }            marquage (résolu en id)
 *   { "status": ["NEW", "IN_PROGRESS"] }               statut du workflow, par nom de modèle
 *        (résolu en id de modèle ; OpenCTI accepte l'id de modèle comme valeur de
 *        workflow_id et le traduit en statuts de chaque type)
 *   { "relatedTo": Requête, "relationship": ["uses"], "direction": "out" | "in" | "both" }
 *        l'entité a une relation avec un résultat de la sous-requête.
 *        relationship est facultatif. direction : "out" = l'entité est la source
 *        (entité → résultat), "in" = l'entité est la cible, "both" (défaut) = peu importe.
 *   { "containedIn": Requête }                         l'entité figure dans un conteneur
 *                                                      (rapport, grouping…) résultat de la sous-requête
 *   { "contains": Requête }                            (conteneurs) contient un résultat de la sous-requête
 *   { "ids": ["…"] }                                   identifiants explicites
 *   { "killChainPhase": ["initial-access"] }           phase de kill chain (par nom, résolue en id)
 *   Toute condition accepte "negate": true pour les clés à base d'ids.
 *
 * Relations : { "type": "stix-core-relationship", "where": Condition? } cherche les relations
 * elles-mêmes (page Relations d'OpenCTI). Conditions propres aux relations :
 *   { "relationshipType": ["uses", "targets"] }        type de relation
 *   { "from": Requête }  { "to": Requête }  { "fromOrTo": Requête }
 *        source, cible, ou l'une des deux extrémités : résultat d'une sous-requête ; sans
 *        condition, seul le type est envoyé (fromTypes, toTypes, elementWithTargetTypes).
 * plus les attributs (start_time, stop_time, confidence, created, description…), libellés,
 * marquages, auteur, phase de kill chain et « contenu dans » (conteneurs qui citent la relation).
 * Une sous-requête de relations sert aussi aux conteneurs : { "contains": { "type": "stix-core-relationship", … } }.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  if (!OD.LABELS && typeof require === 'function') require('./labels.js');
  if (!OD.filterKeys && typeof require === 'function') require('./opencti-filters.js');
  const L = (k, t) => OD.LABELS.label(k, t);

  const NONE = '00000000-0000-0000-0000-000000000000';

  // Champs longs (format « text » ou contenu HTML) : recherche plein texte seulement.
  const TEXT_FIELDS = new Set(['description', 'content']);
  // Valeur pour l'opérateur search d'OpenCTI (processSearch) : un mot simple (lettres, chiffres)
  // reste un préfixe (« loader » trouve « loaders ») ; tout le reste (plusieurs mots, tirets,
  // apostrophes…) devient une expression exacte entre guillemets. Sans guillemets, l'analyseur
  // découpe « Mark-of-the-Web » en mots trouvés séparément (« of » suffirait).
  function searchValue(v) {
    const s = String(v ?? '').trim();
    if (!s || s.includes('"') || /^[\p{L}\p{N}_]+$/u.test(s)) return s;
    return `"${s}"`;
  }

  // ---------------------------------------------------------------------------
  // Transport : vraie instance OpenCTI ou mock, avec journal des requêtes
  // ---------------------------------------------------------------------------
  class Transport {
    constructor() {
      this.mode = 'mock';
      this.url = '';
      this.relay = false; // page servie par tools/serve.js : /graphql toujours sur la même origine
      this.token = '';
      this.mock = null;
      this.log = [];
      this.listeners = new Set();
    }

    configure({ mode, url, token, mock, relay }) {
      if (mode) this.mode = mode;
      if (relay !== undefined) this.relay = !!relay;
      if (url !== undefined) this.url = url;
      if (token !== undefined) this.token = token;
      if (mock) this.mock = mock;
    }

    onLog(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }

    async request(query, variables = {}, label = '') {
      const entry = { id: this.log.length + 1, label, query: query.trim(), variables, start: performance.now(), status: 'pending' };
      this.log.unshift(entry);
      if (this.log.length > 200) this.log.pop();
      this.listeners.forEach((fn) => fn(entry));
      try {
        let payload;
        if (this.mode === 'mock') {
          if (!this.mock) throw new Error('Le mock n’est pas encore chargé.');
          payload = await this.mock.execute(query, variables);
        } else {
          // URL vide : même origine que la page (page servie par le reverse proxy devant OpenCTI ou par tools/serve.js).
          // Relais : l’URL des Réglages est ignorée, la page appelle son propre serveur.
          const sameOrigin = this.relay || (!this.url && typeof location !== 'undefined' && /^https?:$/.test(location.protocol));
          if (!sameOrigin && !this.url) throw new Error('URL OpenCTI manquante (Réglages).');
          const endpoint = (sameOrigin ? '' : this.url.replace(/\/+$/, '')) + '/graphql';
          let res;
          try {
            res = await fetch(endpoint, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', ...(this.token ? { Authorization: `Bearer ${this.token}` } : {}) },
              body: JSON.stringify({ query, variables }),
            });
          } catch (e) {
            const here = typeof location !== 'undefined' ? location.origin : '';
            let there = endpoint;
            try { there = new URL(endpoint, typeof location !== 'undefined' ? location.href : undefined).origin; } catch { /* URL invalide */ }
            if (here && there !== here) {
              throw new Error(`Appel bloqué par le navigateur (CORS) : la page est sur ${here === 'null' ? 'file://' : here}, l’API sur ${there}. `
                + 'Servez la page par le même serveur qu’OpenCTI ou par tools/serve.js, et laissez l’URL vide dans Réglages.');
            }
            throw new Error(`Serveur injoignable (${endpoint}) : ${e.message}`);
          }
          if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
          payload = await res.json();
        }
        if (payload.errors && payload.errors.length) {
          throw new Error(payload.errors.map((e) => e.message).join(' | '));
        }
        entry.status = 'ok';
        entry.response = payload.data;
        return payload.data;
      } catch (err) {
        entry.status = 'error';
        entry.error = err.message || String(err);
        throw err;
      } finally {
        entry.ms = Math.round(performance.now() - entry.start);
        this.listeners.forEach((fn) => fn(entry));
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Fragments GraphQL
  // ---------------------------------------------------------------------------
  const DISPLAY_FIELDS = `
    id
    standard_id
    entity_type
    parent_types
    created_at
    updated_at
    representative { main secondary }
    createdBy { id name entity_type }
    objectLabel { id value color }
    objectMarking { id definition definition_type x_opencti_color }
    ... on StixDomainObject { created modified confidence status { id template { id name color } } }
    ... on StixCoreObject {
      ... on StixCyberObservable { observable_value x_opencti_score x_opencti_description }
      ... on Software { software_name: name version vendor cpe x_opencti_product languages }
      ... on StixFile { mime_type }
      ... on AutonomousSystem { rir }
      ... on UserAccount { account_type }
      ... on X509Certificate { issuer is_self_signed signature_algorithm }
    }
    ... on Report { name description published report_types x_opencti_reliability }
    ... on Grouping { name description context }
    ... on Note { attribute_abstract note_types likelihood }
    ... on Opinion { opinion explanation }
    ... on ObservedData { name first_observed last_observed number_observed }
    ... on CaseIncident { name description severity priority response_types }
    ... on CaseRfi { name description severity priority information_types }
    ... on CaseRft { name description severity priority takedown_types }
    ... on Feedback { name description rating }
    ... on Task { name description due_date }
    ... on IntrusionSet { name description aliases first_seen last_seen primary_motivation secondary_motivations resource_level }
    ... on ThreatActorGroup { name description aliases first_seen last_seen threat_actor_types primary_motivation secondary_motivations resource_level sophistication roles }
    ... on ThreatActorIndividual { name description aliases first_seen last_seen threat_actor_types primary_motivation secondary_motivations resource_level sophistication roles gender marital_status eye_color hair_color }
    ... on Campaign { name description aliases first_seen last_seen }
    ... on Malware { name description aliases malware_types is_family architecture_execution_envs implementation_languages capabilities killChainPhases { id phase_name } }
    ... on Tool { name description aliases tool_types tool_version killChainPhases { id phase_name } }
    ... on AttackPattern { name description x_mitre_id x_mitre_platforms killChainPhases { id phase_name } }
    ... on Vulnerability { name description x_opencti_cvss_base_score x_opencti_cvss_base_severity x_opencti_cvss_v4_base_severity x_opencti_cisa_kev x_opencti_cwe }
    ... on Indicator { name description pattern_type indicator_types x_opencti_main_observable_type x_opencti_detection x_opencti_score indicator_platforms: x_mitre_platforms killChainPhases { id phase_name } }
    ... on Infrastructure { name description aliases infrastructure_types first_seen last_seen killChainPhases { id phase_name } }
    ... on Incident { name description aliases first_seen last_seen incident_type severity source }
    ... on Channel { name description aliases channel_types }
    ... on Narrative { name description aliases narrative_types }
    ... on Event { name description aliases event_types }
    ... on Country { name description x_opencti_aliases latitude longitude }
    ... on Sector { name description x_opencti_reliability }
    ... on Organization { name description x_opencti_organization_type x_opencti_reliability }
    ... on Individual { name description x_opencti_reliability }
    ... on System { name description x_opencti_reliability }
    ... on SecurityPlatform { name description security_platform_type }
    ... on Region { name description latitude longitude }
    ... on City { name description latitude longitude }
    ... on AdministrativeArea { name description latitude longitude }
    ... on Position { name description latitude longitude }
    ... on CourseOfAction { name description x_mitre_id }
    ... on Language { name aliases }
    ... on DataSource { name description aliases collection_layers }
    ... on DataComponent { name description aliases }
    ... on MalwareAnalysis { result_name product result submitted }
  `;

  const Q_OBJECTS = (fields) => `
    query ODStixCoreObjects($types: [String], $filters: FilterGroup, $search: String, $first: Int, $after: ID) {
      stixCoreObjects(types: $types, filters: $filters, search: $search, first: $first, after: $after) {
        edges { node { ${fields} } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;

  const Q_CONTAINERS_OBJECTS = `
    query ODContainersObjects($filters: FilterGroup, $search: String, $first: Int, $after: ID, $objectTypes: [String], $objectsFirst: Int) {
      containers(filters: $filters, search: $search, first: $first, after: $after) {
        edges { node {
          id entity_type representative { main }
          objects(types: $objectTypes, first: $objectsFirst) {
            edges { node { ... on StixCoreObject { id entity_type } ... on StixCoreRelationship { id entity_type } } }
            pageInfo { endCursor hasNextPage globalCount }
          }
        } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;

  // ---------------------------------------------------------------------------
  // Relations comme résultat (page Relations d'OpenCTI)
  // ---------------------------------------------------------------------------
  const REL = 'stix-core-relationship';
  const isRelQuery = (q) => asList(q && q.type).includes(REL);
  // Extrémité d'une relation : une entité, un observable, ou une autre relation
  const REL_END = '... on StixCoreObject { id entity_type representative { main } } ... on StixCoreRelationship { id entity_type relationship_type representative { main } }';
  const REL_FIELDS = `
    id standard_id entity_type parent_types relationship_type created_at updated_at
    created modified confidence start_time stop_time description
    representative { main secondary }
    createdBy { id name entity_type }
    objectLabel { id value color }
    objectMarking { id definition definition_type x_opencti_color }
    killChainPhases { id phase_name kill_chain_name }
    from { ${REL_END} }
    to { ${REL_END} }
  `;
  const Q_RELS = (fields) => `
    query ODStixCoreRelationshipsList($filters: FilterGroup, $search: String, $first: Int, $after: ID) {
      stixCoreRelationships(filters: $filters, search: $search, first: $first, after: $after) {
        edges { node { ${fields} } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;

  const Q_CONTAINER_OBJECTS_PAGE = `
    query ODContainerObjectsPage($id: String, $objectTypes: [String], $first: Int, $after: ID) {
      container(id: $id) {
        id
        objects(types: $objectTypes, first: $first, after: $after) {
          edges { node { ... on StixCoreObject { id entity_type } ... on StixCoreRelationship { id entity_type } } }
          pageInfo { endCursor hasNextPage globalCount }
        }
      }
    }`;

  const Q_RELATIONSHIPS = `
    query ODRelationships($fromOrToId: [String], $fromId: [String], $toId: [String], $relationship_type: [String], $first: Int, $after: ID) {
      stixCoreRelationships(fromOrToId: $fromOrToId, fromId: $fromId, toId: $toId, relationship_type: $relationship_type, first: $first, after: $after) {
        edges { node {
          id relationship_type
          from { ... on StixCoreObject { id entity_type } }
          to { ... on StixCoreObject { id entity_type } }
        } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;

  const END = `... on StixCoreObject { id entity_type representative { main } } ... on Country { x_opencti_aliases }`;
  const Q_REL_DIST_OF = (ends) => `
    query ODRelDistribution($fromOrToId: [String], $fromId: [String], $toId: [String], $relationship_type: [String], $fromTypes: [String], $toTypes: [String], $first: Int, $after: ID) {
      stixCoreRelationships(fromOrToId: $fromOrToId, fromId: $fromId, toId: $toId, relationship_type: $relationship_type, fromTypes: $fromTypes, toTypes: $toTypes, first: $first, after: $after) {
        edges { node { id relationship_type from { ${ends} } to { ${ends} } } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;
  const Q_REL_DIST = Q_REL_DIST_OF(END);
  // Répartitions par entité liée : champs de l'entité liée (attributs si on compte par attribut).
  const LINK_LIGHT = `${END}`;
  const LINK_FULL = `... on StixCoreObject { ${DISPLAY_FIELDS} } ... on Country { x_opencti_aliases }`;
  const Q_REL_DIST_FULL = Q_REL_DIST_OF(LINK_FULL);
  // Sous un conteneur, pas de fragment Country (un conteneur n'est jamais un pays).
  const CONT_LIGHT = 'id entity_type representative { main }';
  const CONT_FULL = `... on StixCoreObject { ${DISPLAY_FIELDS} }`;
  const Q_OBJ_CONTAINERS = (fields) => `
    query ODObjectsContainers($filters: FilterGroup, $first: Int, $after: ID, $containerTypes: [String!], $containersFirst: Int) {
      stixCoreObjects(filters: $filters, first: $first, after: $after) {
        edges { node { id containers(first: $containersFirst, entityTypes: $containerTypes) {
          edges { node { ${fields} } }
          pageInfo { globalCount }
        } } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;
  const Q_CONT_OBJECTS = (fields) => `
    query ODContainersObjectsFull($filters: FilterGroup, $first: Int, $after: ID, $objectTypes: [String], $objectsFirst: Int) {
      containers(filters: $filters, first: $first, after: $after) {
        edges { node { id objects(types: $objectTypes, first: $objectsFirst) {
          edges { node { ${fields} } }
          pageInfo { endCursor hasNextPage globalCount }
        } } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;
  const Q_CONT_OBJECTS_PAGE = (fields) => `
    query ODContainerObjectsFullPage($id: String, $objectTypes: [String], $first: Int, $after: ID) {
      container(id: $id) { id objects(types: $objectTypes, first: $first, after: $after) {
        edges { node { ${fields} } }
        pageInfo { endCursor hasNextPage globalCount }
      } }
    }`;
  const Q_BOOKMARKS = `
    query ODBookmarks($types: [String], $first: Int) {
      bookmarks(types: $types, first: $first) { edges { node { ${DISPLAY_FIELDS} } } }
    }`;
  const Q_SEARCH = `
    query ODSearch($search: String, $types: [String], $filters: FilterGroup, $orderBy: StixCoreObjectsOrdering, $orderMode: OrderingMode, $first: Int, $after: ID) {
      stixCoreObjects(search: $search, types: $types, filters: $filters, orderBy: $orderBy, orderMode: $orderMode, first: $first, after: $after) {
        edges { node { ${DISPLAY_FIELDS} } }
        pageInfo { endCursor hasNextPage globalCount }
      }
    }`;
  const Q_FACETS = `
    query ODSearchFacets($search: String, $types: [String], $filters: FilterGroup, $field: String!, $operation: StatsOperation!, $limit: Int) {
      stixCoreObjectsDistribution(search: $search, types: $types, filters: $filters, field: $field, operation: $operation, limit: $limit) { label value }
    }`;
  const Q_ENTITY = `
    query ODEntity($id: String!) { stixCoreObject(id: $id) { ${DISPLAY_FIELDS} ... on Report { content } ... on Grouping { content } } }`;
  // Fiche d'une relation (vue d'ensemble d'une relation dans OpenCTI)
  const Q_RELATION = `
    query ODRelation($id: String!) { stixCoreRelationship(id: $id) { ${REL_FIELDS} } }`;
  const Q_ENTITY_RELS = `
    query ODEntityRelationships($fromOrToId: [String], $first: Int) {
      stixCoreRelationships(fromOrToId: $fromOrToId, first: $first) {
        edges { node { id relationship_type confidence start_time stop_time created from { ${END} } to { ${END} } } }
        pageInfo { globalCount }
      }
    }`;
  const Q_ENTITY_CONTAINERS = `
    query ODEntityContainers($filters: FilterGroup, $first: Int) {
      containers(filters: $filters, first: $first) {
        edges { node { id entity_type representative { main } ... on Report { published } created objectMarking { id definition } } }
        pageInfo { globalCount }
      }
    }`;

  const Q_LABELS = `
    query ODLabels($filters: FilterGroup, $first: Int) {
      labels(filters: $filters, first: $first) { edges { node { id value color } } }
    }`;

  const Q_REL_MAPPING = `query ODRelationsMapping { schemaRelationsTypesMapping { key values } }`;

  const COLLATOR = new Intl.Collator('fr', { sensitivity: 'base', numeric: true });
  // Conditions sur des objets nommés : champ du nom, clé de filtre OpenCTI sur l'entité.
  const NAMED = {
    label: { field: 'value', filterKey: 'objectLabel', label: 'Libellés', one: 'libellé', props: ['color'] },
    marking: { field: 'definition', filterKey: 'objectMarking', label: 'Marquages', one: 'marquage', props: ['type', 'color', 'level'] },
    status: { field: 'name', filterKey: 'workflow_id', label: 'Statuts', one: 'statut', props: ['color'] },
    author: { field: 'name', filterKey: 'createdBy', label: 'Auteurs', one: 'auteur', props: ['type'] },
    killChainPhase: { field: 'phase_name', filterKey: 'killChainPhases', label: 'Phases de kill chain', one: 'phase de kill chain', props: [] },
  };
  const normColor = (c) => String(c || '').trim().toLowerCase().replace(/^#?/, '#');
  /**
   * Critères sur un objet nommé :
   *   color : ['#c62828', …]          couleur (libellés, marquages, statuts)
   *   type  : ['TLP', 'PAP'] | ['Organization', …]   type de marquage | type d'auteur
   *   level : { op: 'gte' | 'lte' | 'eq', value: 3 }   niveau du marquage (x_opencti_order)
   */
  function matchProps(kind, n, props = {}) {
    const colors = asList(props.color).map(normColor);
    if (colors.length && !colors.includes(normColor(n.color ?? n.x_opencti_color))) return false;
    const types = asList(props.type).map(fold);
    if (types.length && !types.includes(fold(kind === 'marking' ? n.definition_type : n.entity_type))) return false;
    const lv = props.level;
    if (lv && lv.value !== '' && lv.value != null) {
      const o = Number(n.x_opencti_order), v = Number(lv.value);
      if (!(lv.op === 'gte' ? o >= v : lv.op === 'lte' ? o <= v : o === v)) return false;
    }
    return true;
  }
  function describeProps(kind, props = {}) {
    const out = [];
    if (asList(props.color).length) out.push(`couleur ${asList(props.color).join(' / ')}`);
    if (asList(props.type).length) out.push(`type ${asList(props.type).join(' / ')}`);
    if (props.level && props.level.value !== '' && props.level.value != null) out.push(`niveau ${{ gte: '≥', lte: '≤', eq: '=' }[props.level.op] || '='} ${props.level.value}`);
    return out;
  }
  const MATCH_LABEL = { eq: 'est', starts_with: 'commence par', contains: 'contient', ends_with: 'finit par' };
  /** Comparaison de texte insensible à la casse et aux accents. */
  const fold = (x) => String(x ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  function matchText(value, term, match = 'eq') {
    const a = fold(value), b = fold(term);
    switch (match) {
      case 'starts_with': return a.startsWith(b);
      case 'contains': return a.includes(b);
      case 'ends_with': return a.endsWith(b);
      default: return a === b;
    }
  }
  const Q_SUGGEST = {
    label: `query ODSuggestLabels($search: String, $first: Int) {
      labels(search: $search, first: $first) { edges { node { id value color } } } }`,
    marking: `query ODSuggestMarkings($search: String, $first: Int) {
      markingDefinitions(search: $search, first: $first) { edges { node { id definition x_opencti_color } } } }`,
    author: `query ODSuggestAuthors($search: String, $first: Int, $types: [String]) {
      identities(search: $search, first: $first, types: $types) { edges { node { id name entity_type } } } }`,
    entity: `query ODSuggestEntities($search: String, $first: Int, $types: [String]) {
      stixCoreObjects(search: $search, first: $first, types: $types) { edges { node { id entity_type representative { main } } } } }`,
    status: `query ODSuggestStatus($search: String, $first: Int) {
      statusTemplates(search: $search, first: $first, orderBy: name, orderMode: asc) { edges { node { id name color } } } }`,
    killChainPhase: `query ODSuggestKillChainPhases($search: String, $first: Int) {
      killChainPhases(search: $search, first: $first) { edges { node { id phase_name kill_chain_name x_opencti_order } } } }`,
    vocabulary: `query ODSuggestVocabulary($search: String, $first: Int, $category: VocabularyCategory) {
      vocabularies(search: $search, first: $first, category: $category) { edges { node { id name description usages } } } }`,
  };

  // Modèles de statut (« NEW », « IN_PROGRESS »…) : communs à tous les types d'entité.
  // statusTemplates n'accepte pas de filtre : on les lit tous (quelques dizaines au plus).
  const Q_STATUS_TEMPLATES = `
    query ODStatusTemplates($first: Int) {
      statusTemplates(first: $first) { edges { node { id name color } } }
    }`;

  const Q_KILL_CHAIN_PHASES = `
    query ODKillChainPhases($first: Int) {
      killChainPhases(first: $first) { edges { node { id phase_name kill_chain_name x_opencti_order } } }
    }`;

  const Q_MARKINGS = `
    query ODMarkings($filters: FilterGroup, $first: Int) {
      markingDefinitions(filters: $filters, first: $first) { edges { node { id definition definition_type x_opencti_color x_opencti_order } } }
    }`;

  // ---------------------------------------------------------------------------
  // Helpers DSL
  // ---------------------------------------------------------------------------
  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
  const fg = (mode, filters = [], filterGroups = []) => ({ mode, filters, filterGroups });
  /** Une condition (ou un groupe) contient-elle au moins un critère ? */
  const hasConds = (w) => !!w && (Array.isArray(w.all) || Array.isArray(w.any) ? (w.all || w.any).some(hasConds) : Object.keys(w).length > 0);
  /** Sous-requête réduite à un type (ni condition ni mot-clé) : envoyée telle quelle (fromTypes…). */
  const plainQuery = (q) => !q.search && !hasConds(q.where) && !isRelQuery(q);
  /**
   * Condition qui dépend d'une sous-requête (« jointure ») → { kind, inner } ; null sinon.
   * inner : la sous-requête dont les identifiants servent au filtre.
   */
  function joinOf(c, types) {
    if (!c || typeof c !== 'object' || c.all || c.any) return null;
    if (c.contains) return { kind: 'contains', inner: c.contains };
    if (c.relatedTo) return { kind: 'relatedTo', inner: c.relatedTo };
    if (c.containedIn) return { kind: 'containedIn', inner: c.containedIn };
    for (const end of ['from', 'to', 'fromOrTo']) if (c[end] && !plainQuery(c[end])) return { kind: end, inner: c[end] };
    // OpenCTI n'a pas de « not_search » : on cherche les entités qui contiennent le texte,
    // puis on les exclut par identifiant.
    if (c.field && TEXT_FIELDS.has(c.field) && (c.op === 'not_contains' || (c.negate && ['search', 'contains'].includes(c.op)))) {
      return { kind: 'self', inner: { type: types && types.length ? types : 'Stix-Domain-Object', where: { field: c.field, op: 'search', value: c.value } } };
    }
    return null;
  }
  // Motifs de texte évaluables dans le navigateur : opérateur et champs lus par DISPLAY_FIELDS.
  const PATTERN_OPS = new Set(['contains', 'not_contains', 'starts_with', 'not_starts_with', 'ends_with', 'not_ends_with']);
  const PATTERN_FIELDS = new Set(['name', 'aliases', 'x_opencti_aliases', 'x_mitre_id', 'observable_value']);
  const isPattern = (c) => !!c && PATTERN_FIELDS.has(c.field) && PATTERN_OPS.has(c.op);
  /** La condition (ou un de ses groupes, hors sous-requêtes) contient-elle un motif de texte ? */
  const hasPattern = (c) => !!c && typeof c === 'object' && (c.all || c.any ? (c.all || c.any).some(hasPattern) : isPattern(c));
  function patternValue(n, field) {
    if (field === 'name') return n.name ?? n.software_name;
    if (field === 'aliases' || field === 'x_opencti_aliases') return n.aliases ?? n.x_opencti_aliases;
    return n[field];
  }
  const groupOf = (compiled) => fg('and', compiled.filter((r) => !r.group).map((r) => r.filter), compiled.filter((r) => r.group).map((r) => r.group));

  // ---------------------------------------------------------------------------
  // Types abstraits → types concrets (pour croiser avec la table des relations)
  // ---------------------------------------------------------------------------
  const CONTAINERS = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'];
  const IDENTITIES = ['Individual', 'Organization', 'Sector', 'System', 'SecurityPlatform'];
  const LOCATIONS = ['City', 'Country', 'Region', 'Position', 'Administrative-Area'];
  const THREAT_ACTORS = ['Threat-Actor-Group', 'Threat-Actor-Individual'];
  const SDOS = ['Attack-Pattern', 'Campaign', 'Course-Of-Action', 'Indicator', 'Infrastructure', 'Intrusion-Set', 'Malware', 'Tool',
    'Vulnerability', 'Incident', 'Event', 'Channel', 'Narrative', 'Language', 'Data-Component', 'Data-Source', 'Malware-Analysis',
    ...CONTAINERS, ...IDENTITIES, ...LOCATIONS, ...THREAT_ACTORS];
  // Observables (Stix-Cyber-Observable) d'OpenCTI 6.7.7
  const SCOS = ['Software', 'IPv4-Addr', 'IPv6-Addr', 'Domain-Name', 'Hostname', 'Url', 'StixFile', 'Email-Addr', 'Email-Message', 'Autonomous-System', 'Mac-Addr', 'Windows-Registry-Key', 'Artifact', 'Directory', 'Process', 'Network-Traffic', 'User-Account', 'User-Agent', 'Mutex', 'X509-Certificate', 'Cryptocurrency-Wallet', 'Cryptographic-Key', 'Bank-Account', 'Credential', 'Payment-Card', 'Phone-Number', 'Text', 'Tracking-Number', 'Media-Content', 'Persona', 'Email-Mime-Part-Type', 'Windows-Registry-Value-Type'];
  const TYPE_TREE = {
    'Stix-Domain-Object': SDOS, 'Stix-Cyber-Observable': SCOS, 'Stix-Core-Object': [...SDOS, ...SCOS], 'Container': CONTAINERS, 'Identity': IDENTITIES,
    'Location': LOCATIONS, 'Threat-Actor': THREAT_ACTORS,
  };
  const expandTypes = (types) => [...new Set(asList(types).flatMap((t) => TYPE_TREE[t] || [t]))];

  /** Relations possibles entre deux (ensembles de) types, selon la table OpenCTI. */
  function possibleRelations(mapping, sourceTypes, targetTypes) {
    const S = expandTypes(sourceTypes), T = expandTypes(targetTypes);
    const out = new Set(), inn = new Set();
    S.forEach((s) => T.forEach((t) => {
      (mapping[`${s}_${t}`] || []).forEach((r) => out.add(r));
      (mapping[`${t}_${s}`] || []).forEach((r) => inn.add(r));
    }));
    return { out: [...out].sort(), in: [...inn].sort() };
  }

  function describeQuery(q) {
    const t = isRelQuery(q) ? 'Relations' : asList(q.type).join(' | ') || 'Entités';
    if (!q.where) return q.search ? `${t} « ${q.search} »` : t;
    const d = describeCond(q.where);
    return `${t} où ${d.length > 90 ? `${d.slice(0, 89)}…` : d}`;
  }

  function describeCond(c) {
    if (!c) return '';
    if (c.all) return c.all.length === 1 ? describeCond(c.all[0]) : c.all.map(describeCond).join(' ET ');
    if (c.any) return c.any.length === 1 ? describeCond(c.any[0]) : `(${c.any.map(describeCond).join(' OU ')})`;
    if (c.field) return `${c.field} ${c.op || 'eq'} ${asList(c.value).join(', ')}`;
    if (c.label) return `libellé ${asList(c.label).join(', ')}`;
    if (c.author) return `auteur ${asList(c.author).join(', ')}`;
    if (c.marking) return `marquage ${asList(c.marking).join(', ')}`;
    if (c.status) return `statut ${asList(c.status).join(', ')}`;
    if (c.relatedTo) return `lié à [${describeQuery(c.relatedTo)}]${c.relationship ? ` via ${asList(c.relationship).join('/')}` : ''}${c.direction && c.direction !== 'both' ? ` (${c.direction === 'out' ? 'sortante' : 'entrante'})` : ''}`;
    if (c.containedIn) return `contenu dans [${describeQuery(c.containedIn)}]`;
    if (c.contains) return `contient [${describeQuery(c.contains)}]`;
    if (c.ids) return `ids (${asList(c.ids).length})`;
    if (c.killChainPhase) return `phase ${asList(c.killChainPhase).join(', ')}`;
    if (c.relationshipType) return `type ${asList(c.relationshipType).join(', ')}`;
    if (c.from) return `source [${describeQuery(c.from)}]`;
    if (c.to) return `cible [${describeQuery(c.to)}]`;
    if (c.fromOrTo) return `extrémité [${describeQuery(c.fromOrTo)}]`;
    return JSON.stringify(c);
  }

  // ---------------------------------------------------------------------------
  // Moteur
  // ---------------------------------------------------------------------------
  class Engine {
    constructor(transport, options = {}) {
      this.t = transport;
      this.options = {
        pageSize: 500,          // taille de page pour les listes paginées
        maxItems: 5000,         // garde-fou : nb max d'éléments récupérés par étape
        containerPage: 50,      // conteneurs par page lorsqu'on lit leur contenu
        objectsPerContainer: 500,
        relatedStrategy: 'regardingOf', // 'regardingOf' (1 requête) | 'relationships' (parcourt les relations)
        localPatterns: 2000,    // motifs de texte évalués ici si les autres conditions laissent au plus N résultats (0 : jamais)
        ...options,
      };
    }

    /**
     * Exécute une requête DSL. Retourne { items, plan, filters, stats }.
     * onStep(step) est appelé à chaque étape (pour l'affichage du plan).
     */
    async run(query, { onStep, fields } = {}) {
      const ctx = { plan: [], cache: new Map(), onStep: onStep || (() => {}), requests: 0, t0: performance.now(), depth: 0 };
      const types = asList(query.type);
      const filters = await this.compileQuery(query, ctx);
      const step = this.step(ctx, 'final', `Requête finale : ${describeQuery(query)}`);
      const items = isRelQuery(query)
        ? await this.fetchAll(Q_RELS(fields || REL_FIELDS), 'stixCoreRelationships', { filters, search: query.search || null }, ctx, 'Résultat final (relations)')
        : await this.fetchAll(Q_OBJECTS(fields || DISPLAY_FIELDS), 'stixCoreObjects',
          { types: types.length ? types : null, filters, search: query.search || null }, ctx, 'Résultat final');
      this.done(ctx, step, items.length);
      return {
        items,
        plan: ctx.plan,
        emptySubqueries: ctx.emptySteps || [],
        filters,
        stats: { requests: ctx.requests, ms: Math.round(performance.now() - ctx.t0) },
      };
    }

    step(ctx, kind, label) {
      const s = { kind, label, depth: ctx.depth, status: 'running', count: null, warn: null };
      ctx.plan.push(s);
      ctx.onStep(s, ctx.plan);
      return s;
    }

    done(ctx, s, count, warn) {
      s.status = 'done';
      s.count = count;
      if (warn) s.warn = warn;
      ctx.onStep(s, ctx.plan);
    }

    async gql(ctx, query, variables, label) {
      ctx.requests++;
      return this.t.request(query, variables, label);
    }

    /** Parcourt toutes les pages d'une connexion racine. */
    async fetchAll(query, rootField, variables, ctx, label) {
      const out = [];
      let after = null;
      let page = 0;
      do {
        const data = await this.gql(ctx, query, { ...variables, first: this.options.pageSize, after }, `${label}${page ? ` (page ${page + 1})` : ''}`);
        const conn = data[rootField];
        conn.edges.forEach((e) => e && e.node && out.push(e.node));
        after = conn.pageInfo.hasNextPage ? conn.pageInfo.endCursor : null;
        page++;
        if (out.length >= this.options.maxItems) {
          ctx.truncated = true;
          break;
        }
      } while (after);
      return out;
    }

    /** Résout une sous-requête en liste d'identifiants (avec cache). */
    async resolveIds(query, ctx) {
      const key = JSON.stringify(query);
      if (ctx.cache.has(key)) return ctx.cache.get(key);
      ctx.depth++;
      const types = asList(query.type);
      const filters = await this.compileQuery(query, ctx);
      const s = this.step(ctx, 'sub', `Sous-requête : ${describeQuery(query)}`);
      const nodes = isRelQuery(query)
        ? await this.fetchAll(Q_RELS('id entity_type representative { main }'), 'stixCoreRelationships', { filters, search: query.search || null }, ctx, `Sous-requête ${describeQuery(query)}`)
        : await this.fetchAll(Q_OBJECTS('id entity_type representative { main }'), 'stixCoreObjects',
          { types: types.length ? types : null, filters, search: query.search || null }, ctx, `Sous-requête ${describeQuery(query)}`);
      const ids = nodes.map((n) => n.id);
      s.sample = nodes.slice(0, 6).map((n) => n.representative?.main);
      this.done(ctx, s, ids.length, ids.length >= this.options.maxItems ? 'tronqué' : ids.length === 0 ? 'aucun résultat' : null);
      if (!ids.length) ctx.emptySteps = [...(ctx.emptySteps || []), describeQuery(query)];
      ctx.depth--;
      ctx.cache.set(key, ids);
      return ids;
    }

    /**
     * Compile la condition d'une requête en FilterGroup, en choisissant l'ordre des sous-requêtes :
     * le côté qui donne le moins de résultats d'abord.
     *
     * Une « jointure » est une condition qui dépend d'une autre requête (contient, lié à, contenu
     * dans, source / cible d'une relation, texte absent). Avant de la résoudre, on compte, en une
     * requête chacun, les résultats de la requête avec ses seules conditions directes et ceux de la
     * sous-requête (majorant : ses conditions directes). Si la sous-requête est la plus petite, elle
     * est résolue d'abord (identifiants → filtre). Sinon on lit d'abord les résultats de la requête
     * (« candidats ») et la sous-requête est limitée à ce qui les concerne : « rapports dont le nom
     * contient X qui contiennent des indicateurs » lit les rapports X, puis les indicateurs de ces
     * rapports, au lieu de tous les indicateurs de la base. Même règle à chaque niveau.
     */
    async compileQuery(query, ctx) {
      query = await this.localizePatterns(query, ctx);
      const types = asList(query.type);
      const where = query.where;
      const parts = !where ? [] : Array.isArray(where.all) ? where.all : [where];
      const joins = [];
      const compiled = [];
      if (this.options.planner !== false) parts.forEach((c) => { const j = joinOf(c, types); if (j) joins.push({ c, j }); });
      if (!joins.length) return this.compileWhere(where, ctx, types);
      for (const c of parts) if (!joins.some((x) => x.c === c)) compiled.push(await this.compileCond(c, ctx, types));
      const current = () => groupOf(compiled);
      for (const x of joins) x.est = await this.estimate(x.j.inner, ctx);
      joins.sort((a, b) => a.est - b.est);
      while (joins.length) {
        const next = joins[0];
        // options.planner : 'forward' / 'inverse' imposent un sens (tests) ; false : sans planification.
        const force = this.options.planner;
        const n0 = (next.est === 0 && force !== 'inverse') || next.j.inner.where?.ids ? Infinity : await this.countOf(query, current(), ctx);
        if (n0 === 0) { compiled.push({ filter: this.idFilter('ids', [], false) }); break; }
        // Sous-requête réduite à une liste d'identifiants (posée par un niveau supérieur) : toujours d'abord.
        const seed = !!next.j.inner.where?.ids;
        if (seed || n0 > this.options.maxItems || force === 'forward' || (force !== 'inverse' && next.est <= n0)) {
          joins.shift();
          compiled.push({ filter: await this.joinFilter(next.c, next.j, await this.forwardIds(next.j, types, ctx), ctx) });
          continue;
        }
        // Les résultats de la requête sont moins nombreux : on part d'eux.
        let cand = await this.candidates(query, current(), ctx, next.est);
        while (joins.length) {
          const x = joins.shift();
          const ids = await this.inverseIds(x.c, x.j, cand, types, ctx);
          compiled.push({ filter: await this.joinFilter(x.c, x.j, ids, ctx) });
          if (joins.length) cand = await this.candidates(query, current(), ctx, joins[0].est);
        }
      }
      return current();
    }

    /**
     * Motifs de texte (contient, finit par… sur le nom, les alias, l'ID MITRE, la valeur d'un
     * observable) : Elasticsearch les évalue en parcourant tous les termes de l'index, une fois par
     * mot, ce qui peut prendre des minutes avec des dizaines de mots. Quand les autres conditions de
     * la requête (statut, dates, libellés…) ne laissent que peu de résultats, ceux-ci sont lus
     * d'abord et les motifs sont évalués ici (sans tenir compte de la casse, comme OpenCTI) ; chaque
     * motif devient la liste des identifiants qui le satisfont. Valable à toute profondeur de la
     * condition (groupes OU compris), puisque le résultat est de toute façon pris parmi ces lus.
     */
    async localizePatterns(query, ctx) {
      const max = this.options.localPatterns ?? 2000;
      const where = query.where;
      if (!max || !where || isRelQuery(query) || ctx.localized?.has(query)) return query;
      const parts = Array.isArray(where.all) ? where.all : [where];
      const cheap = parts.filter((c) => !hasPattern(c));
      if (cheap.length === parts.length || !cheap.length) return query;
      const types = asList(query.type);
      // Conditions restantes : sans jointure (elles seraient résolues ici en entier).
      const direct = cheap.filter((c) => !joinOf(c, types));
      if (!direct.length) return query;
      const filters = await this.compileWhere({ all: direct }, ctx, types);
      const n = await this.countOf({ type: query.type, search: query.search }, filters, ctx);
      if (n > max) return query;
      const s = this.step(ctx, 'sub', `Candidats : ${describeQuery({ type: query.type, search: query.search })} (motifs de texte évalués sur ces ${n} résultats)`);
      const nodes = n ? await this.fetchAll(Q_OBJECTS(DISPLAY_FIELDS), 'stixCoreObjects',
        { types: types.length ? types : null, filters, search: query.search || null }, ctx, 'Candidats (motifs de texte)') : [];
      // Valeur non lue (observable dont le champ n'est pas chargé) : on laisse faire OpenCTI.
      let unknown = false;
      const rewrite = (c) => {
        if (!c || typeof c !== 'object') return c;
        if (c.all) return { ...c, all: c.all.map(rewrite) };
        if (c.any) return { ...c, any: c.any.map(rewrite) };
        if (!isPattern(c)) return c;
        const neg = c.op.startsWith('not_') !== !!c.negate;
        const op = c.op.replace(/^not_/, '');
        const terms = asList(c.value).map((v) => String(v).toLowerCase());
        const ids = nodes.filter((nd) => {
          const v = patternValue(nd, c.field);
          if (v === undefined && !asList(nd.parent_types).includes('Stix-Domain-Object')) unknown = true;
          const vals = asList(v).filter((x) => x != null).map((x) => String(x).toLowerCase());
          const one = (t) => vals.some((x) => (op === 'contains' ? x.includes(t) : op === 'starts_with' ? x.startsWith(t) : x.endsWith(t)));
          const ok = c.mode === 'and' ? terms.every(one) : terms.some(one);
          return ok !== neg;
        }).map((nd) => nd.id);
        return { ids };
      };
      const out = { ...query, where: { all: [...cheap, ...parts.filter(hasPattern).map(rewrite)] } };
      this.done(ctx, s, nodes.length, unknown ? 'valeurs non lues : motifs laissés à OpenCTI' : null);
      if (unknown) return query;
      (ctx.localized ||= new WeakSet()).add(out);
      return out;
    }

    /** Nombre de résultats d'une requête et d'un FilterGroup déjà compilé (une requête, first: 1). */
    async countOf(query, filters, ctx, label = null) {
      const key = `count:${JSON.stringify([query.type, query.search, filters])}`;
      if (ctx.cache.has(key)) return ctx.cache.get(key);
      const types = asList(query.type);
      const s = this.step(ctx, 'count', label || `Estimation : ${describeQuery({ type: query.type, search: query.search })}${filters.filters.length || filters.filterGroups.length ? ' (conditions déjà appliquées)' : ''}`);
      const data = isRelQuery(query)
        ? await this.gql(ctx, Q_RELS('id'), { filters, search: query.search || null, first: 1 }, s.label)
        : await this.gql(ctx, Q_OBJECTS('id'), { types: types.length ? types : null, filters, search: query.search || null, first: 1 }, s.label);
      const n = (isRelQuery(query) ? data.stixCoreRelationships : data.stixCoreObjects).pageInfo.globalCount || 0;
      this.done(ctx, s, n);
      ctx.cache.set(key, n);
      return n;
    }

    /** Majorant du nombre de résultats d'une sous-requête : ses conditions directes seulement. */
    async estimate(query, ctx) {
      const types = asList(query.type);
      const parts = !query.where ? [] : Array.isArray(query.where.all) ? query.where.all : [query.where];
      const direct = parts.filter((c) => !joinOf(c, types));
      ctx.depth++;
      const filters = await this.compileWhere(direct.length ? { all: direct } : null, ctx, types);
      const n = await this.countOf(query, filters, ctx, `Estimation : ${describeQuery({ ...query, where: direct.length ? { all: direct } : undefined })}`);
      ctx.depth--;
      return n;
    }

    /** Résultats de la requête (identifiants, et extrémités pour des relations). */
    async candidates(query, filters, ctx, other) {
      const types = asList(query.type);
      const s = this.step(ctx, 'sub', `Candidats : ${describeQuery({ type: query.type, search: query.search })} (moins nombreux que la sous-requête, ~${other})`);
      const ends = '... on StixCoreObject { id } ... on StixCoreRelationship { id }';
      const nodes = isRelQuery(query)
        ? await this.fetchAll(Q_RELS(`id from { ${ends} } to { ${ends} }`), 'stixCoreRelationships', { filters, search: query.search || null }, ctx, 'Candidats')
        : await this.fetchAll(Q_OBJECTS('id'), 'stixCoreObjects', { types: types.length ? types : null, filters, search: query.search || null }, ctx, 'Candidats');
      this.done(ctx, s, nodes.length);
      return {
        ids: nodes.map((n) => n.id),
        from: nodes.map((n) => n.from?.id).filter(Boolean),
        to: nodes.map((n) => n.to?.id).filter(Boolean),
      };
    }

    /** Identifiants nécessaires au filtre d'une jointure, sous-requête résolue en entier. */
    async forwardIds(j, types, ctx) {
      if (j.kind === 'containedIn') return this.containerObjects(j.inner, types.includes(REL) ? [REL] : types, ctx);
      return this.resolveIds(j.inner, ctx);
    }

    /** Mêmes identifiants, la sous-requête limitée à ce qui touche les candidats (cand). */
    async inverseIds(c, j, cand, types, ctx) {
      const and = (q, extra) => ({ ...q, where: hasConds(q.where) ? { all: [q.where, extra] } : extra });
      const self = { type: types.length ? types : undefined, where: { ids: cand.ids } };
      if (!cand.ids.length) return [];
      switch (j.kind) {
        case 'contains': return this.resolveIds(and(j.inner, { containedIn: self }), ctx);
        case 'relatedTo': {
          const dir = c.direction === 'out' ? 'in' : c.direction === 'in' ? 'out' : c.direction;
          return this.resolveIds(and(j.inner, { relatedTo: self, ...(c.relationship ? { relationship: c.relationship } : {}), ...(dir ? { direction: dir } : {}) }), ctx);
        }
        case 'containedIn': {
          const containers = await this.resolveIds(and(j.inner, { contains: self }), ctx);
          if (!containers.length) return [];
          const keep = new Set(cand.ids);
          const objs = await this.containerObjects({ type: j.inner.type, where: { ids: containers } }, types.includes(REL) ? [REL] : types, ctx);
          return objs.filter((id) => keep.has(id));
        }
        case 'self': return this.resolveIds(and(j.inner, { ids: cand.ids }), ctx);
        default: { // from / to / fromOrTo
          const ends = j.kind === 'from' ? cand.from : j.kind === 'to' ? cand.to : [...cand.from, ...cand.to];
          const uniq = [...new Set(ends)];
          return uniq.length ? this.resolveIds(and(j.inner, { ids: uniq }), ctx) : [];
        }
      }
    }

    /** Filtre d'une jointure, à partir des identifiants de sa sous-requête. */
    async joinFilter(c, j, ids, ctx) {
      switch (j.kind) {
        case 'contains': return this.idFilter('objects', ids, c.negate);
        case 'containedIn': return this.idFilter('ids', ids, c.negate);
        case 'self': return this.idFilter('ids', ids, true);
        case 'relatedTo': {
          const relTypes = asList(c.relationship);
          const direction = c.direction || 'both';
          // regardingOf ignore le sens : on ne l'utilise que pour « peu importe le sens ».
          if (direction === 'both' && this.options.relatedStrategy === 'regardingOf') {
            // Contrat OpenCTI : la négation se met sur l'opérateur de la valeur « id ».
            const values = [{ key: 'id', values: ids.length ? ids : [NONE], operator: c.negate ? 'not_eq' : 'eq' }];
            if (relTypes.length) values.push({ key: 'relationship_type', values: relTypes });
            return { key: ['regardingOf'], values, operator: 'eq', mode: 'or' };
          }
          const other = await this.walkRelationships(ids, relTypes, direction, ctx);
          return this.idFilter('ids', other, c.negate);
        }
        default: {
          const idKey = { from: 'fromId', to: 'toId', fromOrTo: 'fromOrToId' }[j.kind];
          return { key: [idKey], values: ids.length ? ids : [NONE], operator: c.negate ? 'not_eq' : 'eq', mode: c.negate ? 'and' : 'or' };
        }
      }
    }

    /** Compile une condition en FilterGroup OpenCTI (en exécutant les sous-requêtes). */
    async compileWhere(where, ctx, types) {
      const groups = [];
      const filters = [];
      if (where) {
        const compiled = await this.compileCond(where, ctx, types);
        if (compiled.group) groups.push(compiled.group);
        else filters.push(compiled.filter);
      }
      return fg('and', filters, groups);
    }

    async compileCond(c, ctx, types) {
      if (c.all || c.any) {
        const mode = c.all ? 'and' : 'or';
        const children = c.all || c.any;
        const filters = [];
        const groups = [];
        for (const child of children) {
          const r = await this.compileCond(child, ctx, types);
          if (r.group) groups.push(r.group);
          else filters.push(r.filter);
        }
        return { group: fg(mode, filters, groups) };
      }

      // Plusieurs termes, « tous » : un filtre par terme dans un groupe ET (sens garanti quel que
      // soit l'opérateur, y compris search).
      if (c.field && c.mode === 'and' && !String(c.op || '').startsWith('not_') && !c.negate && asList(c.value).length > 1) {
        const { mode, ...one } = c;
        return this.compileCond({ all: asList(c.value).map((v) => ({ ...one, value: v })) }, ctx, types);
      }

      // Libellés / marquages, « toutes les valeurs » : une condition par valeur dans un groupe ET.
      for (const key of ['label', 'marking']) {
        if (c[key] !== undefined && c.mode === 'and' && !c.negate && c.op !== 'not_eq' && asList(c[key]).length > 1) {
          const { mode, ...one } = c;
          return this.compileCond({ all: asList(c[key]).map((v) => ({ ...one, [key]: [v] })) }, ctx, types);
        }
      }

      // Conditions qui dépendent d'une sous-requête (contient, lié à, contenu dans, extrémités,
      // texte absent) : sous-requête résolue en identifiants. compileQuery choisit l'ordre.
      const j = joinOf(c, types || []);
      if (j) return { filter: await this.joinFilter(c, j, await this.forwardIds(j, types || [], ctx), ctx) };

      if (c.field && TEXT_FIELDS.has(c.field) && ['search', 'contains'].includes(c.op)) {
        const values = asList(c.value).map(searchValue).filter(Boolean);
        return { filter: { key: [c.field], values, operator: 'search', mode: 'or' } };
      }

      if (c.field) {
        const op = c.op || 'eq';
        const values = ['nil', 'not_nil'].includes(op) ? [] : asList(c.value);
        return { filter: { key: [c.field], values, operator: op, mode: c.mode || (op.startsWith('not_') ? 'and' : 'or') } };
      }

      // Libellés, marquages, statuts, auteurs : c.match = eq (défaut) | starts_with | contains | ends_with,
      // c.props = critères sur l'objet nommé (couleur, type de marquage, niveau, type d'auteur).
      // → les objets correspondants sont résolus en identifiants, puis filtrés sur la clé OpenCTI.
      for (const key of Object.keys(NAMED)) {
        if (c[key] === undefined) continue;
        const names = asList(c[key]).filter((v) => v !== '' && v != null);
        const ids = await this.resolveNamed(key, names, c.match || 'eq', ctx, c.props || {});
        const negate = c.op === 'not_eq' || !!c.negate;
        return { filter: this.idFilter(NAMED[key].filterKey, ids, negate) };
      }

      if (c.ids) return { filter: this.idFilter('ids', asList(c.ids), c.negate) };

      // Relations : type de relation
      if (c.relationshipType !== undefined) {
        const v = asList(c.relationshipType).filter(Boolean);
        if (!v.length) return { group: fg('and') };
        return { filter: { key: ['relationship_type'], values: v, operator: c.negate ? 'not_eq' : 'eq', mode: c.negate ? 'and' : 'or' } };
      }
      // Relations : source, cible, l'une ou l'autre. Sans condition sur l'extrémité, seul son type
      // est envoyé (fromTypes…) ; sinon la sous-requête est résolue en identifiants (fromId…).
      for (const [end, typeKey] of [['from', 'fromTypes', 'fromId'], ['to', 'toTypes', 'toId'], ['fromOrTo', 'elementWithTargetTypes', 'fromOrToId']]) {
        if (!c[end]) continue;
        const q = c[end];
        const neg = { operator: c.negate ? 'not_eq' : 'eq', mode: c.negate ? 'and' : 'or' };
        // (extrémité avec conditions : jointure, traitée plus haut)
        const t = asList(q.type).filter((x) => x && x !== 'Stix-Core-Object');
        if (!t.length) return { group: fg('and') };
        return { filter: { key: [typeKey], values: t, ...neg } };
      }

      if (c.citesRelation) {
        const ids = await this.citedRelations(c.citesRelation, ctx);
        return { filter: this.idFilter('objects', ids, c.negate) };
      }

      throw new Error(`Condition inconnue : ${JSON.stringify(c)}`);
    }

    /**
     * Objets nommés (libellés, marquages, statuts, auteurs) → identifiants.
     * names : noms recherchés, avec match = eq | starts_with | contains | ends_with (vide : tous) ;
     * props : critères sur l'objet (voir NAMED[kind].props). Le filtre serveur est revérifié ici,
     * sans tenir compte de la casse ni des accents.
     */
    async resolveNamed(kind, names, match = 'eq', ctx = this.newCtx(), props = {}) {
      const N = NAMED[kind];
      const crit = describeProps(kind, props);
      if (!names.length && !crit.length) return [];
      const what = [names.length ? `${match === 'eq' ? '' : `${MATCH_LABEL[match] || match} `}${names.join(', ')}` : '', ...crit].filter(Boolean).join(' · ');
      if (kind === 'author') {
        const types = asList(props.type).length ? asList(props.type) : ['Identity'];
        return this.resolveIds({ type: types, where: names.length ? { field: 'name', op: match, value: names } : undefined }, ctx);
      }
      const s = this.step(ctx, 'lookup', `${N.label} : ${what}`);
      // Égalité : filtre serveur. Motifs : liste complète (mise en cache) comparée ici, sans tenir
      // compte de la casse ni des accents (OpenCTI y est sensible).
      const nodes = await this.namedObjects(kind, names.length && match === 'eq' ? { names, match } : null, ctx);
      const ok = nodes.filter((n) => (!names.length || names.some((v) => matchText(n[N.field], v, match))) && matchProps(kind, n, props));
      const ids = ok.map((n) => n.id);
      if (ok.length && (match !== 'eq' || crit.length)) s.sample = ok.slice(0, 8).map((n) => n[N.field]);
      this.done(ctx, s, ids.length, !ids.length || (match === 'eq' && !crit.length && ids.length < names.length) ? `${N.one} introuvable` : null);
      return ids;
    }

    /** Libellés / marquages / statuts de l'instance (filtrés côté serveur par le nom quand c'est possible). */
    async namedObjects(kind, byName = null, ctx = this.newCtx()) {
      // Liste complète : mise en cache (aperçus de l'éditeur, valeurs affichées des widgets)
      if (!byName) {
        if (!this._named) this._named = new Map();
        if (!this._named.has(kind)) {
          const p = this._namedObjects(kind, null, ctx);
          this._named.set(kind, p);
          p.catch(() => this._named.delete(kind));
        }
        return this._named.get(kind);
      }
      return this._namedObjects(kind, byName, ctx);
    }

    async _namedObjects(kind, byName, ctx) {
      const N = NAMED[kind];
      if (kind === 'status') {
        const data = await this.gql(ctx, Q_STATUS_TEMPLATES, { first: 500 }, 'Résolution statuts');
        return data.statusTemplates.edges.map((e) => e.node);
      }
      if (kind === 'killChainPhase') {
        const data = await this.gql(ctx, Q_KILL_CHAIN_PHASES, { first: 500 }, 'Résolution phases de kill chain');
        return data.killChainPhases.edges.map((e) => e.node);
      }
      const q = kind === 'label' ? Q_LABELS : Q_MARKINGS;
      const filters = byName ? fg('and', [{ key: [N.field], values: byName.names, operator: byName.match, mode: 'or' }]) : null;
      const data = await this.gql(ctx, q, { first: 5000, filters }, `Résolution ${N.label.toLowerCase()}`);
      return Object.values(data)[0].edges.map((e) => e.node);
    }

    idFilter(key, ids, negate) {
      // OpenCTI 6.7 refuse « ids » + not_eq en mode and, et l'ignore en mode or :
      // la négation sur des identifiants passe par la clé « id ».
      if (negate && key === 'ids') key = 'id';
      return { key: [key], values: ids.length ? ids : [NONE], operator: negate ? 'not_eq' : 'eq', mode: negate ? 'and' : 'or' };
    }

    /**
     * Parcourt les relations des entités `ids` (résultat de la sous-requête) et
     * collecte l'autre extrémité. direction : 'out' = l'entité cherchée est la
     * source (ids en cible), 'in' = l'entité cherchée est la cible, 'both' = les deux.
     */
    async walkRelationships(ids, relTypes, direction, ctx) {
      const arrow = direction === 'out' ? '→' : direction === 'in' ? '←' : '↔';
      const s = this.step(ctx, 'rel', `Relations ${arrow} ${relTypes.join('/') || '(tous types)'} avec ${ids.length} entité(s)`);
      const other = new Set();
      const chunk = 200;
      for (let i = 0; i < ids.length; i += chunk) {
        const part = ids.slice(i, i + chunk);
        const partSet = new Set(part);
        const vars = { relationship_type: relTypes.length ? relTypes : null, fromOrToId: null, fromId: null, toId: null };
        if (direction === 'out') vars.toId = part;
        else if (direction === 'in') vars.fromId = part;
        else vars.fromOrToId = part;
        const rels = await this.fetchAll(Q_RELATIONSHIPS, 'stixCoreRelationships', vars, ctx, `Parcours des relations ${arrow}`);
        rels.forEach((r) => {
          if (!r.from?.id || !r.to?.id) return; // extrémité qui est une relation : hors champ
          if (direction === 'out') other.add(r.from.id);
          else if (direction === 'in') other.add(r.to.id);
          else {
            if (partSet.has(r.from.id)) other.add(r.to.id);
            if (partSet.has(r.to.id)) other.add(r.from.id);
          }
        });
      }
      this.done(ctx, s, other.size);
      return [...other];
    }

    /**
     * Relations à citer (condition citesRelation des conteneurs) : { relationship, from, to }.
     * from / to : sous-requêtes ; sans condition, seul leur type est envoyé (fromTypes / toTypes).
     * → identifiants des relations, filtrés ensuite sur « objects » du conteneur.
     */
    async citedRelations(r, ctx) {
      const plain = (q) => !q.search && !hasConds(q.where);
      const endOf = async (q) => {
        if (!q) return { ids: null, types: null };
        if (plain(q)) { const t = asList(q.type).filter((x) => x && !['Stix-Core-Object', 'Stix-Domain-Object'].includes(x)); return { ids: null, types: t.length ? t : null }; }
        return { ids: await this.resolveIds(q, ctx), types: null };
      };
      const [from, to] = [await endOf(r.from), await endOf(r.to)];
      const rels = asList(r.relationship);
      const s = this.step(ctx, 'rel', `Relations citées : ${rels.join('/') || '(tous types)'}`);
      if ((from.ids && !from.ids.length) || (to.ids && !to.ids.length)) { this.done(ctx, s, 0, 'aucune extrémité'); return []; }
      // On découpe sur l'extrémité résolue en identifiants la plus courte ; l'autre est vérifiée ici.
      const byTo = to.ids && (!from.ids || to.ids.length <= from.ids.length);
      const list = byTo ? to.ids : from.ids || [null];
      const other = byTo ? (from.ids ? new Set(from.ids) : null) : (to.ids && from.ids ? new Set(to.ids) : null);
      const out = new Set();
      for (let i = 0; i < list.length; i += 200) {
        const part = list[0] === null ? null : list.slice(i, i + 200);
        const vars = { relationship_type: rels.length ? rels : null, fromTypes: from.types, toTypes: to.types, fromId: null, toId: null, fromOrToId: null };
        if (part) { if (byTo) vars.toId = part; else vars.fromId = part; }
        const found = await this.fetchAll(Q_REL_DIST, 'stixCoreRelationships', vars, ctx, 'Relations citées');
        found.forEach((x) => {
          if (!x.from || !x.to) return;
          if (other && !other.has(byTo ? x.from.id : x.to.id)) return;
          if (from.types && !from.types.some((t) => expandTypes([t]).includes(x.from.entity_type))) return;
          if (to.types && !to.types.some((t) => expandTypes([t]).includes(x.to.entity_type))) return;
          out.add(x.id);
        });
        if (!part) break;
      }
      this.done(ctx, s, out.size, out.size ? null : 'aucune relation');
      return [...out];
    }

    /** Table des relations : celle de l'instance (schemaRelationsTypesMapping), sinon la copie embarquée. */
    async relationsMapping() {
      if (this._mapping) return this._mapping;
      try {
        const data = await this.t.request(Q_REL_MAPPING, {}, 'Table des relations (schéma)');
        const mapping = {};
        data.schemaRelationsTypesMapping.forEach((e) => { mapping[e.key] = e.values; });
        this._mapping = { mapping, source: 'instance' };
      } catch (e) {
        this._mapping = { mapping: (root.OD.relationsMapping || {}).mapping || {}, source: 'embarquée', error: e.message };
      }
      return this._mapping;
    }

    newCtx() { return { plan: [], cache: new Map(), onStep: () => {}, requests: 0, t0: performance.now(), depth: 0 }; }

    /**
     * Répartition des entités `ids` selon l'entité à l'autre bout d'une relation
     * (ex. pays ciblés). Compte des entités distinctes par cible.
     * direction : 'out' (entité → cible), 'in' (cible → entité), 'both'.
     * Renvoie [{ key, id, count, entity }] trié par nombre décroissant.
     */
    /**
     * Répartition des résultats (ids) par entité liée :
     *  via 'related'   : relations (relationship, direction, targetTypes) ;
     *  via 'container' : conteneurs qui citent le résultat (targetTypes = types de conteneur) ;
     *  via 'contained' : entités contenues dans le résultat, qui est un conteneur (targetTypes = types d'objet) ;
     *  via 'containedRel' : entités au bout des relations citées dans le résultat (un conteneur) :
     *                       relationship, end = 'to' (cible, défaut) | 'from' (source) | 'both', targetTypes.
     *                       Ex. pays ciblés (targets → Country) d'après les relations des rapports filtrés.
     * attribute 'entity' : une valeur par entité liée ; sinon une clé de OD.agg.GROUP_BY (statut,
     * libellé…) lue sur l'entité liée. count = nombre de résultats distincts.
     */
    async linkedDistribution(ids, { via = 'related', relationship = [], direction = 'out', end = 'to', targetTypes = [], attribute = 'entity', raw = false, weights = null } = {}, ctx = this.newCtx()) {
      const full = attribute && attribute !== 'entity';
      const fields = full ? LINK_FULL : LINK_LIGHT;
      const tt = asList(targetTypes);
      const tset = new Set(expandTypes(tt));
      const links = new Map(); // id lié → { node, srcs }
      // rid : relation citée (containedRel) → on retient aussi les relations de chaque résultat
      const add = (src, node, rid = null) => {
        if (!node || !node.id) return;
        if (tset.size && !tset.has(node.entity_type)) return;
        if (!links.has(node.id)) links.set(node.id, { node, srcs: new Set(), rels: rid ? new Map() : null });
        const l = links.get(node.id);
        l.srcs.add(src);
        if (rid && l.rels) { if (!l.rels.has(src)) l.rels.set(src, new Set()); l.rels.get(src).add(rid); }
      };
      let truncated = 0;
      for (let i = 0; i < ids.length; i += 200) {
        const part = ids.slice(i, i + 200);
        const partSet = new Set(part);
        const idf = fg('and', [{ key: ['ids'], values: part, operator: 'eq', mode: 'or' }]);
        if (via === 'related') {
          const rels = asList(relationship);
          const vars = { relationship_type: rels.length ? rels : null, fromId: null, toId: null, fromOrToId: null, fromTypes: null, toTypes: null };
          if (direction === 'out') { vars.fromId = part; vars.toTypes = tt.length ? tt : null; }
          else if (direction === 'in') { vars.toId = part; vars.fromTypes = tt.length ? tt : null; }
          else vars.fromOrToId = part;
          const list = await this.fetchAll(full ? Q_REL_DIST_FULL : Q_REL_DIST, 'stixCoreRelationships', vars, ctx, 'Répartition par entité liée');
          list.forEach((r) => {
            if (!r.from || !r.to) return;
            if (direction !== 'in' && partSet.has(r.from.id)) add(r.from.id, r.to);
            if (direction !== 'out' && partSet.has(r.to.id)) add(r.to.id, r.from);
          });
        } else if (via === 'container') {
          const list = await this.fetchAll(Q_OBJ_CONTAINERS(full ? CONT_FULL : CONT_LIGHT), 'stixCoreObjects',
            { filters: idf, containerTypes: tt.length ? tt : null, containersFirst: this.options.objectsPerContainer }, ctx, 'Répartition par conteneur');
          list.forEach((o) => {
            const conn = o.containers || { edges: [] };
            conn.edges.forEach((e) => add(o.id, e && e.node));
            if ((conn.pageInfo?.globalCount || 0) > conn.edges.length) truncated++;
          });
        } else if (via === 'containedRel') {
          // Relations citées dans le conteneur → entité à l'extrémité choisie (sans sortir du conteneur)
          const rels = new Set(asList(relationship));
          const relFields = `... on StixCoreRelationship { id relationship_type from { ${fields} } to { ${fields} } }`;
          const addRel = (cid, r) => {
            if (!r || !r.relationship_type || (rels.size && !rels.has(r.relationship_type))) return;
            if (end !== 'from') add(cid, r.to, r.id);
            if (end !== 'to') add(cid, r.from, r.id);
          };
          let after = null;
          do {
            const data = await this.gql(ctx, Q_CONT_OBJECTS(relFields), {
              filters: idf, first: this.options.containerPage, after, objectTypes: ['stix-core-relationship'], objectsFirst: this.options.objectsPerContainer,
            }, 'Répartition par relation citée dans le conteneur');
            for (const edge of data.containers.edges) {
              const c = edge.node;
              (c.objects?.edges || []).forEach((e) => addRel(c.id, e && e.node));
              let objAfter = c.objects?.pageInfo?.hasNextPage ? c.objects.pageInfo.endCursor : null;
              while (objAfter) {
                const more = await this.gql(ctx, Q_CONT_OBJECTS_PAGE(relFields), { id: c.id, objectTypes: ['stix-core-relationship'], first: this.options.objectsPerContainer, after: objAfter }, 'Relations du conteneur (suite)');
                const oc = more.container.objects;
                oc.edges.forEach((e) => addRel(c.id, e && e.node));
                objAfter = oc.pageInfo.hasNextPage ? oc.pageInfo.endCursor : null;
              }
            }
            after = data.containers.pageInfo.hasNextPage ? data.containers.pageInfo.endCursor : null;
          } while (after);
        } else if (via === 'contained') {
          let after = null;
          do {
            const data = await this.gql(ctx, Q_CONT_OBJECTS(fields), {
              filters: idf, first: this.options.containerPage, after, objectTypes: tt.length ? tt : null, objectsFirst: this.options.objectsPerContainer,
            }, 'Répartition par entité contenue');
            for (const edge of data.containers.edges) {
              const c = edge.node;
              (c.objects?.edges || []).forEach((e) => add(c.id, e && e.node));
              let objAfter = c.objects?.pageInfo?.hasNextPage ? c.objects.pageInfo.endCursor : null;
              while (objAfter) {
                const more = await this.gql(ctx, Q_CONT_OBJECTS_PAGE(fields), { id: c.id, objectTypes: tt.length ? tt : null, first: this.options.objectsPerContainer, after: objAfter }, 'Contenu (suite)');
                const oc = more.container.objects;
                oc.edges.forEach((e) => add(c.id, e && e.node));
                objAfter = oc.pageInfo.hasNextPage ? oc.pageInfo.endCursor : null;
              }
            }
            after = data.containers.pageInfo.hasNextPage ? data.containers.pageInfo.endCursor : null;
          } while (after);
        } else throw new Error(`répartition inconnue : ${via}`);
      }
      if (raw) return links;
      // weights : poids de chaque résultat (Map id → nombre), quand le widget compte des liens d'un autre genre ;
      // 'pairs' : on compte les liens eux-mêmes (mesure = dimension), chaque couple résultat–entité liée une fois.
      const pairs = weights === 'pairs';
      // Liens d'une entité liée : couples résultat–entité ; pour les relations citées, relations citées par résultat
      // (une relation citée dans trois rapports compte trois fois).
      const occ = (l) => (l.rels ? [...l.rels.values()].reduce((n, x) => n + x.size, 0) : l.srcs.size);
      const sum = (srcs) => (weights && !pairs ? [...srcs].reduce((n, x) => n + (weights.get(x) || 0), 0) : srcs.size);
      let out;
      if (!full) {
        out = [...links.values()].map((l) => ({ key: l.node.representative?.main || l.node.name || l.node.id, id: l.node.id, entity: l.node, count: pairs ? occ(l) : sum(l.srcs) }));
      } else {
        const g = GROUP_BY[attribute] || GROUP_BY.entity_type;
        const byKey = new Map();
        const nPairs = new Map();
        for (const l of links.values()) {
          const { node, srcs } = l;
          for (const k of g.get(node)) {
            if (!byKey.has(k)) byKey.set(k, new Set());
            srcs.forEach((x) => byKey.get(k).add(x));
            nPairs.set(k, (nPairs.get(k) || 0) + occ(l));
          }
        }
        out = [...byKey].map(([key, srcs]) => ({ key, count: pairs ? nPairs.get(key) : sum(srcs) }));
      }
      out = out.filter((x) => x.count > 0);
      out.sort((a, b) => b.count - a.count || String(a.key).localeCompare(String(b.key)));
      if (truncated) out.truncated = truncated;
      return out;
    }

    /**
     * Nombre de liens de chaque résultat (entités liées distinctes, selon les mêmes options que
     * linkedDistribution) → Map id → nombre. Sert de « poids » quand un widget compte les liens.
     */
    async linkCounts(ids, opts = {}, ctx = this.newCtx()) {
      const links = await this.linkedDistribution(ids, { ...opts, attribute: 'entity', raw: true }, ctx);
      const out = new Map(ids.map((id) => [id, 0]));
      // Relations citées : nombre de relations citées par le résultat ; sinon nombre d'entités liées distinctes
      for (const { srcs, rels } of links.values()) srcs.forEach((s) => out.set(s, (out.get(s) || 0) + (rels ? rels.get(s).size : 1)));
      return out;
    }

    /** Ancienne interface (relations seulement), conservée pour la carte et les tests. */
    relatedDistribution(ids, opts = {}, ctx) { return this.linkedDistribution(ids, { ...opts, via: 'related' }, ctx); }

    /** Favoris OpenCTI (bookmarks) de l'utilisateur du jeton. */
    async bookmarks(types) {
      const data = await this.t.request(Q_BOOKMARKS, { types: asList(types).length ? asList(types) : null, first: 200 }, 'Favoris (bookmarks)');
      return data.bookmarks.edges.map((e) => e.node);
    }

    /** Recherche plein texte paginée (page Recherche). */
    async search({ search, types = null, filters = null, orderBy = null, orderMode = 'desc', first = 25, after = null }) {
      const data = await this.t.request(Q_SEARCH, { search: search || null, types, filters, orderBy, orderMode, first, after }, `Recherche « ${search || '*'} »`);
      return data.stixCoreObjects;
    }

    /** Nombre de résultats par type pour une recherche (stixCoreObjectsDistribution, natif OpenCTI). */
    async searchFacets({ search, types = null, filters = null }) {
      const data = await this.t.request(Q_FACETS, { search: search || null, types, filters, field: 'entity_type', operation: 'count', limit: 50 }, 'Recherche : répartition par type');
      return (data.stixCoreObjectsDistribution || []).filter(Boolean).map((d) => ({ key: d.label, count: d.value }));
    }

    /**
     * Fiche d'une entité : attributs, relations, conteneurs. L'identifiant peut être celui
     * d'une relation : entity est alors la relation (avec from / to), isRelation = true,
     * et relationships les relations dont elle est une extrémité.
     */
    async entityDetail(id) {
      const [obj, rels, conts] = await Promise.all([
        this.t.request(Q_ENTITY, { id }, 'Fiche entité').then(async (d) => (d.stixCoreObject ? d
          : { stixCoreObject: (await this.t.request(Q_RELATION, { id }, 'Fiche relation')).stixCoreRelationship })),
        this.t.request(Q_ENTITY_RELS, { fromOrToId: [id], first: 300 }, 'Fiche entité : relations'),
        this.t.request(Q_ENTITY_CONTAINERS, { filters: fg('and', [{ key: ['objects'], values: [id], operator: 'eq', mode: 'or' }]), first: 100 }, 'Fiche entité : conteneurs'),
      ]);
      return {
        entity: obj.stixCoreObject,
        isRelation: !!(obj.stixCoreObject && obj.stixCoreObject.relationship_type),
        relationships: rels.stixCoreRelationships.edges.map((e) => e.node),
        relCount: rels.stixCoreRelationships.pageInfo.globalCount,
        containers: conts.containers.edges.map((e) => e.node),
        containerCount: conts.containers.pageInfo.globalCount,
      };
    }

    resetCaches() { this._mapping = null; this._suggest = new Map(); this._named = new Map(); }

    /**
     * Valeurs existantes en base pour les listes dynamiques, comme l'UI OpenCTI.
     * kind : label | marking | status | author | entity | vocabulary. Renvoie [{ value, label, color?, hint? }].
     */
    async suggest(kind, { search = '', types = null, category = null } = {}) {
      if (!this._suggest) this._suggest = new Map();
      const key = JSON.stringify([kind, search, types, category]);
      if (this._suggest.has(key)) return this._suggest.get(key);
      // Marquages et statuts : peu nombreux, et la recherche serveur n'est pas fiable sur
      // markingDefinitions → on lit tout et on filtre ici.
      const local = kind === 'marking' || kind === 'status' || kind === 'killChainPhase';
      const vars = { search: local ? null : search || null, first: kind === 'vocabulary' ? 200 : local ? 500 : 50 };
      if (kind === 'author') vars.types = ['Organization', 'Individual', 'System'];
      if (kind === 'entity') { vars.types = types && types.length ? types : null; vars.first = 30; }
      if (kind === 'vocabulary') vars.category = category;
      const data = await this.t.request(Q_SUGGEST[kind], vars, `Suggestions : ${kind}${search ? ` « ${search} »` : ''}`);
      const edges = Object.values(data)[0].edges.map((e) => e.node);
      const map = {
        label: (n) => ({ value: n.value, label: n.value, color: n.color }),
        marking: (n) => ({ value: n.definition, label: n.definition, color: n.x_opencti_color }),
        status: (n) => ({ value: n.name, label: n.name, color: n.color }),
        killChainPhase: (n) => ({ value: n.phase_name, label: n.phase_name, hint: n.kill_chain_name }),
        author: (n) => ({ value: n.name, label: n.name, hint: n.entity_type }),
        entity: (n) => ({ value: n.representative?.main, label: n.representative?.main, hint: n.entity_type }),
        vocabulary: (n) => ({ value: n.name, label: n.name, hint: n.usages ? `${n.usages} usage${n.usages > 1 ? 's' : ''}` : null }),
      };
      const seen = new Set();
      const q = String(search || '').trim().toLowerCase();
      const res = edges.map(map[kind]).filter((o) => o.value && !seen.has(o.value) && seen.add(o.value))
        .filter((o) => !local || !q || String(o.value).toLowerCase().includes(q))
        // Ordre alphabétique (français, insensible à la casse et aux accents)
        .sort((a, b) => COLLATOR.compare(String(a.label), String(b.label)));
      this._suggest.set(key, res);
      if (this._suggest.size > 300) this._suggest.delete(this._suggest.keys().next().value);
      return res;
    }

    /** Liste les objets (des types cibles) contenus dans les conteneurs qui satisfont la sous-requête. */
    async containerObjects(containerQuery, targetTypes, ctx) {
      ctx.depth++;
      const cTypes = asList(containerQuery.type);
      const where = await this.compileQuery(containerQuery, ctx);
      if (cTypes.length) where.filters.push({ key: ['entity_type'], values: cTypes, operator: 'eq', mode: 'or' });
      const s = this.step(ctx, 'sub', `Conteneurs : ${describeQuery(containerQuery)} → contenu ${targetTypes.join(' | ') || ''}`);
      const ids = new Set();
      let after = null;
      let containers = 0;
      const samples = [];
      do {
        const data = await this.gql(ctx, Q_CONTAINERS_OBJECTS, {
          filters: where, search: containerQuery.search || null, first: this.options.containerPage, after,
          objectTypes: targetTypes.length ? targetTypes : null, objectsFirst: this.options.objectsPerContainer,
        }, 'Conteneurs et leur contenu');
        const conn = data.containers;
        for (const edge of conn.edges) {
          const c = edge.node;
          containers++;
          if (samples.length < 6) samples.push(c.representative?.main);
          (c.objects?.edges || []).forEach((e) => e?.node?.id && ids.add(e.node.id));
          let objAfter = c.objects?.pageInfo?.hasNextPage ? c.objects.pageInfo.endCursor : null;
          while (objAfter) {
            const more = await this.gql(ctx, Q_CONTAINER_OBJECTS_PAGE, {
              id: c.id, objectTypes: targetTypes.length ? targetTypes : null, first: this.options.objectsPerContainer, after: objAfter,
            }, `Contenu de ${c.representative?.main || c.id} (suite)`);
            const oc = more.container.objects;
            oc.edges.forEach((e) => e?.node?.id && ids.add(e.node.id));
            objAfter = oc.pageInfo.hasNextPage ? oc.pageInfo.endCursor : null;
          }
        }
        after = conn.pageInfo.hasNextPage ? conn.pageInfo.endCursor : null;
      } while (after);
      s.sample = samples;
      s.label += ` (${containers} conteneur${containers > 1 ? 's' : ''})`;
      this.done(ctx, s, ids.size);
      ctx.depth--;
      return [...ids];
    }
  }

  // ---------------------------------------------------------------------------
  // Agrégations pour les widgets
  // ---------------------------------------------------------------------------
  // Champs lus sur les entités (DISPLAY_FIELDS) → types concrets qui les portent (absent = tous).
  // Sert à ne proposer, dans les widgets, que les attributs du type choisi.
  const ACTOR_TYPES = ['Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual'];
  const SEEN_TYPES = [...ACTOR_TYPES, 'Campaign', 'Infrastructure', 'Incident'];
  const ALIAS_TYPES = [...SEEN_TYPES, 'Malware', 'Tool', 'Channel', 'Narrative', 'Event', 'Language', 'Data-Source', 'Data-Component'];
  const CASES = ['Case-Incident', 'Case-Rfi', 'Case-Rft'];
  const SDOS_REL = [...SDOS, REL];
  const FIELD_TYPES = {
    created: SDOS_REL, modified: SDOS_REL, status: SDOS, confidence: SDOS_REL,
    relationship_type: [REL], from: [REL], to: [REL], start_time: ['Event', REL], stop_time: ['Event', REL],
    published: ['Report'], report_types: ['Report'], context: ['Grouping'], note_types: ['Note'], likelihood: ['Note'],
    attribute_abstract: ['Note'], opinion: ['Opinion'], explanation: ['Opinion'],
    first_observed: ['Observed-Data'], last_observed: ['Observed-Data'], number_observed: ['Observed-Data'],
    priority: CASES, response_types: ['Case-Incident'], information_types: ['Case-Rfi'], takedown_types: ['Case-Rft'],
    rating: ['Feedback'], due_date: ['Task'], collection_layers: ['Data-Source'], security_platform_type: ['SecurityPlatform'],
    product: ['Malware-Analysis'], result_name: ['Malware-Analysis'], result: ['Malware-Analysis'], submitted: ['Malware-Analysis'],
    aliases: [...ALIAS_TYPES, 'Country'], first_seen: SEEN_TYPES, last_seen: SEEN_TYPES,
    primary_motivation: ACTOR_TYPES, secondary_motivations: ACTOR_TYPES, resource_level: ACTOR_TYPES,
    threat_actor_types: THREAT_ACTORS, sophistication: THREAT_ACTORS, roles: THREAT_ACTORS,
    gender: ['Threat-Actor-Individual'], marital_status: ['Threat-Actor-Individual'], eye_color: ['Threat-Actor-Individual'], hair_color: ['Threat-Actor-Individual'],
    malware_types: ['Malware'], is_family: ['Malware'], architecture_execution_envs: ['Malware'], implementation_languages: ['Malware'], capabilities: ['Malware'],
    tool_types: ['Tool'], tool_version: ['Tool'],
    killChainPhases: ['Attack-Pattern', 'Malware', 'Tool', 'Indicator', 'Infrastructure', REL],
    x_mitre_id: ['Attack-Pattern', 'Course-Of-Action'], x_mitre_platforms: ['Attack-Pattern', 'Indicator'],
    x_opencti_cvss_base_score: ['Vulnerability'], x_opencti_cvss_base_severity: ['Vulnerability'], x_opencti_cvss_v4_base_severity: ['Vulnerability'],
    x_opencti_cisa_kev: ['Vulnerability'], x_opencti_cwe: ['Vulnerability'],
    pattern_type: ['Indicator'], indicator_types: ['Indicator'], x_opencti_main_observable_type: ['Indicator'], x_opencti_detection: ['Indicator'],
    infrastructure_types: ['Infrastructure'], incident_type: ['Incident'], severity: ['Incident', ...CASES], source: ['Incident'],
    channel_types: ['Channel'], narrative_types: ['Narrative'], event_types: ['Event'],
    x_opencti_organization_type: ['Organization'], x_opencti_reliability: ['Organization', 'Individual', 'System', 'Sector', 'Report'],
    observable_value: SCOS, x_opencti_score: [...SCOS, 'Indicator'],
    vendor: ['Software'], version: ['Software'], cpe: ['Software'], x_opencti_product: ['Software'], languages: ['Software'],
    mime_type: ['StixFile'], rir: ['Autonomous-System'], account_type: ['User-Account'],
    issuer: ['X509-Certificate'], is_self_signed: ['X509-Certificate'], signature_algorithm: ['X509-Certificate'],
  };
  /**
   * Attributs filtrables (filterKeysSchema d'OpenCTI, js/opencti-filters.js) pour ces types :
   * [{ key, kind, vocab, vocabs, label, types }] ; kind : string, text, date, integer, float, boolean,
   * vocabulary, ref ; types = types concrets qui portent l'attribut s'il n'est pas commun, sinon null ;
   * vocabs = catégorie de vocabulaire par type quand elle en dépend (sévérité des incidents / des cas).
   */
  function filterable(types) {
    const FK = (OD.filterKeys && OD.filterKeys.types) || {};
    const list = asList(types).filter(Boolean);
    const want = list.length ? list : ['Stix-Core-Object'];
    const concrete = expandTypes(want).filter((t) => FK[t]);
    const byKey = new Map();
    const take = (t, [key, kind, vocab]) => {
      if (!byKey.has(key)) byKey.set(key, { key, kind, vocab: vocab || null, vocabs: {}, has: new Set() });
      const e = byKey.get(key);
      if (vocab) { e.vocabs[t] = vocab; if (!e.vocab) e.vocab = vocab; }
      if (kind !== e.kind && kind === 'vocabulary') { e.kind = kind; e.vocab = vocab; }
    };
    want.forEach((t) => (FK[t] || []).forEach((d) => take(t, d)));
    concrete.forEach((t) => (FK[t] || []).forEach((d) => { take(t, d); byKey.get(d[0]).has.add(t); }));
    const label0 = want.length === 1 ? want[0] : null;
    return [...byKey.values()].map((e) => ({
      key: e.key, kind: e.kind, vocab: e.vocab, vocabs: e.vocabs, label: L(e.key, label0),
      types: !concrete.length || e.has.size === concrete.length ? null : [...e.has],
    }));
  }
  /** Nature d'un attribut (date, nombre…) pour ces types ; null si inconnu. */
  function fieldKind(key, types) {
    const f = filterable(types).find((x) => x.key === key) || filterable(['Stix-Core-Object', REL]).find((x) => x.key === key);
    return f ? f.kind : null;
  }
  /** Catégorie de vocabulaire d'un attribut pour ces types (la sévérité dépend du type). */
  function vocabOf(key, types) {
    const f = filterable(types).find((x) => x.key === key);
    if (!f) return (OD.LABELS.VOCAB_FIELDS || {})[key] || null;
    const t = asList(types).find((x) => f.vocabs[x]);
    return (t && f.vocabs[t]) || f.vocab;
  }

  /** Le champ existe-t-il sur au moins un de ces types (abstraits ou concrets ; vide = oui) ? */
  function fieldApplies(key, types) {
    const want = expandTypes(asList(types).filter(Boolean));
    const has = FIELD_TYPES[key];
    return !has || !want.length || want.some((t) => has.includes(t));
  }
  /** Valeur d'un champ, quel que soit son alias dans DISPLAY_FIELDS. */
  function fieldValue(n, key) {
    if (key === 'from' || key === 'to') return n[key] ? n[key].representative?.main || n[key].relationship_type : undefined;
    if (key === 'x_mitre_platforms') return n.x_mitre_platforms ?? n.indicator_platforms;
    if (key === 'aliases') return n.aliases ?? n.x_opencti_aliases;
    if (key === 'killChainPhases') return n.killChainPhases ? [...new Set(n.killChainPhases.map((k) => k.phase_name))] : undefined;
    return n[key];
  }

  // Répartition des résultats (« Une valeur par ») ou des entités liées (« Valeur retenue pour chaque… »).
  // types : types concrets qui portent l'attribut (absent = tous) ; voir groupByFor.
  const none = (s = '(aucun)') => (v) => (v == null || v === '' || (Array.isArray(v) && !v.length) ? [s] : asList(v).map(String));
  const yesNo = (v) => [v == null ? '(n/a)' : v ? 'Oui' : 'Non'];
  const bucket = (v, size = 20) => [v == null ? '(n/a)' : `${Math.floor(v / size) * size}–${Math.floor(v / size) * size + size - 1}`];
  const year = (v) => [(v || '').slice(0, 4) || '(n/a)'];
  // Extrémité d'une relation : nom affiché, ou « relation <type> » quand c'est une relation
  const endName = (x) => (!x ? '(inconnue)' : x.relationship_type && !x.representative ? `relation ${x.relationship_type}` : x.representative?.main || '(inconnue)');
  const ACTORS = ACTOR_TYPES;
  const field = (k, types, get = none(), label = L(k)) => ({ label, types, get: (n) => get(n[k]) });
  const GROUP_BY = {
    // Communs à toutes les entités et observables
    entity_type: { label: L('entity_type'), get: (n) => [n.entity_type] },
    author: { label: L('createdBy'), get: (n) => [n.createdBy?.name || '(aucun)'] },
    author_type: { label: 'Type d’auteur', get: (n) => [n.createdBy?.entity_type || '(aucun)'] },
    label: { label: L('objectLabel'), get: (n) => (n.objectLabel?.length ? n.objectLabel.map((l) => l.value) : ['(aucun)']) },
    marking: { label: L('objectMarking'), get: (n) => (n.objectMarking?.length ? n.objectMarking.map((m) => m.definition) : ['(aucun)']) },
    marking_type: { label: 'Type de marquage', get: (n) => (n.objectMarking?.length ? [...new Set(n.objectMarking.map((m) => m.definition_type || '(n/a)'))] : ['(aucun)']) },
    // Entités (SDO) : pas de statut, de confiance ni de date de création originale sur les observables
    confidence: { label: L('confidence'), types: SDOS_REL, get: (n) => bucket(n.confidence) },
    status: { label: L('status'), types: SDOS, get: (n) => [n.status?.template?.name || '(aucun)'] },
    created_year: { label: `${L('created')} (année)`, types: SDOS_REL, get: (n) => year(n.created) },
    // Relations (page Relations d'OpenCTI)
    relationship_type: { label: L('relationship_type'), types: [REL], get: (n) => [n.relationship_type || '(n/a)'] },
    rel_from: { label: L('from'), types: [REL], get: (n) => [endName(n.from)] },
    rel_to: { label: L('to'), types: [REL], get: (n) => [endName(n.to)] },
    rel_from_type: { label: L('fromTypes'), types: [REL], get: (n) => [n.from?.entity_type || '(inconnue)'] },
    rel_to_type: { label: L('toTypes'), types: [REL], get: (n) => [n.to?.entity_type || '(inconnue)'] },
    start_year: { label: `${L('start_time', REL)} (année)`, types: [REL], get: (n) => year(n.start_time) },
    stop_year: { label: `${L('stop_time', REL)} (année)`, types: [REL], get: (n) => year(n.stop_time) },
    score: { label: L('x_opencti_score'), types: [...SCOS, 'Indicator'], get: (n) => bucket(n.x_opencti_score) },
    // Conteneurs
    report_types: field('report_types', ['Report']),
    published_year: { label: `${L('published')} (année)`, types: ['Report'], get: (n) => year(n.published) },
    context: field('context', ['Grouping']),
    note_types: field('note_types', ['Note']),
    likelihood: { label: L('likelihood'), types: ['Note'], get: (n) => bucket(n.likelihood) },
    priority: field('priority', CASES, none('(n/a)')),
    response_types: field('response_types', ['Case-Incident']),
    information_types: field('information_types', ['Case-Rfi']),
    takedown_types: field('takedown_types', ['Case-Rft']),
    opinion: field('opinion', ['Opinion'], none('(n/a)')),
    rating: field('rating', ['Feedback'], none('(n/a)')),
    number_observed: { label: L('number_observed'), types: ['Observed-Data'], get: (n) => bucket(n.number_observed, 10) },
    // Menaces
    motivation: field('primary_motivation', ACTORS, none('(aucune)')),
    secondary_motivations: field('secondary_motivations', ACTORS, none('(aucune)')),
    resource_level: field('resource_level', ACTORS, none('(n/a)')),
    threat_actor_types: field('threat_actor_types', THREAT_ACTORS),
    sophistication: field('sophistication', THREAT_ACTORS, none('(n/a)')),
    roles: field('roles', THREAT_ACTORS),
    gender: field('gender', ['Threat-Actor-Individual'], none('(n/a)')),
    marital_status: field('marital_status', ['Threat-Actor-Individual'], none('(n/a)')),
    eye_color: field('eye_color', ['Threat-Actor-Individual'], none('(n/a)')),
    hair_color: field('hair_color', ['Threat-Actor-Individual'], none('(n/a)')),
    malware_types: field('malware_types', ['Malware']),
    is_family: field('is_family', ['Malware'], yesNo),
    architecture_execution_envs: field('architecture_execution_envs', ['Malware']),
    implementation_languages: field('implementation_languages', ['Malware']),
    capabilities: field('capabilities', ['Malware'], none('(aucune)')),
    tool_types: field('tool_types', ['Tool']),
    tool_version: field('tool_version', ['Tool'], none('(n/a)')),
    kill_chain_phase: { label: L('killChainPhases'), types: FIELD_TYPES.killChainPhases, get: (n) => none('(aucune)')(fieldValue(n, 'killChainPhases')) },
    platforms: { label: L('x_mitre_platforms'), types: FIELD_TYPES.x_mitre_platforms, get: (n) => none()(fieldValue(n, 'x_mitre_platforms')) },
    cvss_severity: field('x_opencti_cvss_base_severity', ['Vulnerability'], none('(n/a)')),
    cvss4_severity: field('x_opencti_cvss_v4_base_severity', ['Vulnerability'], none('(n/a)')),
    cisa_kev: field('x_opencti_cisa_kev', ['Vulnerability'], yesNo),
    cwe: field('x_opencti_cwe', ['Vulnerability']),
    pattern_type: field('pattern_type', ['Indicator'], none('(n/a)')),
    indicator_types: field('indicator_types', ['Indicator']),
    main_observable_type: field('x_opencti_main_observable_type', ['Indicator'], none('(n/a)')),
    detection: field('x_opencti_detection', ['Indicator'], yesNo),
    infrastructure_types: field('infrastructure_types', ['Infrastructure']),
    incident_type: field('incident_type', ['Incident'], none('(n/a)')),
    severity: field('severity', ['Incident', ...CASES], none('(n/a)')),
    source: field('source', ['Incident'], none('(n/a)')),
    channel_types: field('channel_types', ['Channel']),
    narrative_types: field('narrative_types', ['Narrative']),
    event_types: field('event_types', ['Event']),
    // Identités
    organization_type: field('x_opencti_organization_type', ['Organization'], none('(n/a)')),
    reliability: field('x_opencti_reliability', ['Organization', 'Individual', 'System', 'Sector', 'Report'], none('(n/a)')),
    security_platform_type: field('security_platform_type', ['SecurityPlatform'], none('(n/a)')),
    collection_layers: field('collection_layers', ['Data-Source']),
    analysis_result: field('result', ['Malware-Analysis'], none('(n/a)')),
    analysis_product: field('product', ['Malware-Analysis'], none('(n/a)')),
    // Observables
    vendor: field('vendor', ['Software']),
    version: field('version', ['Software'], none('(n/a)')),
    product: field('x_opencti_product', ['Software'], none('(n/a)')),
    languages: field('languages', ['Software'], none('(aucune)')),
    mime_type: field('mime_type', ['StixFile'], none('(n/a)')),
    rir: field('rir', ['Autonomous-System'], none('(n/a)')),
    account_type: field('account_type', ['User-Account'], none('(n/a)')),
    issuer: field('issuer', ['X509-Certificate'], none('(n/a)')),
    is_self_signed: field('is_self_signed', ['X509-Certificate'], yesNo),
    signature_algorithm: field('signature_algorithm', ['X509-Certificate'], none('(n/a)')),
  };

  /**
   * Attributs de répartition qui ont un sens pour ces types (abstraits ou concrets ; vide = tous) :
   * [{ key, label, types, common }] — common : porté par tous les types demandés, sinon types = ceux qui le portent.
   */
  function groupByFor(types) {
    const want = expandTypes(asList(types).filter(Boolean));
    const all = !want.length;
    return Object.entries(GROUP_BY).flatMap(([key, g]) => {
      if (!g.types) return [{ key, label: g.label, types: want, common: true }];
      const hit = all ? g.types : want.filter((t) => g.types.includes(t));
      if (!hit.length) return [];
      return [{ key, label: g.label, types: hit, common: !all && hit.length === want.length }];
    });
  }

  const DATE_FIELDS = Object.fromEntries(OD.LABELS.DATE_FIELDS.map((k) => [k, L(k)]));

  /** weight(n) : poids d'un résultat (1 par défaut ; nombre de liens quand le widget compte les liens). */
  function groupBy(items, key, weight = null) {
    const g = GROUP_BY[key] || GROUP_BY.entity_type;
    const counts = new Map();
    items.forEach((n) => { const w = weight ? weight(n) : 1; if (w) g.get(n).forEach((k) => counts.set(k, (counts.get(k) || 0) + w)); });
    return [...counts.entries()].map(([k, v]) => ({ key: k, count: v })).sort((a, b) => b.count - a.count || String(a.key).localeCompare(String(b.key)));
  }

  // Clé de période pour une date ISO. unit : day | week | month | quarter | year.
  // En heure locale, comme les dates affichées et les bornes de la temporalité
  // (« du 1er janvier » = minuit local) : sinon une date du 1er janvier à 00:30
  // à Paris tomberait en décembre.
  const pad = (n) => String(n).padStart(2, '0');
  const ymd = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  function periodKey(iso, unit) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return null;
    const y = d.getFullYear(), m = d.getMonth();
    if (unit === 'year') return `${y}`;
    if (unit === 'quarter') return `${y}-T${Math.floor(m / 3) + 1}`;
    if (unit === 'month') return `${y}-${pad(m + 1)}`;
    if (unit === 'week') return ymd(new Date(y, m, d.getDate() - ((d.getDay() + 6) % 7))); // lundi de la semaine
    return ymd(d);
  }
  function nextKey(k, unit) {
    if (unit === 'year') return String(Number(k) + 1);
    if (unit === 'quarter') { let [y, q] = k.split('-T').map(Number); q++; if (q > 4) { q = 1; y++; } return `${y}-T${q}`; }
    if (unit === 'month') { let [y, m] = k.split('-').map(Number); m++; if (m > 12) { m = 1; y++; } return `${y}-${pad(m)}`; }
    const [y, m, d] = k.split('-').map(Number);
    return ymd(new Date(y, m - 1, d + (unit === 'week' ? 7 : 1))); // jours calendaires (changement d'heure compris)
  }
  const dateOf = (n, field) => n[field] || (field === 'published' ? null : n.created_at);

  /** Plusieurs séries temporelles alignées sur les mêmes périodes (périodes vides comprises). */
  function timeSeries(seriesItems, field = 'created', unit = 'month', bounds = null, weights = null) {
    const maps = seriesItems.map((items, i) => {
      const m = new Map();
      const wt = weights && weights[i];
      items.forEach((n) => { const d = dateOf(n, field); const k = d && periodKey(d, unit); const w = wt ? wt(n) : 1; if (k && w) m.set(k, (m.get(k) || 0) + w); });
      return m;
    });
    const all = [...new Set(maps.flatMap((m) => [...m.keys()]))].sort();
    // Avec une période, l'axe couvre toute la période (périodes vides comprises)
    if (bounds && (bounds.start || bounds.end)) {
      const lo = bounds.start ? periodKey(bounds.start.toISOString(), unit) : all[0];
      const hi = periodKey((bounds.end || new Date()).toISOString(), unit);
      if (lo) all.unshift(lo);
      all.push(hi);
      all.sort();
    }
    if (!all.length) return { keys: [], values: maps.map(() => []) };
    const keys = [];
    for (let k = all[0], guard = 0; k <= all[all.length - 1] && guard < 2000; k = nextKey(k, unit), guard++) keys.push(k);
    return { keys, values: maps.map((m) => keys.map((k) => m.get(k) || 0)) };
  }

  function timeline(items, field = 'created', unit = 'month') {
    const { keys, values } = timeSeries([items], field, unit);
    return keys.map((key, i) => ({ key, count: values[0][i] }));
  }

  OD.Transport = Transport;
  OD.Engine = Engine;
  OD.dsl = { describeQuery, describeCond, asList };
  OD.types = { TYPE_TREE, expandTypes, possibleRelations };
  OD.match = { matchText, fold, MATCH_LABEL, matchProps, normColor, NAMED };
  OD.agg = { GROUP_BY, groupByFor, DATE_FIELDS, groupBy, timeline, timeSeries, periodKey };
  OD.text = { TEXT_FIELDS, searchValue };
  OD.fields = { TYPES: FIELD_TYPES, applies: fieldApplies, value: fieldValue, filterable, kind: fieldKind, vocab: vocabOf };
  OD.queries = { DISPLAY_FIELDS, REL_FIELDS, Q_OBJECTS, Q_RELS, Q_CONTAINERS_OBJECTS, Q_RELATIONSHIPS };
  OD.rel = { TYPE: REL, isQuery: isRelQuery };
})(typeof window !== 'undefined' ? window : globalThis);
