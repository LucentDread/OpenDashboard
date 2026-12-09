/*
 * OpenDashboard — serveur GraphQL simulé, exécuté dans le navigateur.
 *
 * Le schéma ci-dessous est un SOUS-ENSEMBLE du schéma OpenCTI 6.7.7 : mêmes
 * noms de types, de champs, d'arguments et même format FilterGroup. Une requête
 * qui passe la validation ici a donc de bonnes chances de passer sur une vraie
 * instance (sans garantie : seuls les champs utiles au POC sont repris).
 *
 * La sémantique des filtres reproduit celle d'OpenCTI pour les clés utilisées
 * par le moteur : entity_type, ids, name/description/…, objectLabel,
 * objectMarking, createdBy, objects, regardingOf, fromOrToId, relationship_type.
 *
 * Usage : const server = OD.createMockServer(graphqlLib, OD.mockData.build());
 *         const { data, errors } = await server.execute(query, variables);
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});

  const TYPE_NAMES = {
    'Report': 'Report', 'Grouping': 'Grouping', 'Intrusion-Set': 'IntrusionSet',
    'Threat-Actor-Group': 'ThreatActorGroup', 'Campaign': 'Campaign', 'Malware': 'Malware',
    'Tool': 'Tool', 'Attack-Pattern': 'AttackPattern', 'Vulnerability': 'Vulnerability',
    'Country': 'Country', 'Sector': 'Sector', 'Organization': 'Organization',
    'Software': 'Software', 'IPv4-Addr': 'IPv4Addr', 'Domain-Name': 'DomainName',
    'Note': 'Note', 'Case-Incident': 'CaseIncident', 'Threat-Actor-Individual': 'ThreatActorIndividual', 'Indicator': 'Indicator',
    'Infrastructure': 'Infrastructure', 'Incident': 'Incident', 'Channel': 'Channel', 'Narrative': 'Narrative', 'Event': 'Event',
    'Individual': 'Individual', 'StixFile': 'StixFile', 'Autonomous-System': 'AutonomousSystem', 'User-Account': 'UserAccount',
    'X509-Certificate': 'X509Certificate',
  };

  const COMMON = `
    id: ID!
    standard_id: String!
    entity_type: String!
    parent_types: [String]!
    representative: Representative!
    is_inferred: Boolean!
    created_at: DateTime!
    updated_at: DateTime!
    createdBy: Identity
    objectMarking: [MarkingDefinition!]
    objectLabel: [Label!]
    containers(first: Int, entityTypes: [String!]): ContainerConnection
    stixCoreRelationships(first: Int, after: ID, relationship_type: String, fromTypes: [String], toTypes: [String], filters: FilterGroup): StixCoreRelationshipConnection
    confidence: Int
    created: DateTime
    modified: DateTime`;
  const SDO = `${COMMON}
    status: Status`;
  // Observables : pas de statut ; valeur, score et description propres.
  const SCO = `${COMMON}
    observable_value: String!
    x_opencti_score: Int
    x_opencti_description: String`;
  const OBJECTS_FIELD = `objects(first: Int, after: ID, orderMode: OrderingMode, filters: FilterGroup, search: String, types: [String], all: Boolean): StixObjectOrStixRelationshipRefConnection`;
  const LIST_ARGS = `first: Int, after: ID, orderMode: OrderingMode, filters: FilterGroup, search: String`;

  const SDL = `
    scalar DateTime
    scalar Any
    scalar StixRef
    enum FilterMode { and or }
    enum FilterOperator { eq not_eq lt lte gt gte match wildcard contains not_contains ends_with not_ends_with starts_with not_starts_with script nil not_nil search within }
    enum OrderingMode { asc desc }
    enum StixCoreObjectsOrdering { name entity_type created_at updated_at created modified published _score }
    enum StatsOperation { count sum }
    type Distribution { label: String! value: Int entity: StixObjectOrStixRelationshipOrCreator }
    input FilterGroup { mode: FilterMode! filters: [Filter!]! filterGroups: [FilterGroup!]! }
    input Filter { key: [String!]! values: [Any!]! operator: FilterOperator mode: FilterMode }

    enum VocabularyCategory { account_type_ov attack_motivation_ov attack_resource_level_ov case_severity_ov case_priority_ov channel_types_ov collection_layers_ov event_type_ov grouping_context_ov implementation_language_ov incident_response_types_ov incident_type_ov incident_severity_ov indicator_type_ov infrastructure_type_ov integrity_level_ov malware_capabilities_ov malware_result_ov malware_type_ov platforms_ov opinion_ov organization_type_ov pattern_type_ov permissions_ov processor_architecture_ov reliability_ov report_types_ov request_for_information_types_ov request_for_takedown_types_ov security_platform_type_ov service_status_ov service_type_ov start_type_ov threat_actor_group_type_ov threat_actor_group_role_ov threat_actor_group_sophistication_ov threat_actor_individual_type_ov threat_actor_individual_role_ov threat_actor_individual_sophistication_ov tool_types_ov note_types_ov gender_ov marital_status_ov hair_color_ov eye_color_ov persona_type_ov }
    type AppInfo { version: String! }
    type StixRelationshipSchema { key: String! values: [String!]! }
    type VocabularyDefinition { key: VocabularyCategory! description: String entity_types: [String!]! }
    type Vocabulary { id: ID! standard_id: String! entity_type: String! name: String! description: String category: VocabularyDefinition! usages: Int! aliases: [String!] builtIn: Boolean order: Int }
    type PageInfo { startCursor: String! endCursor: String! hasNextPage: Boolean! hasPreviousPage: Boolean! globalCount: Int! }
    type Representative { main: String! secondary: String }
    type Label { id: ID! standard_id: String! entity_type: String! value: String color: String }
    enum StatusTemplateOrdering { name _score }
    enum StatusScope { GLOBAL REQUEST_ACCESS }
    type StatusTemplate { id: ID! name: String! color: String! usages: Int }
    type Status { id: ID! template_id: String! template: StatusTemplate type: String! order: Int! disabled: Boolean scope: StatusScope }
    type StatusTemplateEdge { cursor: String! node: StatusTemplate! }
    type StatusTemplateConnection { pageInfo: PageInfo! edges: [StatusTemplateEdge!]! }
    type StatusEdge { cursor: String! node: Status! }
    type StatusConnection { pageInfo: PageInfo! edges: [StatusEdge!]! }
    type MarkingDefinition { id: ID! standard_id: String! entity_type: String! definition_type: String definition: String x_opencti_color: String x_opencti_order: Int! }

    interface StixCoreObject { ${COMMON} }
    interface StixDomainObject { ${SDO} }
    interface Container { ${SDO} ${OBJECTS_FIELD} }
    interface Identity { ${SDO} name: String! description: String }
    interface Location { ${SDO} name: String! description: String latitude: Float longitude: Float x_opencti_aliases: [String] }
    interface ThreatActor { ${SDO} name: String! description: String aliases: [String] }

    type KillChainPhase { id: ID! standard_id: String! entity_type: String! kill_chain_name: String! phase_name: String! x_opencti_order: Int }
    type Report implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String content: String content_mapping: String report_types: [String] x_opencti_reliability: String published: DateTime! ${OBJECTS_FIELD} }
    type Note implements StixCoreObject & StixDomainObject & Container { ${SDO} attribute_abstract: String content: String! authors: [String] note_types: [String] likelihood: Int ${OBJECTS_FIELD} }
    type CaseIncident implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String content: String severity: String priority: String response_types: [String!] ${OBJECTS_FIELD} }
    type Grouping implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String content: String content_mapping: String context: String! ${OBJECTS_FIELD} }
    type IntrusionSet implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime goals: [String] resource_level: String primary_motivation: String secondary_motivations: [String] }
    type ThreatActorGroup implements StixCoreObject & StixDomainObject & ThreatActor { ${SDO} name: String! description: String aliases: [String] threat_actor_types: [String] first_seen: DateTime last_seen: DateTime roles: [String] goals: [String] sophistication: String resource_level: String primary_motivation: String secondary_motivations: [String] }
    type ThreatActorIndividual implements StixCoreObject & StixDomainObject & ThreatActor { ${SDO} name: String! description: String aliases: [String] threat_actor_types: [String] first_seen: DateTime last_seen: DateTime roles: [String] goals: [String] sophistication: String resource_level: String primary_motivation: String secondary_motivations: [String] gender: String marital_status: String eye_color: String hair_color: String }
    type Campaign implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime objective: String }
    type Malware implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] malware_types: [String] is_family: Boolean architecture_execution_envs: [String] implementation_languages: [String] capabilities: [String] killChainPhases: [KillChainPhase!] }
    type Tool implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] tool_types: [String] tool_version: String killChainPhases: [KillChainPhase!] }
    type AttackPattern implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] x_mitre_id: String x_mitre_platforms: [String!] killChainPhases: [KillChainPhase!] }
    type Vulnerability implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String x_opencti_aliases: [String] x_opencti_cvss_base_score: Float x_opencti_cvss_base_severity: String x_opencti_cvss_v4_base_severity: String x_opencti_cisa_kev: Boolean x_opencti_cwe: [String] }
    type Indicator implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String pattern_type: String pattern: String indicator_types: [String] valid_from: DateTime valid_until: DateTime x_opencti_score: Int x_opencti_detection: Boolean x_opencti_main_observable_type: String x_mitre_platforms: [String] killChainPhases: [KillChainPhase!] }
    type Infrastructure implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] infrastructure_types: [String] first_seen: DateTime last_seen: DateTime killChainPhases: [KillChainPhase!] }
    type Incident implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime objective: String incident_type: String severity: String source: String }
    type Channel implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String channel_types: [String] aliases: [String] }
    type Narrative implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String narrative_types: [String] aliases: [String] }
    type Event implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String event_types: [String] start_time: DateTime stop_time: DateTime aliases: [String] }
    type Country implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float x_opencti_aliases: [String] }
    type Sector implements StixCoreObject & StixDomainObject & Identity { ${SDO} name: String! description: String x_opencti_aliases: [String] x_opencti_reliability: String }
    type Organization implements StixCoreObject & StixDomainObject & Identity { ${SDO} name: String! description: String x_opencti_aliases: [String] x_opencti_reliability: String x_opencti_organization_type: String }
    type Individual implements StixCoreObject & StixDomainObject & Identity { ${SDO} name: String! description: String x_opencti_aliases: [String] x_opencti_reliability: String }
    interface StixCyberObservable { ${SCO} }
    type Software implements StixCoreObject & StixCyberObservable { ${SCO} name: String cpe: String swid: String languages: [String] vendor: String version: String x_opencti_product: String }
    type StixFile implements StixCoreObject & StixCyberObservable { ${SCO} name: String size: Int mime_type: String }
    type AutonomousSystem implements StixCoreObject & StixCyberObservable { ${SCO} number: Int! name: String rir: String }
    type UserAccount implements StixCoreObject & StixCyberObservable { ${SCO} user_id: String account_login: String account_type: String display_name: String }
    type X509Certificate implements StixCoreObject & StixCyberObservable { ${SCO} is_self_signed: Boolean version: String serial_number: String signature_algorithm: String issuer: String subject: String }
    type IPv4Addr implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type DomainName implements StixCoreObject & StixCyberObservable { ${SCO} value: String! }

    type StixCoreRelationship {
      id: ID! standard_id: String! entity_type: String! parent_types: [String]! relationship_type: String!
      description: String confidence: Int start_time: DateTime stop_time: DateTime created: DateTime created_at: DateTime! updated_at: DateTime!
      is_inferred: Boolean!
      from: StixObjectOrStixRelationshipOrCreator
      to: StixObjectOrStixRelationshipOrCreator
      createdBy: Identity objectMarking: [MarkingDefinition!] objectLabel: [Label!]
    }

    union StixObjectOrStixRelationship = MarkingDefinition | Label | Report | Grouping | IntrusionSet | ThreatActorGroup | Campaign | Malware | Tool | AttackPattern | Vulnerability | Country | Sector | Organization | Software | IPv4Addr | DomainName | Note | CaseIncident | ThreatActorIndividual | Indicator | Infrastructure | Incident | Channel | Narrative | Event | Individual | StixFile | AutonomousSystem | UserAccount | X509Certificate | StixCoreRelationship
    union StixObjectOrStixRelationshipOrCreator = MarkingDefinition | Label | Report | Grouping | IntrusionSet | ThreatActorGroup | Campaign | Malware | Tool | AttackPattern | Vulnerability | Country | Sector | Organization | Software | IPv4Addr | DomainName | Note | CaseIncident | ThreatActorIndividual | Indicator | Infrastructure | Incident | Channel | Narrative | Event | Individual | StixFile | AutonomousSystem | UserAccount | X509Certificate | StixCoreRelationship

    type StixCoreObjectEdge { cursor: String! node: StixCoreObject! }
    type StixCoreObjectConnection { pageInfo: PageInfo! edges: [StixCoreObjectEdge!]! }
    type StixDomainObjectEdge { cursor: String! node: StixDomainObject! }
    type StixDomainObjectConnection { pageInfo: PageInfo! edges: [StixDomainObjectEdge!]! }
    type ContainerEdge { cursor: String! node: Container! }
    type ContainerConnection { pageInfo: PageInfo! edges: [ContainerEdge!]! }
    type ReportEdge { cursor: String! node: Report! }
    type ReportConnection { pageInfo: PageInfo! edges: [ReportEdge!]! }
    type IntrusionSetEdge { cursor: String! node: IntrusionSet! }
    type IntrusionSetConnection { pageInfo: PageInfo! edges: [IntrusionSetEdge!]! }
    type MalwareEdge { cursor: String! node: Malware! }
    type MalwareConnection { pageInfo: PageInfo! edges: [MalwareEdge!]! }
    type StixCoreRelationshipEdge { cursor: String! node: StixCoreRelationship! }
    type StixCoreRelationshipConnection { pageInfo: PageInfo! edges: [StixCoreRelationshipEdge!]! }
    type LabelEdge { cursor: String! node: Label! }
    type LabelConnection { pageInfo: PageInfo! edges: [LabelEdge!]! }
    type IdentityEdge { cursor: String! node: Identity! }
    type IdentityConnection { pageInfo: PageInfo! edges: [IdentityEdge!]! }
    type VocabularyEdge { cursor: String! node: Vocabulary! }
    type VocabularyConnection { pageInfo: PageInfo! edges: [VocabularyEdge!]! }
    type MarkingDefinitionEdge { cursor: String! node: MarkingDefinition! }
    type MarkingDefinitionConnection { pageInfo: PageInfo! edges: [MarkingDefinitionEdge!]! }
    type StixObjectOrStixRelationshipRefEdge { cursor: String! types: [String]! node: StixObjectOrStixRelationship! }
    type StixObjectOrStixRelationshipRefConnection { pageInfo: PageInfo! edges: [StixObjectOrStixRelationshipRefEdge] }

    type Query {
      about: AppInfo
      stixCoreObject(id: String!): StixCoreObject
      stixCoreObjects(${LIST_ARGS}, types: [String], orderBy: StixCoreObjectsOrdering): StixCoreObjectConnection
      stixCoreObjectsDistribution(objectId: [String], relationship_type: [String], toTypes: [String], elementWithTargetTypes: [String], startDate: DateTime, endDate: DateTime, dateAttribute: String, operation: StatsOperation!, field: String!, order: String, limit: Int, types: [String], filters: FilterGroup, search: String): [Distribution]
      bookmarks(first: Int, after: ID, types: [String], filters: FilterGroup): StixDomainObjectConnection
      stixDomainObjects(${LIST_ARGS}, types: [String]): StixDomainObjectConnection
      container(id: String): Container
      containers(${LIST_ARGS}, toStix: Boolean): ContainerConnection
      reports(${LIST_ARGS}, toStix: Boolean): ReportConnection
      intrusionSets(${LIST_ARGS}, toStix: Boolean): IntrusionSetConnection
      malwares(${LIST_ARGS}, toStix: Boolean): MalwareConnection
      stixCoreRelationships(
        first: Int, after: ID, orderMode: OrderingMode,
        fromOrToId: [String], elementWithTargetTypes: [String],
        fromId: [String], fromRole: String, fromTypes: [String],
        toId: [String], toRole: String, toTypes: [String],
        relationship_type: [String], search: String, filters: FilterGroup
      ): StixCoreRelationshipConnection
      labels(${LIST_ARGS}): LabelConnection
      identities(${LIST_ARGS}, types: [String], toStix: Boolean): IdentityConnection
      vocabularies(category: VocabularyCategory, ${LIST_ARGS}): VocabularyConnection
      schemaRelationsTypesMapping: [StixRelationshipSchema!]!
      markingDefinitions(${LIST_ARGS}): MarkingDefinitionConnection
      statusTemplates(first: Int, after: ID, orderBy: StatusTemplateOrdering, orderMode: OrderingMode, search: String): StatusTemplateConnection
      statuses(first: Int, after: ID, orderMode: OrderingMode, filters: FilterGroup, search: String, scope: StatusScope): StatusConnection
    }
  `;

  // ---------------------------------------------------------------------------
  // Évaluation des filtres (FilterGroup) sur un objet du jeu de données
  // ---------------------------------------------------------------------------
  const asArray = (v) => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
  const norm = (v) => (typeof v === 'string' ? v.toLowerCase() : v);
  const DATE_KEYS = new Set(['created', 'modified', 'created_at', 'updated_at', 'published', 'first_seen', 'last_seen', 'start_time', 'stop_time']);
  const NEGATIVE = new Set(['not_eq', 'not_contains', 'not_starts_with', 'not_ends_with', 'nil']);

  function createFilterEngine(db) {
    function valuesOf(o, key) {
      switch (key) {
        case 'entity_type': return [o.entity_type, ...(o.parent_types || [])];
        case 'ids': case 'id': return [o.id, o.standard_id];
        case 'objectLabel': return o.labels || [];
        case 'objectMarking': return o.markings || [];
        case 'workflow_id': case 'x_opencti_workflow_id': {
          const st = o.status && db.statusById.get(o.status);
          return st ? [st.id, st.template_id] : [];
        }
        case 'createdBy': return o.createdBy ? [o.createdBy] : [];
        case 'objects': return o.objects || [];
        case 'alias': return [...(o.aliases || []), ...(o.x_opencti_aliases || [])];
        case 'relationship_type': return o.relationship_type ? [o.relationship_type, ...(o.parent_types || [])] : [];
        case 'fromId': return o.fromId ? [o.fromId] : [];
        case 'toId': return o.toId ? [o.toId] : [];
        case 'fromOrToId': return [o.fromId, o.toId].filter(Boolean);
        case 'fromTypes': { const f = db.byId.get(o.fromId); return f ? [f.entity_type, ...f.parent_types] : []; }
        case 'toTypes': { const t = db.byId.get(o.toId); return t ? [t.entity_type, ...t.parent_types] : []; }
        default: {
          const v = o[key];
          if (v === undefined || v === null) return [];
          return Array.isArray(v) ? v : [v];
        }
      }
    }

    function compare(attr, value, op, key) {
      if (DATE_KEYS.has(key)) { attr = Date.parse(attr); value = Date.parse(value); }
      else if (typeof attr === 'number') value = Number(value);
      switch (op) {
        case 'gt': return attr > value;
        case 'gte': return attr >= value;
        case 'lt': return attr < value;
        case 'lte': return attr <= value;
        default: return false;
      }
    }

    // Même contrat qu'OpenCTI (database/engine.js) : values = [{ key: 'id', values, operator? },
    // { key: 'relationship_type', values }]. La négation passe par l'opérateur de la valeur id.
    function regardingOf(o, f) {
      const spec = {};
      (f.values || []).forEach((v) => { if (v && v.key) spec[v.key] = v; });
      if (!spec.id && !spec.relationship_type) throw new Error('Id or dynamic or relationship type are needed for this filtering key');
      const ids = new Set(spec.id?.values || []);
      const types = new Set(spec.relationship_type?.values || []);
      const negate = (spec.id?.operator || 'eq') === 'not_eq';
      const rels = db.relsByEntity.get(o.id) || [];
      const found = rels.some((rl) => {
        if (types.size && !types.has(rl.relationship_type)) return false;
        if (!ids.size) return true;
        const other = rl.fromId === o.id ? rl.toId : rl.fromId;
        const otherStd = db.byId.get(other)?.standard_id;
        return ids.has(other) || ids.has(otherStd);
      });
      return negate ? !found : found;
    }

    // Opérateur « search » d'OpenCTI (processSearch + elGenerateFieldTextSearchShould) sur un
    // champ analysé : vrai si l'une des expressions entre guillemets apparaît telle quelle, ou si
    // l'un des autres mots commence un mot du texte. Insensible à la casse ; HTML ignoré.
    const words = (s) => String(s || '').replace(/<[^>]*>/g, ' ').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    function fullText(attrs, value) {
      const text = attrs.flatMap(words);
      if (!text.length) return false;
      const joined = ` ${text.join(' ')} `;
      const q = String(value || '');
      const phrases = (q.match(/"[^"]+"/g) || []).map((p) => words(p)).filter((w) => w.length);
      const rest = words(q.replace(/"[^"]+"/g, ' '));
      return phrases.some((p) => joined.includes(` ${p.join(' ')} `)) || rest.some((w) => text.some((t) => t.startsWith(w)));
    }
    // Champs indexés sans sous-champ keyword (format « text ») ou au keyword limité à 512 caractères :
    // contains / starts_with / ends_with / eq d'OpenCTI les cherchent dans .keyword.
    const KEYWORD_LIMIT = { description: 0, content: 512 };

    function matchFilter(o, f) {
      const op = f.operator || 'eq';
      const keys = Array.isArray(f.key) ? f.key : [f.key];
      return keys.some((key) => {
        if (key === 'regardingOf') return regardingOf(o, f);
        // Comme OpenCTI 6.7 : « ids » n'accepte pas le mode and, et ignore not_eq (la négation passe par « id »).
        if (key === 'ids' && f.mode === 'and' && (f.values || []).length > 1) throw new Error("Unsupported filter: 'And' operator between values of a filter with key = 'ids' is not supported");
        if (key === 'ids' && NEGATIVE.has(op)) return true;
        let attrs = valuesOf(o, key);
        if (op === 'search') return asArray(f.values).some((v) => fullText(attrs, v));
        if (key in KEYWORD_LIMIT && ['eq', 'contains', 'starts_with', 'ends_with'].includes(op)) attrs = attrs.filter((a) => typeof a === 'string' && a.length <= KEYWORD_LIMIT[key]);
        if (op === 'nil') return attrs.length === 0 || attrs.every((a) => a === '' || a === null);
        if (op === 'not_nil') return attrs.length > 0 && attrs.some((a) => a !== '' && a !== null);
        const mode = f.mode || (NEGATIVE.has(op) ? 'and' : 'or');
        const test = (value) => {
          const v = norm(value);
          const A = attrs.map(norm);
          switch (op) {
            case 'eq': return A.includes(v);
            case 'not_eq': return !A.includes(v);
            case 'contains': case 'match': case 'wildcard': return A.some((a) => typeof a === 'string' && a.includes(String(v)));
            case 'not_contains': return !A.some((a) => typeof a === 'string' && a.includes(String(v)));
            case 'starts_with': return A.some((a) => typeof a === 'string' && a.startsWith(String(v)));
            case 'not_starts_with': return !A.some((a) => typeof a === 'string' && a.startsWith(String(v)));
            case 'ends_with': return A.some((a) => typeof a === 'string' && a.endsWith(String(v)));
            case 'not_ends_with': return !A.some((a) => typeof a === 'string' && a.endsWith(String(v)));
            case 'gt': case 'gte': case 'lt': case 'lte': return attrs.some((a) => compare(a, value, op, key));
            default: throw new Error(`Opérateur non supporté par le mock : ${op}`);
          }
        };
        const values = f.values || [];
        if (!values.length) return true;
        return mode === 'and' ? values.every(test) : values.some(test);
      });
    }

    function matchGroup(o, g) {
      if (!g) return true;
      const results = [
        ...(g.filters || []).map((f) => matchFilter(o, f)),
        ...(g.filterGroups || []).map((sub) => matchGroup(o, sub)),
      ];
      if (!results.length) return true;
      return g.mode === 'or' ? results.some(Boolean) : results.every(Boolean);
    }

    function matchSearch(o, search) {
      if (!search) return true;
      const s = search.toLowerCase();
      return [o.name, o.description, ...(o.aliases || []), ...(o.x_opencti_aliases || [])].some((v) => typeof v === 'string' && v.toLowerCase().includes(s));
    }

    return { matchGroup, matchSearch };
  }

  // ---------------------------------------------------------------------------
  // Serveur
  // ---------------------------------------------------------------------------
  function createMockServer(graphql, data, options = {}) {
    const schema = graphql.buildSchema(SDL);
    const latency = options.latency ?? [60, 220];

    const db = {
      byId: new Map(),
      relsByEntity: new Map(),
      containersByObject: new Map(),
      entities: data.entities,
      relationships: data.relationships,
      statusById: new Map((data.statuses || []).map((x) => [x.id, x])),
    };
    const templateById = new Map((data.statusTemplates || []).map((t) => [t.id, t]));
    const statusView = (x) => (x ? { ...x, scope: 'GLOBAL', disabled: false, template: templateById.get(x.template_id) || null } : null);
    [...data.entities, ...data.relationships, ...data.labels, ...data.markings].forEach((o) => db.byId.set(o.id, o));
    data.relationships.forEach((rl) => {
      [rl.fromId, rl.toId].forEach((id) => {
        if (!db.relsByEntity.has(id)) db.relsByEntity.set(id, []);
        db.relsByEntity.get(id).push(rl);
      });
    });
    data.entities.forEach((c) => (c.objects || []).forEach((oid) => {
      if (!db.containersByObject.has(oid)) db.containersByObject.set(oid, []);
      db.containersByObject.get(oid).push(c);
    }));
    const engine = createFilterEngine(db);
    const relationsMapping = options.relationsMapping || (root.OD && root.OD.relationsMapping ? root.OD.relationsMapping.mapping : {});

    function paginate(list, args, wrap) {
      const first = Math.min(args.first ?? 25, 5000);
      const offset = args.after ? Number(atobSafe(args.after)) + 1 : 0;
      const slice = list.slice(offset, offset + first);
      const edges = slice.map((o, i) => ({ cursor: btoaSafe(String(offset + i)), node: wrap(o), types: ['manual'] }));
      return {
        edges,
        pageInfo: {
          startCursor: edges[0]?.cursor || '',
          endCursor: edges[edges.length - 1]?.cursor || '',
          hasNextPage: offset + first < list.length,
          hasPreviousPage: offset > 0,
          globalCount: list.length,
        },
      };
    }

    function typeFilter(types) {
      if (!types || !types.length) return () => true;
      const set = new Set(types.filter(Boolean));
      return (o) => set.has(o.entity_type) || (o.parent_types || []).some((p) => set.has(p));
    }

    function listEntities(args, baseTypes) {
      const tf = typeFilter(args.types);
      const bf = typeFilter(baseTypes);
      const list = db.entities.filter((o) => bf(o) && tf(o) && engine.matchSearch(o, args.search) && engine.matchGroup(o, args.filters));
      sortList(list, args);
      return paginate(list, args, view);
    }

    // Tri : orderBy/orderMode comme OpenCTI ; _score = pertinence (nom qui commence par la recherche d'abord).
    function sortList(list, args) {
      const by = args.orderBy || (args.search ? '_score' : 'created_at');
      const dir = args.orderMode === 'asc' ? 1 : -1;
      if (by === '_score') {
        const s = (args.search || '').toLowerCase();
        const score = (o) => { const n = (o.name || '').toLowerCase(); return n === s ? 3 : n.startsWith(s) ? 2 : n.includes(s) ? 1 : 0; };
        list.sort((a, b) => score(b) - score(a) || (a.name || '').length - (b.name || '').length);
      } else {
        list.sort((a, b) => dir * String(a[by] ?? '').localeCompare(String(b[by] ?? ''), 'fr'));
      }
    }

    function view(o) {
      if (!o) return null;
      if (o.entity_type === 'Label') return { __typename: 'Label', ...o };
      if (o.entity_type === 'Marking-Definition') return { __typename: 'MarkingDefinition', ...o };
      if (o.relationship_type) return relView(o);
      return {
        ...o,
        __typename: TYPE_NAMES[o.entity_type],
        is_inferred: false,
        // Comme OpenCTI : les techniques ATT&CK sont représentées par « [ID MITRE] nom ».
        representative: { main: o.x_mitre_id ? `[${o.x_mitre_id}] ${o.name}` : (o.name || o.value), secondary: o.description || o.x_opencti_description || null },
        observable_value: o.value || o.name,
        createdBy: () => view(db.byId.get(o.createdBy)),
        objectLabel: () => (o.labels || []).map((id) => view(db.byId.get(id))),
        objectMarking: () => (o.markings || []).map((id) => view(db.byId.get(id))),
        status: () => statusView(o.status && db.statusById.get(o.status)),
        containers: (args) => {
          const list = (db.containersByObject.get(o.id) || []).filter(typeFilter(args.entityTypes));
          return paginate(list, args, view);
        },
        stixCoreRelationships: (args) => {
          let list = db.relsByEntity.get(o.id) || [];
          if (args.relationship_type) list = list.filter((rl) => rl.relationship_type === args.relationship_type);
          list = list.filter((rl) => engine.matchGroup(rl, args.filters));
          return paginate(list, args, relView);
        },
        objects: o.objects ? (args) => {
          const tf = typeFilter(args.types);
          const list = o.objects.map((id) => db.byId.get(id)).filter((e) => e && tf(e) && engine.matchGroup(e, args.filters) && engine.matchSearch(e, args.search));
          if (args.all) args = { ...args, first: 5000 };
          return paginate(list, args, view);
        } : undefined,
      };
    }

    function relView(rl) {
      return {
        ...rl,
        __typename: 'StixCoreRelationship',
        is_inferred: false,
        from: () => view(db.byId.get(rl.fromId)),
        to: () => view(db.byId.get(rl.toId)),
        createdBy: () => view(db.byId.get(rl.createdBy)),
        objectLabel: () => [],
        objectMarking: () => (rl.markings || []).map((id) => view(db.byId.get(id))),
      };
    }

    const rootValue = {
      about: () => ({ version: '6.7.7 (mock)' }),
      stixCoreObject: ({ id }) => view(db.entities.find((e) => e.id === id || e.standard_id === id)),
      stixCoreObjects: (args) => listEntities(args, null),
      stixDomainObjects: (args) => listEntities(args, ['Stix-Domain-Object']),
      container: ({ id }) => view(db.entities.find((e) => (e.id === id || e.standard_id === id) && e.objects)),
      containers: (args) => listEntities(args, ['Container']),
      reports: (args) => listEntities(args, ['Report']),
      intrusionSets: (args) => listEntities(args, ['Intrusion-Set']),
      malwares: (args) => listEntities(args, ['Malware']),
      stixCoreRelationships: (args) => {
        const set = (a) => (a && a.length ? new Set(a) : null);
        const fot = set(args.fromOrToId), fi = set(args.fromId), ti = set(args.toId), rt = set(args.relationship_type);
        const ft = typeFilter(args.fromTypes), tt = typeFilter(args.toTypes);
        const list = db.relationships.filter((rl) =>
          (!fot || fot.has(rl.fromId) || fot.has(rl.toId)) &&
          (!fi || fi.has(rl.fromId)) && (!ti || ti.has(rl.toId)) &&
          (!rt || rt.has(rl.relationship_type)) &&
          ft(db.byId.get(rl.fromId)) && tt(db.byId.get(rl.toId)) &&
          engine.matchGroup(rl, args.filters));
        return paginate(list, args, relView);
      },
      stixCoreObjectsDistribution: (args) => {
        const tf = typeFilter(args.types);
        const list = db.entities.filter((o) => tf(o) && engine.matchSearch(o, args.search) && engine.matchGroup(o, args.filters));
        const counts = new Map();
        list.forEach((o) => {
          const v = args.field === 'entity_type' ? [o.entity_type] : [].concat(o[args.field] ?? []);
          v.forEach((k) => counts.set(String(k), (counts.get(String(k)) || 0) + 1));
        });
        return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, args.limit || 10).map(([label, value]) => ({ label, value, entity: null }));
      },
      bookmarks: (args) => {
        const tf = typeFilter(args.types);
        const list = (data.bookmarks || []).map((id) => db.byId.get(id)).filter((o) => o && tf(o) && engine.matchGroup(o, args.filters));
        return paginate(list, args, view);
      },
      labels: (args) => paginate(data.labels.filter((l) => engine.matchGroup(l, args.filters) &&
        (!args.search || l.value.toLowerCase().includes(args.search.toLowerCase()))), args, view),
      identities: (args) => listEntities(args, ['Identity']),
      vocabularies: (args) => {
        const s = (args.search || '').toLowerCase();
        const list = (data.vocabularies || []).filter((v) => (!args.category || v.category === args.category) &&
          (!s || v.name.toLowerCase().includes(s)) && engine.matchGroup(v, args.filters));
        return paginate(list, args, (v) => ({ ...v, entity_type: 'Vocabulary', category: { key: v.category, description: null, entity_types: [] } }));
      },
      schemaRelationsTypesMapping: () => Object.entries(relationsMapping).map(([key, values]) => ({ key, values })),
      statusTemplates: (args) => {
        const q = (args.search || '').toLowerCase();
        const list = (data.statusTemplates || []).filter((t) => !q || t.name.toLowerCase().includes(q))
          .map((t) => ({ ...t, usages: (data.statuses || []).filter((x) => x.template_id === t.id).length }));
        if (args.orderBy === 'name') list.sort((a, b) => (args.orderMode === 'desc' ? -1 : 1) * a.name.localeCompare(b.name));
        return paginate(list, args, (t) => t);
      },
      statuses: (args) => paginate((data.statuses || []).filter((x) => engine.matchGroup(x, args.filters)).sort((a, b) => a.type.localeCompare(b.type) || a.order - b.order), args, statusView),
      markingDefinitions: (args) => paginate(data.markings.filter((m) => engine.matchGroup(m, args.filters) &&
        (!args.search || m.definition.toLowerCase().includes(args.search.toLowerCase()))), args, view),
    };

    const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

    return {
      schema,
      sdl: SDL,
      stats: { entities: data.entities.length, relationships: data.relationships.length },
      async execute(query, variables) {
        if (latency) await sleep(latency[0] + Math.random() * (latency[1] - latency[0]));
        const result = await graphql.graphql({ schema, source: query, rootValue, variableValues: variables });
        return JSON.parse(JSON.stringify({ data: result.data, errors: result.errors?.map((e) => ({ message: e.message })) }));
      },
    };
  }

  function btoaSafe(s) { return typeof btoa === 'function' ? btoa(s) : Buffer.from(s).toString('base64'); }
  function atobSafe(s) { return typeof atob === 'function' ? atob(s) : Buffer.from(s, 'base64').toString(); }

  OD.createMockServer = createMockServer;
})(typeof window !== 'undefined' ? window : globalThis);
