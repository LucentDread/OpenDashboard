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
    'Attack-Pattern': 'AttackPattern',
    'Campaign': 'Campaign',
    'Channel': 'Channel',
    'Course-Of-Action': 'CourseOfAction',
    'Data-Component': 'DataComponent',
    'Data-Source': 'DataSource',
    'Event': 'Event',
    'Incident': 'Incident',
    'Indicator': 'Indicator',
    'Infrastructure': 'Infrastructure',
    'Intrusion-Set': 'IntrusionSet',
    'Language': 'Language',
    'Malware': 'Malware',
    'Malware-Analysis': 'MalwareAnalysis',
    'Narrative': 'Narrative',
    'Threat-Actor-Group': 'ThreatActorGroup',
    'Threat-Actor-Individual': 'ThreatActorIndividual',
    'Tool': 'Tool',
    'Vulnerability': 'Vulnerability',
    'Report': 'Report',
    'Grouping': 'Grouping',
    'Note': 'Note',
    'Opinion': 'Opinion',
    'Observed-Data': 'ObservedData',
    'Case-Incident': 'CaseIncident',
    'Case-Rfi': 'CaseRfi',
    'Case-Rft': 'CaseRft',
    'Feedback': 'Feedback',
    'Task': 'Task',
    'Individual': 'Individual',
    'Organization': 'Organization',
    'Sector': 'Sector',
    'System': 'System',
    'SecurityPlatform': 'SecurityPlatform',
    'Administrative-Area': 'AdministrativeArea',
    'City': 'City',
    'Country': 'Country',
    'Position': 'Position',
    'Region': 'Region',
    'Artifact': 'Artifact',
    'Autonomous-System': 'AutonomousSystem',
    'Bank-Account': 'BankAccount',
    'Credential': 'Credential',
    'Cryptocurrency-Wallet': 'CryptocurrencyWallet',
    'Cryptographic-Key': 'CryptographicKey',
    'Directory': 'Directory',
    'Domain-Name': 'DomainName',
    'Email-Addr': 'EmailAddr',
    'Email-Message': 'EmailMessage',
    'Email-Mime-Part-Type': 'EmailMimePartType',
    'Hostname': 'Hostname',
    'IPv4-Addr': 'IPv4Addr',
    'IPv6-Addr': 'IPv6Addr',
    'Mac-Addr': 'MacAddr',
    'Media-Content': 'MediaContent',
    'Mutex': 'Mutex',
    'Network-Traffic': 'NetworkTraffic',
    'Payment-Card': 'PaymentCard',
    'Persona': 'Persona',
    'Phone-Number': 'PhoneNumber',
    'Process': 'Process',
    'Software': 'Software',
    'StixFile': 'StixFile',
    'Text': 'Text',
    'Tracking-Number': 'TrackingNumber',
    'Url': 'Url',
    'User-Account': 'UserAccount',
    'User-Agent': 'UserAgent',
    'Windows-Registry-Key': 'WindowsRegistryKey',
    'Windows-Registry-Value-Type': 'WindowsRegistryValueType',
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
    stixCoreRelationships(first: Int, after: ID, relationship_type: String, fromTypes: [String], toTypes: [String], filters: FilterGroup): StixCoreRelationshipConnection`;
  // Comme OpenCTI : confiance, dates STIX et statut sur les entités (SDO), pas sur les observables.
  const SDO = `${COMMON}
    confidence: Int
    created: DateTime
    modified: DateTime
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
    interface Case { ${SDO} name: String! description: String content: String ${OBJECTS_FIELD} }
    interface HashedObservable { ${SCO} hashes: [Hash] }
    type Hash { algorithm: String! hash: String }

    interface StixCyberObservable { ${SCO} }
    type KillChainPhase { id: ID! standard_id: String! entity_type: String! kill_chain_name: String! phase_name: String! x_opencti_order: Int }
    type StixCoreRelationship {
      id: ID! standard_id: String! entity_type: String! parent_types: [String]! relationship_type: String!
      description: String confidence: Int start_time: DateTime stop_time: DateTime created: DateTime modified: DateTime created_at: DateTime! updated_at: DateTime!
      killChainPhases: [KillChainPhase!]
      is_inferred: Boolean!
      representative: Representative!
      containers(first: Int, after: ID, entityTypes: [String!]): ContainerConnection
      from: StixObjectOrStixRelationshipOrCreator
      to: StixObjectOrStixRelationshipOrCreator
      createdBy: Identity objectMarking: [MarkingDefinition!] objectLabel: [Label!]
    }

    # <types générés> par tools/gen-mock-schema.js depuis le schéma OpenCTI 6.7.7 : ne pas éditer à la main.
    type AttackPattern implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] x_mitre_platforms: [String!] x_mitre_permissions_required: [String] x_mitre_detection: String x_mitre_id: String killChainPhases: [KillChainPhase!] isSubAttackPattern: Boolean }
    type Campaign implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime objective: String }
    type Channel implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String channel_types: [String] aliases: [String] }
    type CourseOfAction implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String x_opencti_aliases: [String] x_mitre_id: String x_opencti_threat_hunting: String x_opencti_log_sources: [String] }
    type DataComponent implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] dataSource: DataSource }
    type DataSource implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] x_mitre_platforms: [String!] collection_layers: [String!] }
    type Event implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String event_types: [String] start_time: DateTime stop_time: DateTime aliases: [String] }
    type Incident implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime objective: String incident_type: String severity: String source: String }
    type Indicator implements StixCoreObject & StixDomainObject { ${SDO} pattern_type: String pattern_version: String pattern: String name: String! description: String indicator_types: [String] valid_from: DateTime valid_until: DateTime x_opencti_score: Int x_opencti_detection: Boolean x_opencti_main_observable_type: String x_mitre_platforms: [String] killChainPhases: [KillChainPhase!] decay_base_score: Int decay_base_score_date: DateTime }
    type Infrastructure implements StixCoreObject & StixDomainObject { ${SDO} name: String! aliases: [String] description: String infrastructure_types: [String] first_seen: DateTime last_seen: DateTime killChainPhases: [KillChainPhase!] }
    type IntrusionSet implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] first_seen: DateTime last_seen: DateTime goals: [String] resource_level: String primary_motivation: String secondary_motivations: [String] }
    type Language implements StixCoreObject & StixDomainObject { ${SDO} name: String! aliases: [String] }
    type Malware implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] malware_types: [String] is_family: Boolean first_seen: DateTime last_seen: DateTime architecture_execution_envs: [String] implementation_languages: [String] capabilities: [String] killChainPhases: [KillChainPhase!] }
    type MalwareAnalysis implements StixCoreObject & StixDomainObject { ${SDO} product: String! version: String configuration_version: String modules: [String!] analysis_engine_version: String analysis_definition_version: String submitted: DateTime analysis_started: DateTime analysis_ended: DateTime result_name: String! result: String }
    type Narrative implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String narrative_types: [String] aliases: [String] isSubNarrative: Boolean }
    type ThreatActorGroup implements StixCoreObject & StixDomainObject & ThreatActor { ${SDO} name: String! description: String aliases: [String] threat_actor_types: [String] first_seen: DateTime last_seen: DateTime roles: [String] goals: [String] sophistication: String resource_level: String primary_motivation: String secondary_motivations: [String] personal_motivations: [String] }
    type ThreatActorIndividual implements StixCoreObject & StixDomainObject & ThreatActor { ${SDO} name: String! description: String aliases: [String] threat_actor_types: [String] first_seen: DateTime last_seen: DateTime roles: [String] goals: [String] sophistication: String resource_level: String primary_motivation: String secondary_motivations: [String] personal_motivations: [String] date_of_birth: DateTime gender: String job_title: String marital_status: String eye_color: String hair_color: String }
    type Tool implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String aliases: [String] tool_types: [String] tool_version: String killChainPhases: [KillChainPhase!] }
    type Vulnerability implements StixCoreObject & StixDomainObject { ${SDO} name: String! description: String x_opencti_aliases: [String] x_opencti_cvss_vector_string: String x_opencti_cvss_base_score: Float x_opencti_cvss_base_severity: String x_opencti_cvss_attack_vector: String x_opencti_cvss_attack_complexity: String x_opencti_cvss_privileges_required: String x_opencti_cvss_user_interaction: String x_opencti_cvss_scope: String x_opencti_cvss_confidentiality_impact: String x_opencti_cvss_integrity_impact: String x_opencti_cvss_availability_impact: String x_opencti_cvss_exploit_code_maturity: String x_opencti_cvss_remediation_level: String x_opencti_cvss_report_confidence: String x_opencti_cvss_temporal_score: Float x_opencti_cvss_v2_vector_string: String x_opencti_cvss_v2_base_score: Float x_opencti_cvss_v2_access_vector: String x_opencti_cvss_v2_access_complexity: String x_opencti_cvss_v2_authentication: String x_opencti_cvss_v2_confidentiality_impact: String x_opencti_cvss_v2_integrity_impact: String x_opencti_cvss_v2_availability_impact: String x_opencti_cvss_v2_exploitability: String x_opencti_cvss_v2_remediation_level: String x_opencti_cvss_v2_report_confidence: String x_opencti_cvss_v2_temporal_score: Float x_opencti_cvss_v4_vector_string: String x_opencti_cvss_v4_base_score: Float x_opencti_cvss_v4_base_severity: String x_opencti_cvss_v4_attack_vector: String x_opencti_cvss_v4_attack_complexity: String x_opencti_cvss_v4_attack_requirements: String x_opencti_cvss_v4_privileges_required: String x_opencti_cvss_v4_user_interaction: String x_opencti_cvss_v4_confidentiality_impact_v: String x_opencti_cvss_v4_confidentiality_impact_s: String x_opencti_cvss_v4_integrity_impact_v: String x_opencti_cvss_v4_integrity_impact_s: String x_opencti_cvss_v4_availability_impact_v: String x_opencti_cvss_v4_availability_impact_s: String x_opencti_cvss_v4_exploit_maturity: String x_opencti_cwe: [String] x_opencti_cisa_kev: Boolean x_opencti_epss_score: Float x_opencti_epss_percentile: Float x_opencti_score: Int x_opencti_first_seen_active: DateTime }
    type Report implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String content: String content_mapping: String report_types: [String] x_opencti_reliability: String published: DateTime ${OBJECTS_FIELD} }
    type Grouping implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String content: String content_mapping: String context: String! x_opencti_aliases: [String] ${OBJECTS_FIELD} }
    type Note implements StixCoreObject & StixDomainObject & Container { ${SDO} attribute_abstract: String content: String! authors: [String] note_types: [String] likelihood: Int ${OBJECTS_FIELD} }
    type Opinion implements StixCoreObject & StixDomainObject & Container { ${SDO} explanation: String authors: [String] opinion: String! ${OBJECTS_FIELD} }
    type ObservedData implements StixCoreObject & StixDomainObject & Container { ${SDO} first_observed: DateTime! last_observed: DateTime! number_observed: Int! name: String! ${OBJECTS_FIELD} }
    type CaseIncident implements StixCoreObject & StixDomainObject & Container & Case { ${SDO} name: String! description: String content: String content_mapping: String rating: Int response_types: [String!] severity: String priority: String ${OBJECTS_FIELD} }
    type CaseRfi implements StixCoreObject & StixDomainObject & Container & Case { ${SDO} name: String! description: String content: String content_mapping: String information_types: [String!] severity: String priority: String x_opencti_request_access: String x_opencti_workflow_id: String ${OBJECTS_FIELD} }
    type CaseRft implements StixCoreObject & StixDomainObject & Container & Case { ${SDO} name: String! description: String content: String content_mapping: String takedown_types: [String!] severity: String priority: String ${OBJECTS_FIELD} }
    type Feedback implements StixCoreObject & StixDomainObject & Container & Case { ${SDO} name: String! description: String content: String content_mapping: String rating: Int ${OBJECTS_FIELD} }
    type Task implements StixCoreObject & StixDomainObject & Container { ${SDO} name: String! description: String due_date: DateTime content_mapping: String ${OBJECTS_FIELD} }
    type Individual implements StixCoreObject & StixDomainObject & Identity { ${SDO} identity_class: String! name: String! description: String contact_information: String roles: [String] x_opencti_aliases: [String] x_opencti_reliability: String x_opencti_firstname: String x_opencti_lastname: String }
    type Organization implements StixCoreObject & StixDomainObject & Identity { ${SDO} identity_class: String! name: String! description: String contact_information: String roles: [String] x_opencti_aliases: [String] x_opencti_reliability: String x_opencti_organization_type: String x_opencti_score: Int authorized_authorities: [String] default_hidden_types: [String!] }
    type Sector implements StixCoreObject & StixDomainObject & Identity { ${SDO} identity_class: String! name: String! description: String contact_information: String roles: [String] x_opencti_aliases: [String] x_opencti_reliability: String isSubSector: Boolean }
    type System implements StixCoreObject & StixDomainObject & Identity { ${SDO} identity_class: String! name: String! description: String contact_information: String roles: [String] x_opencti_aliases: [String] x_opencti_reliability: String x_opencti_firstname: String x_opencti_lastname: String }
    type SecurityPlatform implements StixCoreObject & StixDomainObject & Identity { ${SDO} identity_class: String! name: String! description: String contact_information: String roles: [String] x_opencti_aliases: [String] x_opencti_reliability: String security_platform_type: String }
    type AdministrativeArea implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float precision: Float x_opencti_aliases: [String] }
    type City implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float precision: Float x_opencti_aliases: [String] }
    type Country implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float precision: Float x_opencti_aliases: [String] }
    type Position implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float precision: Float x_opencti_aliases: [String] street_address: String postal_code: String }
    type Region implements StixCoreObject & StixDomainObject & Location { ${SDO} name: String! description: String latitude: Float longitude: Float precision: Float x_opencti_aliases: [String] }
    type Artifact implements StixCoreObject & StixCyberObservable & HashedObservable { ${SCO} hashes: [Hash] mime_type: String payload_bin: String url: String encryption_algorithm: String decryption_key: String x_opencti_additional_names: [String] }
    type AutonomousSystem implements StixCoreObject & StixCyberObservable { ${SCO} number: Int name: String rir: String }
    type BankAccount implements StixCoreObject & StixCyberObservable { ${SCO} iban: String bic: String account_number: String }
    type Credential implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type CryptocurrencyWallet implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type CryptographicKey implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type Directory implements StixCoreObject & StixCyberObservable { ${SCO} path: String! path_enc: String ctime: DateTime mtime: DateTime atime: DateTime }
    type DomainName implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type EmailAddr implements StixCoreObject & StixCyberObservable { ${SCO} value: String display_name: String }
    type EmailMessage implements StixCoreObject & StixCyberObservable { ${SCO} is_multipart: Boolean attribute_date: DateTime content_type: String message_id: String subject: String received_lines: [String] body: String }
    type EmailMimePartType implements StixCoreObject & StixCyberObservable { ${SCO} body: String content_type: String content_disposition: String }
    type Hostname implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type IPv4Addr implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type IPv6Addr implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type MacAddr implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type MediaContent implements StixCoreObject & StixCyberObservable { ${SCO} title: String description: String content: String media_category: String url: String publication_date: DateTime }
    type Mutex implements StixCoreObject & StixCyberObservable { ${SCO} name: String }
    type NetworkTraffic implements StixCoreObject & StixCyberObservable { ${SCO} extensions: String start: DateTime end: DateTime is_active: Boolean src_port: Int dst_port: Int protocols: [String] src_byte_count: Int dst_byte_count: Int src_packets: Int dst_packets: Int }
    type PaymentCard implements StixCoreObject & StixCyberObservable { ${SCO} card_number: String expiration_date: DateTime cvv: Int holder_name: String }
    type Persona implements StixCoreObject & StixCyberObservable { ${SCO} persona_name: String! persona_type: String! }
    type PhoneNumber implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type Process implements StixCoreObject & StixCyberObservable { ${SCO} extensions: String is_hidden: Boolean pid: Int created_time: DateTime cwd: String command_line: String environment_variables: [String] aslr_enabled: Boolean dep_enabled: Boolean priority: String owner_sid: String window_title: String integrity_level: String service_name: String descriptions: [String] display_name: String group_name: String start_type: String service_type: String service_status: String }
    type Software implements StixCoreObject & StixCyberObservable { ${SCO} name: String cpe: String swid: String languages: [String] vendor: String version: String x_opencti_product: String }
    type StixFile implements StixCoreObject & StixCyberObservable & HashedObservable { ${SCO} hashes: [Hash] extensions: String size: Int name: String name_enc: String magic_number_hex: String mime_type: String ctime: DateTime mtime: DateTime atime: DateTime x_opencti_additional_names: [String] }
    type Text implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type TrackingNumber implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type Url implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type UserAccount implements StixCoreObject & StixCyberObservable { ${SCO} extensions: String user_id: String credential: String account_login: String account_type: String display_name: String is_service_account: Boolean is_privileged: Boolean can_escalate_privs: Boolean is_disabled: Boolean account_created: DateTime account_expires: DateTime credential_last_changed: DateTime account_first_login: DateTime account_last_login: DateTime }
    type UserAgent implements StixCoreObject & StixCyberObservable { ${SCO} value: String }
    type WindowsRegistryKey implements StixCoreObject & StixCyberObservable { ${SCO} attribute_key: String modified_time: DateTime number_of_subkeys: Int }
    type WindowsRegistryValueType implements StixCoreObject & StixCyberObservable { ${SCO} name: String data: String data_type: String }
    type X509Certificate implements StixCoreObject & StixCyberObservable & HashedObservable { ${SCO} hashes: [Hash] is_self_signed: Boolean version: String serial_number: String signature_algorithm: String issuer: String subject: String subject_public_key_algorithm: String subject_public_key_modulus: String subject_public_key_exponent: Int validity_not_before: DateTime validity_not_after: DateTime basic_constraints: String name_constraints: String policy_constraints: String key_usage: String extended_key_usage: String subject_key_identifier: String authority_key_identifier: String subject_alternative_name: String issuer_alternative_name: String subject_directory_attributes: String crl_distribution_points: String inhibit_any_policy: String private_key_usage_period_not_before: DateTime private_key_usage_period_not_after: DateTime certificate_policies: String policy_mappings: String }
    union StixObjectOrStixRelationship = MarkingDefinition | Label | AttackPattern | Campaign | Channel | CourseOfAction | DataComponent | DataSource | Event | Incident | Indicator | Infrastructure | IntrusionSet | Language | Malware | MalwareAnalysis | Narrative | ThreatActorGroup | ThreatActorIndividual | Tool | Vulnerability | Report | Grouping | Note | Opinion | ObservedData | CaseIncident | CaseRfi | CaseRft | Feedback | Task | Individual | Organization | Sector | System | SecurityPlatform | AdministrativeArea | City | Country | Position | Region | Artifact | AutonomousSystem | BankAccount | Credential | CryptocurrencyWallet | CryptographicKey | Directory | DomainName | EmailAddr | EmailMessage | EmailMimePartType | Hostname | IPv4Addr | IPv6Addr | MacAddr | MediaContent | Mutex | NetworkTraffic | PaymentCard | Persona | PhoneNumber | Process | Software | StixFile | Text | TrackingNumber | Url | UserAccount | UserAgent | WindowsRegistryKey | WindowsRegistryValueType | X509Certificate | StixCoreRelationship
    union StixObjectOrStixRelationshipOrCreator = MarkingDefinition | Label | AttackPattern | Campaign | Channel | CourseOfAction | DataComponent | DataSource | Event | Incident | Indicator | Infrastructure | IntrusionSet | Language | Malware | MalwareAnalysis | Narrative | ThreatActorGroup | ThreatActorIndividual | Tool | Vulnerability | Report | Grouping | Note | Opinion | ObservedData | CaseIncident | CaseRfi | CaseRft | Feedback | Task | Individual | Organization | Sector | System | SecurityPlatform | AdministrativeArea | City | Country | Position | Region | Artifact | AutonomousSystem | BankAccount | Credential | CryptocurrencyWallet | CryptographicKey | Directory | DomainName | EmailAddr | EmailMessage | EmailMimePartType | Hostname | IPv4Addr | IPv6Addr | MacAddr | MediaContent | Mutex | NetworkTraffic | PaymentCard | Persona | PhoneNumber | Process | Software | StixFile | Text | TrackingNumber | Url | UserAccount | UserAgent | WindowsRegistryKey | WindowsRegistryValueType | X509Certificate | StixCoreRelationship
    # </types générés>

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
    type KillChainPhaseEdge { cursor: String! node: KillChainPhase! }
    type KillChainPhaseConnection { pageInfo: PageInfo! edges: [KillChainPhaseEdge!]! }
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
      stixCoreRelationship(id: String): StixCoreRelationship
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
      killChainPhases(${LIST_ARGS}): KillChainPhaseConnection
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
        case 'elementWithTargetTypes': return [db.byId.get(o.fromId), db.byId.get(o.toId)].filter(Boolean).flatMap((x) => [x.entity_type, ...x.parent_types]);
        case 'killChainPhases': return o.killChainPhases || [];
        // Fiabilité de l'objet, sinon celle de son auteur (comme computed_reliability d'OpenCTI)
        case 'computed_reliability': { const r = o.x_opencti_reliability || db.byId.get(o.createdBy)?.x_opencti_reliability; return r ? [r] : []; }
        default: {
          // Empreintes : hashes.SHA-256…
          if (key.startsWith('hashes.')) { const h = o.hashes && o.hashes[key.slice(7)]; return h ? [h] : []; }
          const v = o[key];
          if (v === undefined || v === null) return [];
          return Array.isArray(v) ? v : [v];
        }
      }
    }

    const isDate = (v) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v);
    function compare(attr, value, op, key) {
      if (DATE_KEYS.has(key) || isDate(attr)) { attr = Date.parse(attr); value = Date.parse(value); }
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
          // Booléens et nombres comparés à leur forme texte (« true », « 443 ») comme dans les filtres OpenCTI
          const A = attrs.map((a) => (typeof a === 'boolean' || typeof a === 'number' ? String(a) : norm(a)));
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
      // Relation : sa description et le nom de ses extrémités
      const ends = o.relationship_type ? [db.byId.get(o.fromId), db.byId.get(o.toId)].map((x) => x && (x.name || x.value)) : [];
      return [o.name, o.description, ...(o.aliases || []), ...(o.x_opencti_aliases || []), ...ends].some((v) => typeof v === 'string' && v.toLowerCase().includes(s));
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
    [...data.entities, ...data.relationships, ...data.labels, ...data.markings, ...(data.killChainPhases || [])].forEach((o) => db.byId.set(o.id, o));
    const representative = (o) => (root.OD.mockData && root.OD.mockData.representative ? root.OD.mockData.representative(o)
      : o.x_mitre_id ? `[${o.x_mitre_id}] ${o.name}` : (o.name || o.value));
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
        // Nom affiché calculé comme OpenCTI (« [ID MITRE] nom » pour une technique, « nom (version) » pour un logiciel…)
        representative: { main: representative(o), secondary: o.description || o.x_opencti_description || o.content || null },
        observable_value: representative(o),
        hashes: o.hashes ? Object.entries(o.hashes).map(([algorithm, hash]) => ({ algorithm, hash })) : null,
        killChainPhases: () => (o.killChainPhases || []).map((id) => db.byId.get(id)).filter(Boolean),
        createdBy: () => view(db.byId.get(o.createdBy)),
        dataSource: () => (o.dataSource ? view(db.byId.get(o.dataSource)) : null),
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

    // Nom affiché d'une relation, comme OpenCTI : « source ➡️ cible »
    const relRepr = (rl) => {
      const end = (id) => { const x = db.byId.get(id); return !x ? 'Restricted' : x.relationship_type ? relRepr(x) : representative(x); };
      return `${end(rl.fromId)} ➡️ ${end(rl.toId)}`;
    };
    function relView(rl) {
      return {
        ...rl,
        __typename: 'StixCoreRelationship',
        is_inferred: false,
        representative: { main: relRepr(rl), secondary: rl.description || null },
        containers: (args) => paginate((db.containersByObject.get(rl.id) || []).filter(typeFilter(args.entityTypes)), args, view),
        killChainPhases: () => (rl.killChainPhases || []).map((id) => db.byId.get(id)).filter(Boolean),
        from: () => view(db.byId.get(rl.fromId)),
        to: () => view(db.byId.get(rl.toId)),
        createdBy: () => view(db.byId.get(rl.createdBy)),
        objectLabel: () => (rl.labels || []).map((id) => view(db.byId.get(id))),
        objectMarking: () => (rl.markings || []).map((id) => view(db.byId.get(id))),
      };
    }

    const rootValue = {
      about: () => ({ version: '6.7.7 (mock)' }),
      stixCoreObject: ({ id }) => view(db.entities.find((e) => e.id === id || e.standard_id === id)),
      stixCoreRelationship: ({ id }) => { const r = db.relationships.find((x) => x.id === id || x.standard_id === id); return r ? relView(r) : null; },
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
          engine.matchSearch(rl, args.search) && engine.matchGroup(rl, args.filters));
        sortList(list, { ...args, search: null });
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
      killChainPhases: (args) => paginate((data.killChainPhases || []).filter((k) => engine.matchGroup(k, args.filters) &&
        (!args.search || k.phase_name.toLowerCase().includes(args.search.toLowerCase()))), args, (k) => k),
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
