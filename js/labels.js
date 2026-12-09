/*
 * OpenDashboard — libellés des champs, source unique pour toute la page.
 *
 * Mêmes libellés que l'interface française d'OpenCTI 6.7.7 (étiquettes des
 * attributs du schéma, traduites par le dictionnaire fr du front), pour qu'un
 * même champ porte le même nom ici et dans OpenCTI.
 * Exception : « modified » n'a pas de traduction dans OpenCTI (« Modified date ») ;
 * il suit le modèle de « created » (date originale).
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  if (!OD.filterKeys && typeof require === 'function') require('./opencti-filters.js');

  const FIELDS = {
    // Dates
    created: 'Date de création originale',
    created_at: 'Date de création de la plate-forme',
    modified: 'Date de modification originale',
    updated_at: 'Date de modification',
    published: 'Date de publication',
    first_seen: 'Première observation',
    last_seen: 'Dernière observation',
    // Attributs à vocabulaire
    primary_motivation: 'Motivation première',
    report_types: 'Types de rapport',
    malware_types: 'Type de code malveillant',
    resource_level: 'Niveau de ressource',
    tool_types: 'Types d’outil',
    threat_actor_types: 'Type d’acteur',
    context: 'Contexte',
    // Autres
    name: 'Nom',
    alias: 'Alias',
    aliases: 'Alias',
    description: 'Description',
    confidence: 'Niveau de confiance',
    entity_type: 'Type d’entité',
    x_mitre_id: 'ID MITRE',
    createdBy: 'Auteur',
    // Relations (libellés du dictionnaire fr d'OpenCTI)
    relationship_type: 'Type de relation',
    from: 'Source',
    to: 'Cible',
    fromTypes: 'Type de source',
    toTypes: 'Type de cible',
    objectLabel: 'Libellés',
    objectMarking: 'Marquages',
    status: 'Statut',
    content: 'Contenu principal',
    // Attributs propres à certains types (libellés du schéma OpenCTI, dictionnaire fr)
    secondary_motivations: 'Motivations secondaires',
    sophistication: 'Sophistication',
    roles: 'Rôles',
    gender: 'Genre',
    marital_status: 'État civil',
    eye_color: 'Couleur des yeux',
    hair_color: 'Couleur de cheveux',
    is_family: 'Est une famille',
    architecture_execution_envs: 'Env. d’éxécution',
    implementation_languages: 'Langages d’implémentation',
    capabilities: 'Capacités',
    tool_version: 'Version de l’outil',
    killChainPhases: 'Phases de kill chain',
    x_mitre_platforms: 'Systèmes d’exploitation',
    x_opencti_cvss_base_score: 'CVSS3 - Score',
    x_opencti_cvss_base_severity: 'Gravité CVSS3',
    x_opencti_cvss_v4_base_severity: 'Gravité CVSS4',
    x_opencti_cisa_kev: 'CISA KEV',
    x_opencti_cwe: 'CWE(s) associé(s)',
    pattern_type: 'Type de motif',
    indicator_types: 'Type d’indicateur',
    x_opencti_main_observable_type: 'Type d’observable principal',
    x_opencti_detection: 'Détection',
    infrastructure_types: 'Types d’infrastructure',
    incident_type: 'Type d’incident',
    severity: 'Sévérité',
    source: 'Source',
    priority: 'Priorité',
    response_types: 'Type de réponse à incident',
    channel_types: 'Types de canal',
    narrative_types: 'Types de narratif',
    event_types: 'Types d’événement',
    note_types: 'Types de note',
    likelihood: 'Probabilité',
    attribute_abstract: 'Résumé',
    opinion: 'Opinion',
    explanation: 'Explication',
    first_observed: 'Première observation',
    last_observed: 'Dernière observation',
    number_observed: 'Nombre de fois',
    information_types: 'Type de demande d’informations',
    takedown_types: 'Type de demande de retrait',
    rating: 'Notation',
    due_date: 'Date d’échéance',
    collection_layers: 'Couches',
    security_platform_type: 'Type de plateforme de sécurité',
    product: 'Produit',
    result_name: 'Nom du résultat',
    result: 'Résultat',
    x_opencti_organization_type: 'Type d’organisation',
    x_opencti_reliability: 'Fiabilité',
    // Observables
    value: 'Valeur',
    observable_value: 'Valeur de l’observable',
    x_opencti_score: 'Score',
    vendor: 'Éditeur',
    version: 'Version',
    cpe: 'CPE',
    x_opencti_product: 'Nom du produit',
    languages: 'Langues',
    mime_type: 'Type MIME',
    rir: 'RIR',
    account_type: 'Type de compte',
    issuer: 'Émetteur',
    is_self_signed: 'Auto-signé',
    signature_algorithm: 'Algorithme de signature',
  };

  // Champs à valeurs prises dans un vocabulaire OpenCTI → catégorie de vocabulaire
  const VOCAB_FIELDS = {
    report_types: 'report_types_ov', primary_motivation: 'attack_motivation_ov', resource_level: 'attack_resource_level_ov',
    malware_types: 'malware_type_ov', tool_types: 'tool_types_ov', threat_actor_types: 'threat_actor_group_type_ov', context: 'grouping_context_ov',
  };

  const DATE_FIELDS = ['created_at', 'created', 'published', 'updated_at', 'modified', 'first_seen', 'last_seen'];

  // Libellés propres : ceux ci-dessus ; sinon ceux d'OpenCTI pour les attributs filtrables
  // (js/opencti-filters.js, généré depuis filterKeysSchema et le dictionnaire fr du front).
  const label = (key, type = null) => {
    if (FIELDS[key]) return FIELDS[key];
    const F = root.OD.filterKeys;
    if (!F) return key;
    return (type && F.typeLabels[type] && F.typeLabels[type][key]) || F.labels[key] || key;
  };

  OD.LABELS = { FIELDS, VOCAB_FIELDS, DATE_FIELDS, label };
})(typeof window !== 'undefined' ? window : globalThis);
