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
    objectLabel: 'Libellés',
    objectMarking: 'Marquages',
    status: 'Statut',
    content: 'Contenu principal',
    // Observables
    value: 'Valeur',
    observable_value: 'Valeur de l’observable',
    x_opencti_score: 'Score',
    vendor: 'Éditeur',
    version: 'Version',
    cpe: 'CPE',
  };

  // Champs à valeurs prises dans un vocabulaire OpenCTI → catégorie de vocabulaire
  const VOCAB_FIELDS = {
    report_types: 'report_types_ov', primary_motivation: 'attack_motivation_ov', resource_level: 'attack_resource_level_ov',
    malware_types: 'malware_type_ov', tool_types: 'tool_types_ov', threat_actor_types: 'threat_actor_group_type_ov', context: 'grouping_context_ov',
  };

  const DATE_FIELDS = ['created_at', 'created', 'published', 'updated_at', 'modified', 'first_seen', 'last_seen'];

  const label = (key) => FIELDS[key] || key;

  OD.LABELS = { FIELDS, VOCAB_FIELDS, DATE_FIELDS, label };
})(typeof window !== 'undefined' ? window : globalThis);
