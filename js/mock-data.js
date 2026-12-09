/*
 * OpenDashboard — jeu de données fictif pour le mock OpenCTI.
 *
 * Tous les modes opératoires, malwares, campagnes, rapports et auteurs sont
 * inventés. Les techniques MITRE ATT&CK, CVE, pays et secteurs sont réels
 * mais les relations entre eux et les entités fictives ne le sont pas.
 *
 * Scénario de référence (exemple « MOA dans des rapports liés à QuartzLoader ») :
 *   - Rapports dont le nom contient « QuartzLoader » : R1, R2
 *   - Rapports qui contiennent l'entité QuartzLoader : R2, R3, R4
 *   - MOA présents dans R1..R4 : Crimson Heron, Glass Viper, Tidal Fox,
 *     Copper Moth, Night Orchid, Iron Sparrow, Velvet Kraken
 *   - MOA qui « uses » QuartzLoader : Crimson Heron, Tidal Fox, Copper Moth,
 *     Amber Gecko, Silent Quarry
 *   => résultat attendu : Crimson Heron, Tidal Fox, Copper Moth
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  // Table des relations d'OpenCTI (le catalogue en crée une de chaque sorte)
  if (!OD.relationsMapping && typeof require === 'function') require('./opencti-relations.js');

  // Générateur pseudo-aléatoire déterministe (mulberry32) : même jeu à chaque chargement.
  function rng(seed) {
    return function () {
      seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function uuid(r) {
    const h = () => Math.floor(r() * 16).toString(16);
    let s = '';
    for (let i = 0; i < 32; i++) s += h();
    return `${s.slice(0, 8)}-${s.slice(8, 12)}-4${s.slice(13, 16)}-a${s.slice(17, 20)}-${s.slice(20, 32)}`;
  }


  // ---------------------------------------------------------------------------
  // Catalogue complet : tous les types d'objets d'OpenCTI 6.7.7, entièrement
  // renseignés, et au moins une relation de chaque sorte autorisée par OpenCTI
  // (table js/opencti-relations.js). Tirages séparés : le scénario de référence
  // ci-dessus ne bouge pas.
  // ---------------------------------------------------------------------------
  const CONTAINER_TYPES = ['Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task'];
  const IDENTITY_TYPES = ['Individual', 'Organization', 'Sector', 'System', 'SecurityPlatform'];
  const LOCATION_TYPES = ['Administrative-Area', 'City', 'Country', 'Position', 'Region'];
  const SCO_TYPES = ['Artifact', 'Autonomous-System', 'Bank-Account', 'Credential', 'Cryptocurrency-Wallet', 'Cryptographic-Key', 'Directory',
    'Domain-Name', 'Email-Addr', 'Email-Message', 'Email-Mime-Part-Type', 'Hostname', 'IPv4-Addr', 'IPv6-Addr', 'Mac-Addr', 'Media-Content',
    'Mutex', 'Network-Traffic', 'Payment-Card', 'Persona', 'Phone-Number', 'Process', 'Software', 'StixFile', 'Text', 'Tracking-Number',
    'Url', 'User-Account', 'User-Agent', 'Windows-Registry-Key', 'Windows-Registry-Value-Type', 'X509-Certificate'];
  const isSco = (t) => SCO_TYPES.includes(t);

  /** Types parents, comme parent_types dans OpenCTI. */
  function parentsOf(type) {
    if (type === 'stix-core-relationship') return ['Basic-Relationship', 'Stix-Relationship', 'stix-core-relationship'];
    if (isSco(type)) return ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Cyber-Observable'];
    const p = ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object'];
    if (CONTAINER_TYPES.includes(type)) p.push('Container');
    if (['Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback'].includes(type)) p.push('Case');
    if (IDENTITY_TYPES.includes(type)) p.push('Identity');
    if (LOCATION_TYPES.includes(type)) p.push('Location');
    if (type === 'Threat-Actor-Group' || type === 'Threat-Actor-Individual') p.push('Threat-Actor');
    return p;
  }

  // Phases de kill chain MITRE ATT&CK (KillChainPhase d'OpenCTI)
  const PHASES = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation',
    'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
  // Tactiques réelles des techniques du jeu (ATT&CK)
  const TECHNIQUE_PHASES = {
    'T1566.001': ['initial-access'], 'T1059.001': ['execution'], 'T1486': ['impact'], 'T1055': ['defense-evasion', 'privilege-escalation'],
    'T1071.001': ['command-and-control'], 'T1003.001': ['credential-access'], 'T1190': ['initial-access'], 'T1105': ['command-and-control'],
    'T1027': ['defense-evasion'], 'T1547.001': ['persistence', 'privilege-escalation'], 'T1078': ['defense-evasion', 'persistence', 'initial-access'],
    'T1021.001': ['lateral-movement'], 'T1567.002': ['exfiltration'],
  };
  // Coordonnées (centre approximatif) des pays du jeu
  const COORDS = {
    'France': [46.6, 2.4], 'Allemagne': [51.1, 10.4], 'Ukraine': [49.0, 31.4], 'Japon': [36.2, 138.3], 'Brésil': [-14.2, -51.9],
    'États-Unis': [39.8, -98.6], 'Inde': [21.1, 78.0], 'Canada': [56.1, -106.3], 'Royaume-Uni': [54.0, -2.0], 'Pologne': [52.1, 19.4],
    'Italie': [42.8, 12.6], 'Espagne': [40.2, -3.7], 'Corée du Sud': [36.5, 127.9], 'Australie': [-25.3, 133.8], 'Arabie saoudite': [23.9, 45.1],
    'Mexique': [23.6, -102.6], 'Afrique du Sud': [-30.6, 22.9], 'Norvège': [60.5, 8.5], 'Taïwan': [23.7, 121.0], 'Égypte': [26.8, 30.8],
    'Portugal': [39.6, -8.0], 'Kenya': [0.0, 37.9], 'Viêt Nam': [14.1, 108.3],
  };
  // Vulnérabilités réelles : CVSS 3.1, CWE, KEV et EPSS publiés
  const CVE = {
    'CVE-2021-44228': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, ['CWE-502', 'CWE-917'], 0.944, 'Exécution de code à distance dans Apache Log4j 2 via les recherches JNDI (Log4Shell).'],
    'CVE-2023-4966': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L', 9.4, ['CWE-119'], 0.943, 'Fuite d’informations de session dans NetScaler ADC et Gateway (Citrix Bleed).'],
    'CVE-2023-34362': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, ['CWE-89'], 0.942, 'Injection SQL dans l’application web de MOVEit Transfer.'],
    'CVE-2024-3400': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, ['CWE-77'], 0.943, 'Injection de commandes dans la fonction GlobalProtect de PAN-OS.'],
    'CVE-2023-46805': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N', 8.2, ['CWE-287'], 0.941, 'Contournement d’authentification dans Ivanti Connect Secure et Policy Secure.'],
    'CVE-2024-21762': ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, ['CWE-787'], 0.926, 'Écriture hors limites dans le VPN SSL de FortiOS.'],
    'CVE-2022-41040': ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8, ['CWE-918'], 0.938, 'Falsification de requête côté serveur dans Microsoft Exchange Server (ProxyNotShell).'],
  };
  const NICKNAMES = { 'CVE-2021-44228': 'Log4Shell', 'CVE-2023-4966': 'Citrix Bleed', 'CVE-2022-41040': 'ProxyNotShell' };
  // Composantes CVSS telles qu'OpenCTI les déduit du vecteur
  const CVSS_WORDS = {
    AV: { N: 'Network', A: 'Adjacent Network', L: 'Local', P: 'Physical' }, AC: { L: 'Low', H: 'High' }, PR: { N: 'None', L: 'Low', H: 'High' },
    UI: { N: 'None', R: 'Required' }, S: { U: 'Unchanged', C: 'Changed' }, C: { N: 'None', L: 'Low', H: 'High' }, I: { N: 'None', L: 'Low', H: 'High' }, A: { N: 'None', L: 'Low', H: 'High' },
  };
  const severityOf = (s) => (s >= 9 ? 'CRITICAL' : s >= 7 ? 'HIGH' : s >= 4 ? 'MEDIUM' : s > 0 ? 'LOW' : 'NONE');

  // Valeurs par défaut des vocabulaires OpenCTI 6.7.7 (modules/vocabulary/vocabulary-utils.ts)
  const OV = {
    account_type_ov: ['facebook', 'ldap', 'nis', 'openid', 'radius', 'skype', 'tacacs', 'twitter', 'unix', 'windows-local', 'windows-domain'],
    attack_motivation_ov: ['accidental', 'coercion', 'dominance', 'ideology', 'notoriety', 'organizational-gain', 'personal-gain', 'personal-satisfaction', 'revenge', 'unpredictable'],
    attack_resource_level_ov: ['individual', 'club', 'contest', 'team', 'organization', 'government'],
    case_severity_ov: ['low', 'medium', 'high', 'critical'],
    case_priority_ov: ['P1', 'P2', 'P3', 'P4'],
    channel_types_ov: ['Twitter', 'Facebook'],
    collection_layers_ov: ['container', 'cloud-control-plane', 'host', 'OSINT', 'network'],
    event_type_ov: ['conference', 'financial', 'holiday', 'international-summit', 'local-election', 'national-election', 'sport-competition'],
    grouping_context_ov: ['suspicious-activity', 'malware-analysis', 'unspecified'],
    implementation_language_ov: ['applescript', 'bash', 'c', 'c++', 'c#', 'go', 'java', 'javascript', 'lua', 'objective-c', 'perl', 'php', 'powershell', 'python', 'ruby', 'rust', 'scala', 'swift', 'typescript', 'visual-basic', 'x86-32', 'x86-64'],
    incident_response_types_ov: ['ransomware', 'data-leak'],
    incident_type_ov: ['alert', 'compromise', 'information-system-disruption', 'ransomware', 'reputation-damage', 'data-leak', 'typosquatting', 'phishing', 'cybercrime'],
    incident_severity_ov: ['low', 'medium', 'high', 'critical'],
    indicator_type_ov: ['anomalous-activity', 'anonymization', 'benign', 'compromised', 'malicious-activity', 'attribution', 'unknown'],
    infrastructure_type_ov: ['amplification', 'anonymization', 'botnet', 'command-and-control', 'control-system', 'exfiltration', 'firewall', 'hosting-malware', 'hosting-target-lists', 'phishing', 'reconnaissance', 'routers-switches', 'staging', 'workstation', 'unknown'],
    integrity_level_ov: ['low', 'medium', 'high', 'system'],
    malware_capabilities_ov: ['accesses-remote-machines', 'anti-debugging', 'anti-disassembly', 'anti-emulation', 'anti-memory-forensics', 'anti-sandbox', 'anti-vm', 'captures-input-peripherals', 'captures-output-peripherals', 'captures-system-state-data', 'cleans-traces-of-infection', 'commits-fraud', 'communicates-with-c2', 'compromises-data-availability', 'compromises-data-integrity', 'compromises-system-availability', 'controls-local-machine', 'degrades-security-software', 'degrades-system-updates', 'determines-c2-server', 'emails-spam', 'escalates-privileges', 'evades-av', 'exfiltrates-data', 'fingerprints-host', 'hides-artifacts', 'hides-executing-code', 'infects-files', 'infects-remote-machines', 'installs-other-components', 'persists-after-system-reboot', 'prevents-artifact-access', 'prevents-artifact-deletion', 'probes-network-environment', 'self-modifies', 'steals-authentication-credentials', 'violates-system-operational-integrity'],
    malware_result_ov: ['malicious', 'suspicious', 'benign', 'unknown'],
    note_types_ov: ['internal', 'assessment', 'analysis', 'feedback', 'external'],
    opinion_ov: ['strongly-disagree', 'disagree', 'neutral', 'agree', 'strongly-agree'],
    organization_type_ov: ['constituent', 'csirt', 'partner', 'vendor', 'other'],
    permissions_ov: ['User', 'Administrator'],
    platforms_ov: ['android', 'macos', 'linux', 'windows'],
    pattern_type_ov: ['pcre', 'sigma', 'snort', 'suricata', 'yara', 'tanium-signal', 'spl', 'eql', 'shodan'],
    processor_architecture_ov: ['alpha', 'arm', 'ia-64', 'mips', 'powerpc', 'sparc', 'x86', 'x86-64'],
    persona_type_ov: ['true name', 'previous true name', 'nickname', 'moniker', 'assumed name', 'alternative spelling/transliteration', 'unknown'],
    reliability_ov: ['A - Completely reliable', 'B - Usually reliable', 'C - Fairly reliable', 'D - Not usually reliable', 'E - Unreliable', 'F - Reliability cannot be judged'],
    report_types_ov: ['threat-report', 'internal-report'],
    request_for_information_types_ov: ['none'],
    request_for_takedown_types_ov: ['phishing', 'brand-abuse'],
    security_platform_type_ov: ['EDR', 'XDR', 'SIEM', 'SOAR', 'NDR', 'ISPM'],
    service_status_ov: ['SERVICE_CONTINUE_PENDING', 'SERVICE_PAUSE_PENDING', 'SERVICE_PAUSED', 'SERVICE_RUNNING', 'SERVICE_START_PENDING', 'SERVICE_STOP_PENDING', 'SERVICE_STOPPED'],
    service_type_ov: ['SERVICE_KERNEL_DRIVER', 'SERVICE_FILE_SYSTEM_DRIVER', 'SERVICE_WIN32_OWN_PROCESS', 'SERVICE_WIN32_SHARE_PROCESS'],
    start_type_ov: ['SERVICE_AUTO_START', 'SERVICE_BOOT_START', 'SERVICE_DEMAND_START', 'SERVICE_DISABLED', 'SERVICE_SYSTEM_ALERT'],
    threat_actor_group_type_ov: ['activist', 'competitor', 'crime-syndicate', 'criminal', 'hacker', 'insider-accidental', 'insider-disgruntled', 'nation-state', 'sensationalist', 'spy', 'terrorist', 'unknown'],
    threat_actor_group_role_ov: ['agent', 'director', 'independent', 'infrastructure-architect', 'infrastructure-operator', 'malware-author', 'sponsor'],
    threat_actor_group_sophistication_ov: ['none', 'minimal', 'intermediate', 'advanced', 'expert', 'innovator', 'strategic'],
    threat_actor_individual_type_ov: ['activist', 'competitor', 'crime-syndicate', 'criminal', 'hacker', 'insider-accidental', 'insider-disgruntled', 'nation-state', 'sensationalist', 'spy', 'terrorist', 'unknown'],
    threat_actor_individual_role_ov: ['agent', 'director', 'independent', 'infrastructure-architect', 'infrastructure-operator', 'malware-author', 'sponsor'],
    threat_actor_individual_sophistication_ov: ['none', 'minimal', 'intermediate', 'advanced', 'expert', 'innovator', 'strategic'],
    tool_types_ov: ['denial-of-service', 'exploitation', 'information-gathering', 'network-capture', 'credential-exploitation', 'remote-access', 'vulnerability-scanning', 'unknown'],
    gender_ov: ['male', 'female', 'nonbinary', 'other', 'unknown'],
    marital_status_ov: ['annulled', 'divorced', 'domestic_partner', 'legally_separated', 'separated', 'married', 'never_married', 'polygamous', 'single', 'widowed'],
    hair_color_ov: ['black', 'brown', 'blond', 'red', 'green', 'blue', 'gray', 'bald', 'other'],
    eye_color_ov: ['black', 'brown', 'green', 'blue', 'hazel', 'other'],
    malware_type_ov: ['adware', 'backdoor', 'bot', 'bootkit', 'ddos', 'downloader', 'dropper', 'exploit-kit', 'keylogger', 'ransomware', 'remote-access-trojan', 'resource-exploitation', 'rogue-security-software', 'rootkit', 'screen-capture', 'spyware', 'trojan', 'unknown', 'virus', 'webshell', 'wiper', 'worm'],
  };
  // Champ → vocabulaire, par type (vocabulary-types.ts) ; '*' = tous les types qui portent le champ.
  const VOCAB_OF = {
    account_type: { '*': 'account_type_ov' },
    primary_motivation: { 'Intrusion-Set': 'attack_motivation_ov', 'Threat-Actor-Group': 'attack_motivation_ov' },
    secondary_motivations: { 'Intrusion-Set': 'attack_motivation_ov', 'Threat-Actor-Group': 'attack_motivation_ov' },
    personal_motivations: { 'Intrusion-Set': 'attack_motivation_ov', 'Threat-Actor-Group': 'attack_motivation_ov' },
    resource_level: { 'Intrusion-Set': 'attack_resource_level_ov', 'Threat-Actor-Group': 'attack_resource_level_ov' },
    severity: { 'Case-Incident': 'case_severity_ov', 'Case-Rfi': 'case_severity_ov', 'Case-Rft': 'case_severity_ov', Incident: 'incident_severity_ov' },
    priority: { '*': 'case_priority_ov' },
    channel_types: { '*': 'channel_types_ov' },
    collection_layers: { '*': 'collection_layers_ov' },
    event_types: { '*': 'event_type_ov' },
    context: { '*': 'grouping_context_ov' },
    implementation_languages: { '*': 'implementation_language_ov' },
    response_types: { '*': 'incident_response_types_ov' },
    incident_type: { '*': 'incident_type_ov' },
    indicator_types: { '*': 'indicator_type_ov' },
    infrastructure_types: { '*': 'infrastructure_type_ov' },
    integrity_level: { '*': 'integrity_level_ov' },
    capabilities: { '*': 'malware_capabilities_ov' },
    result: { '*': 'malware_result_ov' },
    malware_types: { '*': 'malware_type_ov' },
    note_types: { '*': 'note_types_ov' },
    opinion: { '*': 'opinion_ov' },
    x_opencti_organization_type: { '*': 'organization_type_ov' },
    x_mitre_platforms: { '*': 'platforms_ov' },
    pattern_type: { '*': 'pattern_type_ov' },
    architecture_execution_envs: { '*': 'processor_architecture_ov' },
    x_mitre_permissions_required: { '*': 'permissions_ov' },
    persona_type: { '*': 'persona_type_ov' },
    x_opencti_reliability: { Report: 'reliability_ov', Organization: 'reliability_ov', Individual: 'reliability_ov', System: 'reliability_ov' },
    report_types: { '*': 'report_types_ov' },
    information_types: { '*': 'request_for_information_types_ov' },
    takedown_types: { '*': 'request_for_takedown_types_ov' },
    security_platform_type: { '*': 'security_platform_type_ov' },
    service_status: { '*': 'service_status_ov' },
    service_type: { '*': 'service_type_ov' },
    start_type: { '*': 'start_type_ov' },
    threat_actor_types: { 'Threat-Actor-Group': 'threat_actor_group_type_ov', 'Threat-Actor-Individual': 'threat_actor_individual_type_ov' },
    roles: { 'Threat-Actor-Group': 'threat_actor_group_role_ov', 'Threat-Actor-Individual': 'threat_actor_individual_role_ov' },
    sophistication: { 'Threat-Actor-Group': 'threat_actor_group_sophistication_ov', 'Threat-Actor-Individual': 'threat_actor_individual_sophistication_ov' },
    tool_types: { '*': 'tool_types_ov' },
    gender: { '*': 'gender_ov' },
    marital_status: { '*': 'marital_status_ov' },
    hair_color: { '*': 'hair_color_ov' },
    eye_color: { '*': 'eye_color_ov' },
  };
  const vocabOf = (field, type) => { const v = VOCAB_OF[field]; return v ? v[type] || v['*'] || null : null; };

  /**
   * Complète un objet : chaque attribut vide de son type reçoit une valeur plausible.
   * Ne remplace jamais une valeur déjà présente (le scénario de référence reste identique).
   */
  function makeCompleter(R, ctx) {
    const pick = (a) => a[Math.floor(R() * a.length)];
    const some = (a, min = 1, max = 3) => { const c = a.slice(); const n = Math.min(c.length, min + Math.floor(R() * (max - min + 1))); const out = []; while (out.length < n) out.push(c.splice(Math.floor(R() * c.length), 1)[0]); return out; };
    const int = (a, b) => a + Math.floor(R() * (b - a + 1));
    const END = Date.UTC(2026, 10, 30);
    const iso = (t) => new Date(Math.min(t, END)).toISOString();
    const at = (y0, y1) => Date.UTC(y0, 0, 1) + R() * (Math.min(Date.UTC(y1, 11, 31), END) - Date.UTC(y0, 0, 1));
    const after = (d, minDays, maxDays) => iso(Date.parse(d) + (minDays + R() * (maxDays - minDays)) * 86400e3);
    const hex = (n) => Array.from({ length: n }, () => Math.floor(R() * 16).toString(16)).join('');
    const slug = (s) => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const set = (e, k, v) => { const cur = e[k]; if (cur === undefined || cur === null || cur === '' || (Array.isArray(cur) && !cur.length)) e[k] = typeof v === 'function' ? v() : v; };
    const ov = (cat) => OV[cat];
    const phaseIds = (names) => names.map((n) => ctx.phase[n]).filter(Boolean);
    const seen = (e, y0 = 2019, y1 = 2024) => { set(e, 'first_seen', () => iso(at(y0, y1))); set(e, 'last_seen', () => after(e.first_seen, 120, 900)); };

    const DESC = {
      'Attack-Pattern': (e) => `Technique ATT&CK ${e.x_mitre_id || ''} : ${e.name}.`.replace('  ', ' '),
      'Vulnerability': (e) => (CVE[e.name] ? CVE[e.name][4] : `Vulnérabilité ${e.name}.`),
      'Tool': (e) => `Outil légitime détourné par plusieurs modes opératoires : ${e.name}.`,
      'Country': (e) => `Pays : ${e.name}.`,
      'Sector': (e) => `Secteur d’activité : ${e.name}.`,
      'Organization': (e) => `Organisation : ${e.name}.`,
      'Campaign': (e) => `Campagne suivie sous le nom ${e.name}.`,
      'Threat-Actor-Group': (e) => `Groupe d’acteurs suivi sous le nom ${e.name}.`,
      'Report': (e) => `Rapport d’analyse : ${e.name}.`,
      'Grouping': (e) => `Regroupement de travail : ${e.name}.`,
    };
    return function complete(e) {
      const t = e.entity_type;
      const sco = isSco(t);
      if (!sco) {
        // Notes, avis, données observées et analyses de malware n'ont pas de description dans OpenCTI.
        if (!['Note', 'Opinion', 'Observed-Data', 'Malware-Analysis'].includes(t)) set(e, 'description', () => (DESC[t] ? DESC[t](e) : `${e.name || t} : fiche du jeu de démonstration.`));
        // Les auteurs eux-mêmes n'ont pas d'auteur (sinon dépendance circulaire à la création dans OpenCTI)
        if (!ctx.authors.some((a) => a.id === e.id)) set(e, 'createdBy', () => pick(ctx.authors).id);
      } else {
        set(e, 'x_opencti_description', () => `Observable ${t} relevé lors des investigations.`);
        set(e, 'x_opencti_score', () => int(10, 95));
      }
      switch (t) {
        case 'Organization':
          set(e, 'identity_class', 'organization'); set(e, 'x_opencti_organization_type', () => pick(ov('organization_type_ov')));
          set(e, 'x_opencti_reliability', () => pick(ov('reliability_ov').slice(0, 4))); set(e, 'contact_information', () => `contact@${slug(e.name)}.example`);
          set(e, 'x_opencti_score', () => int(20, 90)); set(e, 'roles', () => ['analyst']); break;
        case 'Individual':
          set(e, 'identity_class', 'individual'); set(e, 'x_opencti_reliability', () => pick(ov('reliability_ov').slice(0, 4)));
          set(e, 'x_opencti_firstname', () => String(e.name).split(' ')[0]); set(e, 'x_opencti_lastname', () => String(e.name).split(' ').slice(1).join(' '));
          set(e, 'contact_information', () => `${slug(e.name)}@exemple.org`); set(e, 'roles', () => ['analyst']); break;
        case 'Sector':
          set(e, 'identity_class', 'class'); set(e, 'contact_information', () => `veille-${slug(e.name)}@exemple.org`); set(e, 'roles', () => ['victim']); break;
        case 'System':
          set(e, 'identity_class', 'system'); set(e, 'x_opencti_reliability', () => pick(ov('reliability_ov').slice(0, 3)));
          set(e, 'contact_information', () => `exploitation@${slug(e.name)}.example`); set(e, 'roles', () => ['infrastructure']);
          set(e, 'x_opencti_firstname', () => String(e.name).split(' ')[0]); set(e, 'x_opencti_lastname', () => String(e.name).split(' ').slice(1).join(' ') || String(e.name)); break;
        case 'SecurityPlatform':
          set(e, 'identity_class', 'securityplatform'); set(e, 'security_platform_type', () => pick(ov('security_platform_type_ov'))); break;
        case 'Country': case 'Region': case 'City': case 'Position': case 'Administrative-Area': {
          const c = COORDS[e.name];
          set(e, 'latitude', () => (c ? c[0] : Math.round((R() * 120 - 50) * 100) / 100)); set(e, 'longitude', () => (c ? c[1] : Math.round((R() * 300 - 150) * 100) / 100));
          set(e, 'precision', () => (t === 'Country' || t === 'Region' ? 100000 : t === 'Position' ? 10 : 5000));
          if (t === 'Position') { set(e, 'street_address', () => `${int(1, 120)} rue des Archives`); set(e, 'postal_code', () => String(int(10000, 95999))); }
          break;
        }
        case 'Attack-Pattern':
          set(e, 'x_mitre_platforms', () => some(ov('platforms_ov'), 1, 3)); set(e, 'x_mitre_permissions_required', () => some(ov('permissions_ov'), 1, 2));
          set(e, 'x_mitre_detection', () => `Surveiller les événements liés à ${e.name}.`);
          set(e, 'killChainPhases', () => phaseIds(TECHNIQUE_PHASES[e.x_mitre_id] || [pick(PHASES)])); break;
        case 'Vulnerability': {
          const c = CVE[e.name];
          const score = e.x_opencti_cvss_base_score ?? (c ? c[1] : Math.round((5 + R() * 5) * 10) / 10);
          // Vecteur de base seul : OpenCTI recalcule le score de base à partir du vecteur, métriques temporelles comprises
          const vector = c ? c[0] : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N';
          const parts = Object.fromEntries(vector.split('/').slice(1).map((x) => x.split(':')));
          set(e, 'x_opencti_cvss_base_score', score); set(e, 'x_opencti_cvss_vector_string', vector); set(e, 'x_opencti_cvss_base_severity', severityOf(score));
          set(e, 'x_opencti_cvss_attack_vector', CVSS_WORDS.AV[parts.AV]); set(e, 'x_opencti_cvss_attack_complexity', CVSS_WORDS.AC[parts.AC]);
          set(e, 'x_opencti_cvss_privileges_required', CVSS_WORDS.PR[parts.PR]); set(e, 'x_opencti_cvss_user_interaction', CVSS_WORDS.UI[parts.UI]);
          set(e, 'x_opencti_cvss_scope', CVSS_WORDS.S[parts.S]); set(e, 'x_opencti_cvss_confidentiality_impact', CVSS_WORDS.C[parts.C]);
          set(e, 'x_opencti_cvss_integrity_impact', CVSS_WORDS.I[parts.I]); set(e, 'x_opencti_cvss_availability_impact', CVSS_WORDS.A[parts.A]);
          set(e, 'x_opencti_cwe', () => (c ? c[2] : ['CWE-79'])); set(e, 'x_opencti_cisa_kev', () => !!c);
          set(e, 'x_opencti_epss_score', () => (c ? c[3] : Math.round(R() * 1000) / 1000)); set(e, 'x_opencti_epss_percentile', () => Math.round((0.9 + R() * 0.099) * 1000) / 1000);
          set(e, 'x_opencti_first_seen_active', () => after(e.created, -30, 10)); if (NICKNAMES[e.name]) set(e, 'x_opencti_aliases', [NICKNAMES[e.name]]); set(e, 'x_opencti_score', () => Math.round(score * 10));
          // CVSS 4.0 et 2.0 (anciens systèmes de notation encore renseignés dans OpenCTI)
          set(e, 'x_opencti_cvss_v4_vector_string', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A'); set(e, 'x_opencti_cvss_v4_base_score', 9.3);
          set(e, 'x_opencti_cvss_v4_base_severity', 'CRITICAL'); set(e, 'x_opencti_cvss_v4_attack_vector', 'Network');
          set(e, 'x_opencti_cvss_v4_attack_complexity', 'Low'); set(e, 'x_opencti_cvss_v4_attack_requirements', 'None'); set(e, 'x_opencti_cvss_v4_privileges_required', 'None');
          set(e, 'x_opencti_cvss_v4_user_interaction', 'None'); set(e, 'x_opencti_cvss_v4_confidentiality_impact_v', 'High'); set(e, 'x_opencti_cvss_v4_confidentiality_impact_s', 'None');
          set(e, 'x_opencti_cvss_v4_integrity_impact_v', 'High'); set(e, 'x_opencti_cvss_v4_integrity_impact_s', 'None'); set(e, 'x_opencti_cvss_v4_availability_impact_v', 'High');
          set(e, 'x_opencti_cvss_v4_availability_impact_s', 'None'); set(e, 'x_opencti_cvss_v4_exploit_maturity', 'Attacked');
          set(e, 'x_opencti_cvss_v2_vector_string', 'AV:N/AC:L/Au:N/C:C/I:C/A:C/E:H/RL:OF/RC:C'); set(e, 'x_opencti_cvss_v2_base_score', 10.0); set(e, 'x_opencti_cvss_v2_access_vector', 'Network');
          set(e, 'x_opencti_cvss_v2_access_complexity', 'Low'); set(e, 'x_opencti_cvss_v2_authentication', 'None'); set(e, 'x_opencti_cvss_v2_confidentiality_impact', 'Complete');
          set(e, 'x_opencti_cvss_v2_integrity_impact', 'Complete'); set(e, 'x_opencti_cvss_v2_availability_impact', 'Complete'); set(e, 'x_opencti_cvss_v2_exploitability', 'High');
          set(e, 'x_opencti_cvss_v2_remediation_level', 'Official Fix'); set(e, 'x_opencti_cvss_v2_report_confidence', 'Confirmed'); set(e, 'x_opencti_cvss_v2_temporal_score', 8.7);
          break;
        }
        case 'Tool':
          set(e, 'tool_types', () => [pick(ov('tool_types_ov'))]); set(e, 'tool_version', () => `${int(1, 6)}.${int(0, 12)}`);
          set(e, 'killChainPhases', () => phaseIds(some(PHASES, 1, 2))); break;
        case 'Malware':
          set(e, 'malware_types', () => [pick(ov('malware_type_ov'))]); set(e, 'is_family', true); seen(e, 2020, 2025);
          set(e, 'architecture_execution_envs', () => some(['x86', 'x86-64', 'arm'], 1, 2)); set(e, 'implementation_languages', () => some(['c', 'c++', 'go', 'rust', 'powershell', 'python'], 1, 2));
          set(e, 'capabilities', () => some(ov('malware_capabilities_ov'), 2, 4)); set(e, 'killChainPhases', () => phaseIds(some(PHASES, 1, 3))); break;
        case 'Intrusion-Set':
          seen(e); set(e, 'resource_level', () => pick(ov('attack_resource_level_ov'))); set(e, 'primary_motivation', () => pick(ov('attack_motivation_ov')));
          set(e, 'secondary_motivations', () => some(ov('attack_motivation_ov'), 1, 2)); set(e, 'goals', () => ['Accès durable aux réseaux visés', 'Collecte de données sensibles']); break;
        case 'Threat-Actor-Group': case 'Threat-Actor-Individual': {
          const k = t === 'Threat-Actor-Group' ? 'group' : 'individual';
          seen(e); set(e, 'threat_actor_types', () => [pick(ov(`threat_actor_${k}_type_ov`))]); set(e, 'roles', () => some(ov(`threat_actor_${k}_role_ov`), 1, 2));
          set(e, 'sophistication', () => pick(ov(`threat_actor_${k}_sophistication_ov`))); set(e, 'resource_level', () => pick(ov('attack_resource_level_ov')));
          set(e, 'primary_motivation', () => pick(ov('attack_motivation_ov'))); set(e, 'secondary_motivations', () => some(ov('attack_motivation_ov'), 1, 2));
          set(e, 'personal_motivations', () => some(ov('attack_motivation_ov'), 1, 1)); set(e, 'goals', () => ['Gains financiers', 'Influence']);
          set(e, 'aliases', () => [`${e.name} Crew`.replace(/ Crew Crew$/, ' Crew')]);
          if (t === 'Threat-Actor-Individual') {
            set(e, 'date_of_birth', () => iso(at(1970, 1998))); set(e, 'gender', () => pick(ov('gender_ov'))); set(e, 'job_title', () => pick(['Développeur', 'Administrateur système', 'Opérateur']));
            set(e, 'marital_status', () => pick(ov('marital_status_ov'))); set(e, 'eye_color', () => pick(ov('eye_color_ov'))); set(e, 'hair_color', () => pick(ov('hair_color_ov')));
          }
          break;
        }
        case 'Campaign':
          seen(e, 2024, 2025); set(e, 'objective', () => 'Obtenir un accès initial puis se maintenir sur les systèmes visés.'); break;
        case 'Incident':
          seen(e, 2025, 2026); set(e, 'incident_type', () => pick(ov('incident_type_ov').filter((x) => x !== 'ransomware')));
          set(e, 'severity', () => pick(ov('incident_severity_ov'))); set(e, 'source', () => pick(['SOC', 'CERT', 'Partenaire']));
          set(e, 'objective', () => 'Compromission de postes de travail.'); set(e, 'aliases', () => [`INC-${int(1000, 9999)}`]); break;
        case 'Indicator':
          set(e, 'pattern_version', '2.1'); set(e, 'valid_from', () => e.created); set(e, 'valid_until', () => after(e.created, 90, 365));
          set(e, 'x_opencti_score', () => int(40, 95)); set(e, 'x_opencti_detection', () => R() < 0.7); set(e, 'indicator_types', () => [pick(ov('indicator_type_ov'))]);
          set(e, 'x_mitre_platforms', () => some(ov('platforms_ov'), 1, 2)); set(e, 'killChainPhases', () => phaseIds(some(PHASES, 1, 2))); set(e, 'decay_base_score', () => e.x_opencti_score); break;
        case 'Infrastructure':
          seen(e, 2023, 2025); set(e, 'infrastructure_types', () => [pick(ov('infrastructure_type_ov'))]); set(e, 'aliases', () => [`INFRA-${int(10, 99)}`]);
          set(e, 'killChainPhases', () => phaseIds(['command-and-control'])); break;
        case 'Course-Of-Action':
          set(e, 'x_opencti_aliases', () => []); set(e, 'x_opencti_threat_hunting', () => `Rechercher les écarts à la mesure « ${e.name} ».`);
          set(e, 'x_opencti_log_sources', () => ['Windows Security', 'Proxy web']); break;
        case 'Channel': set(e, 'channel_types', () => [pick(ov('channel_types_ov'))]); set(e, 'aliases', () => [`@${slug(e.name)}`]); break;
        case 'Narrative': set(e, 'narrative_types', () => ['désinformation']); set(e, 'aliases', () => []); break;
        case 'Event':
          set(e, 'event_types', () => [pick(ov('event_type_ov'))]); set(e, 'start_time', () => iso(at(2025, 2026))); set(e, 'stop_time', () => after(e.start_time, 1, 20)); set(e, 'aliases', () => []); break;
        case 'Language': set(e, 'aliases', () => []); break;
        case 'Data-Source': set(e, 'x_mitre_platforms', () => some(ov('platforms_ov'), 1, 3)); set(e, 'collection_layers', () => some(ov('collection_layers_ov'), 1, 2)); set(e, 'aliases', () => []); break;
        case 'Data-Component': set(e, 'aliases', () => []); break;
        case 'Malware-Analysis':
          set(e, 'version', '4.2'); set(e, 'configuration_version', 'cfg-2026.1'); set(e, 'modules', () => ['pe', 'network', 'memory']);
          set(e, 'analysis_engine_version', '9.3.1'); set(e, 'analysis_definition_version', '2026.11.02'); set(e, 'submitted', () => e.created);
          set(e, 'analysis_started', () => after(e.created, 0.01, 0.05)); set(e, 'analysis_ended', () => after(e.analysis_started, 0.01, 0.1)); set(e, 'result', () => pick(ov('malware_result_ov'))); break;
        case 'Report': set(e, 'x_opencti_reliability', () => pick(ov('reliability_ov').slice(0, 4))); break;
        case 'Grouping': set(e, 'context', () => pick(ov('grouping_context_ov'))); break;
        case 'Note':
          set(e, 'note_types', () => [pick(ov('note_types_ov'))]); set(e, 'likelihood', () => int(20, 95)); set(e, 'authors', () => [pick(['A. Martin', 'C. Bernard', 'L. Petit'])]); break;
        case 'Opinion': set(e, 'opinion', () => pick(ov('opinion_ov'))); set(e, 'authors', () => [pick(['A. Martin', 'C. Bernard'])]); break;
        case 'Observed-Data':
          set(e, 'first_observed', () => iso(at(2025, 2026))); set(e, 'last_observed', () => after(e.first_observed, 1, 30)); set(e, 'number_observed', () => int(1, 40)); break;
        case 'Case-Incident':
          set(e, 'severity', () => pick(ov('case_severity_ov'))); set(e, 'priority', () => pick(ov('case_priority_ov'))); set(e, 'response_types', () => ['data-leak']); break;
        case 'Case-Rfi':
          set(e, 'severity', () => pick(ov('case_severity_ov'))); set(e, 'priority', () => pick(ov('case_priority_ov'))); set(e, 'information_types', () => ['none']); break;
        case 'Case-Rft':
          set(e, 'severity', () => pick(ov('case_severity_ov'))); set(e, 'priority', () => pick(ov('case_priority_ov'))); set(e, 'takedown_types', () => [pick(ov('request_for_takedown_types_ov'))]); break;
        case 'Feedback': set(e, 'rating', () => int(1, 5)); break;
        case 'Task': set(e, 'due_date', () => after(e.created, 7, 60)); break;
        case 'Software':
          set(e, 'x_opencti_product', () => slug(e.name).replace(/-/g, '_')); set(e, 'languages', () => ['en']);
          set(e, 'swid', () => `swid:${slug(e.vendor || e.name)}:${slug(e.name)}:${e.version || '1.0'}`); break;
        case 'StixFile': case 'Artifact': case 'X509-Certificate':
          set(e, 'hashes', () => ({ MD5: hex(32), 'SHA-1': hex(40), 'SHA-256': hex(64) }));
          if (t === 'StixFile') set(e, 'x_opencti_additional_names', () => [`copie_${e.name || 'fichier'}`]);
          if (t === 'Artifact') set(e, 'payload_bin', 'UEsDBBQAAAAIAERlbW8=');
          if (t === 'X509-Certificate') {
            set(e, 'subject_public_key_modulus', () => hex(64)); set(e, 'basic_constraints', 'CA:FALSE'); set(e, 'name_constraints', 'permitted;DNS:.example');
            set(e, 'policy_constraints', 'requireExplicitPolicy:0'); set(e, 'subject_key_identifier', () => hex(40)); set(e, 'authority_key_identifier', () => hex(40));
            set(e, 'subject_alternative_name', () => `DNS:${String(e.subject || '').replace(/^CN=([^,]+).*$/, '$1')}`); set(e, 'issuer_alternative_name', 'URI:https://pki.example/');
            set(e, 'subject_directory_attributes', 'countryOfCitizenship=FR'); set(e, 'crl_distribution_points', 'URI:https://pki.example/crl.pem'); set(e, 'inhibit_any_policy', '0');
            set(e, 'private_key_usage_period_not_before', () => e.validity_not_before); set(e, 'private_key_usage_period_not_after', () => e.validity_not_after);
            set(e, 'certificate_policies', 'policyIdentifier=2.23.140.1.2.1'); set(e, 'policy_mappings', 'issuerDomainPolicy=2.23.140.1.2.1, subjectDomainPolicy=2.23.140.1.2.1');
          }
          break;
        case 'Process':
          set(e, 'window_title', () => String(e.command_line || '').split(' ')[0]); set(e, 'environment_variables', () => ['PATH=C:\\Windows\\System32']);
          set(e, 'service_name', 'n/a'); set(e, 'display_name', () => String(e.command_line || '').split(' ')[0]); set(e, 'group_name', 'n/a');
          set(e, 'start_type', 'SERVICE_DEMAND_START'); set(e, 'service_type', 'SERVICE_WIN32_OWN_PROCESS'); set(e, 'service_status', 'SERVICE_STOPPED'); break;
        case 'User-Account': set(e, 'credential', () => `$6$${hex(8)}$${hex(32)}`); break;
        default: break;
      }
      if (['Report', 'Grouping', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback'].includes(t)) set(e, 'content', () => `<p>${e.description || ''}</p>`);
      // Alias : sigle tiré du nom (les techniques ATT&CK et les CVE n'en ont pas ; les pays portent leurs codes ISO)
      const sigle = () => `${String(e.name || t).normalize('NFD').replace(/[\u0300-\u036f]/g, '').split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0].toUpperCase()).join('')}-${int(10, 99)}`;
      if (['Intrusion-Set', 'Campaign', 'Malware', 'Tool', 'Infrastructure', 'Incident', 'Channel', 'Narrative', 'Event', 'Language', 'Data-Source', 'Data-Component'].includes(t)) set(e, 'aliases', () => [sigle()]);
      if ([...IDENTITY_TYPES.filter((x) => x !== 'SecurityPlatform'), 'Region', 'City', 'Position', 'Administrative-Area', 'Grouping', 'Course-Of-Action'].includes(t)) set(e, 'x_opencti_aliases', () => [sigle()]);
      return e;
    };
  }

  /**
   * Nom affiché (representative.main), calculé comme OpenCTI 6.7.7
   * (database/entity-representative.js et utils/format.js observableValue).
   */
  const HASHES = ['SHA-512', 'SHA-256', 'SHA-1', 'MD5'];
  function representativeOf(o) {
    const hash = () => (o.hashes ? HASHES.map((h) => o.hashes[h]).find(Boolean) || null : null);
    if (isSco(o.entity_type)) {
      switch (o.entity_type) {
        case 'Autonomous-System': return String(o.name || o.number || 'Unknown');
        case 'Directory': return o.path || 'Unknown';
        case 'Email-Message': return o.body || o.subject || 'Unknown';
        case 'Artifact': return hash() || o.payload_bin || o.url || 'Unknown';
        case 'StixFile': return hash() || o.name || 'Unknown';
        case 'X509-Certificate': return hash() || o.subject || o.issuer || 'Unknown';
        case 'Mutex': return o.name || 'Unknown';
        case 'Network-Traffic': return String(o.dst_port || 'Unknown');
        case 'Process': return String(o.pid || o.command_line || 'Unknown');
        case 'Software': { const v = o.name || o.cpe || o.swid || 'Unknown'; return v !== 'Unknown' && o.version ? `${v} (${o.version})` : v; }
        case 'User-Account': return o.account_login || o.user_id || 'Unknown';
        case 'Bank-Account': return o.iban || o.number || 'Unknown';
        case 'Payment-Card': return o.card_number || o.holder_name || 'Unknown';
        case 'Windows-Registry-Key': return o.attribute_key || 'Unknown';
        case 'Windows-Registry-Value-Type': return o.name || o.data || 'Unknown';
        case 'Media-Content': return o.content || o.title || o.url || 'Unknown';
        case 'Persona': return o.persona_name || 'Unknown';
        default: return o.value || o.name || 'Unknown';
      }
    }
    if (o.attribute_abstract) return o.attribute_abstract;
    if (o.opinion) return o.opinion;
    if (o.first_observed && o.last_observed) return `${new Date(o.first_observed).toISOString()} - ${new Date(o.last_observed).toISOString()}`;
    if (o.result_name) return o.result_name;
    if (o.name) return o.x_mitre_id ? `[${o.x_mitre_id}] ${o.name}` : o.name;
    return o.description || 'Unknown';
  }

  /** Nouveaux objets (tous les types) et relations couvrant toute la table d'OpenCTI. */
  function buildCatalog(ctx) {
    const R = rng(7171);
    const pick = (a) => a[Math.floor(R() * a.length)];
    const int = (a, b) => a + Math.floor(R() * (b - a + 1));
    const END = Date.UTC(2026, 10, 30);
    const iso = (t) => new Date(Math.min(t, END)).toISOString();
    const at = (y0, y1) => Date.UTC(y0, 0, 1) + R() * (Math.min(Date.UTC(y1, 11, 31), END) - Date.UTC(y0, 0, 1));
    const hex = (n) => Array.from({ length: n }, () => Math.floor(R() * 16).toString(16)).join('');
    const { M, entities, relationships, byName, labels } = ctx;
    const complete = makeCompleter(R, ctx);

    // Libellés propres au catalogue (aucun ne recoupe ceux du scénario)
    const newLabels = [['surveillance', '#7c3aed'], ['botnet', '#0f766e'], ['fuite-de-données', '#b45309'], ['hacktivisme', '#be185d']]
      .map(([value, color]) => { const l = { id: uuid(R), standard_id: `label--${uuid(R)}`, entity_type: 'Label', value, color }; labels.push(l); return l.id; });
    const TLP = [M['TLP:CLEAR'], M['TLP:GREEN'], M['TLP:GREEN'], M['TLP:AMBER'], M['TLP:RED']];

    const byType = {};
    function ent(type, attrs) {
      const created = attrs.created || iso(at(2024, 2026));
      const e = {
        id: uuid(R), standard_id: `${type.toLowerCase()}--${uuid(R)}`, entity_type: type, parent_types: parentsOf(type),
        created_at: created, updated_at: created,
        labels: R() < 0.5 ? [pick(newLabels)] : [], markings: [pick(TLP)],
        createdBy: pick(ctx.authors).id,
        ...(isSco(type) ? {} : { created, modified: iso(Date.parse(created) + R() * 60 * 86400e3), confidence: int(40, 100) }),
        ...attrs,
      };
      complete(e);
      // OpenCTI nomme les données observées d'après leur dernier objet
      if (type === 'Observed-Data') e.name = representativeOf(entities.find((x) => x.id === e.objects[e.objects.length - 1]));
      entities.push(e);
      (byType[type] = byType[type] || []).push(e);
      byName[representativeOf(e)] = e;
      return e;
    }
    const each = (type, list) => list.map((a) => ent(type, typeof a === 'string' ? { name: a } : a));

    // --- Identités et lieux
    each('Organization', [
      { name: 'Ministère des Ports (démo)', x_opencti_organization_type: 'constituent' },
      { name: 'Helix Cloud Services', x_opencti_organization_type: 'vendor' },
      { name: 'CSIRT Atlantique', x_opencti_organization_type: 'csirt' },
    ]);
    each('Individual', ['Camille Durand', 'Noah Lefèvre', 'Inès Moreau']);
    each('Sector', ['Agroalimentaire', 'Éducation', 'Défense']);
    each('System', ['SIEM central', 'Passerelle de messagerie', 'Serveur de fichiers RH']);
    each('SecurityPlatform', [{ name: 'EDR Postes', security_platform_type: 'EDR' }, { name: 'NDR Cœur de réseau', security_platform_type: 'NDR' }]);
    each('Region', ['Europe de l’Ouest', 'Afrique de l’Est', 'Asie du Sud-Est']);
    each('Country', [{ name: 'Portugal', x_opencti_aliases: ['PRT', 'PT'] }, { name: 'Kenya', x_opencti_aliases: ['KEN', 'KE'] }, { name: 'Viêt Nam', x_opencti_aliases: ['VNM', 'VN'] }]);
    each('Administrative-Area', ['Région de Lisbonne', 'Comté de Nairobi']);
    each('City', ['Lisbonne', 'Nairobi', 'Hô Chi Minh-Ville']);
    each('Position', ['Siège Helix Cloud', 'Centre de données Nord']);

    // --- Menaces
    each('Intrusion-Set', [
      { name: 'Saffron Tern', aliases: ['ST-04'], primary_motivation: 'ideology' },
      { name: 'Cobalt Lynx', aliases: ['Lynx Team'], primary_motivation: 'organizational-gain' },
      { name: 'Granite Owl', aliases: [], primary_motivation: 'notoriety' },
    ]);
    each('Threat-Actor-Group', ['Brine Syndicate', 'Ashfall Circle']);
    each('Threat-Actor-Individual', ['Viktor Saltan', 'Mara Quell', 'Jonas Ostrander']);
    each('Campaign', ['Opération Verre Brisé', 'Opération Marée Grise', 'Opération Sel Noir']);
    each('Malware', [
      { name: 'TernWorm', malware_types: ['worm'], aliases: ['TWorm'] },
      { name: 'LynxBot', malware_types: ['bot'], aliases: [] },
      { name: 'OwlWiper', malware_types: ['wiper'], aliases: ['OWiper'] },
    ]);
    each('Tool', [{ name: 'Rclone', tool_types: ['network-capture'] }, { name: 'AdFind', tool_types: ['information-gathering'] }, { name: 'Ngrok', tool_types: ['remote-access'] }]);
    each('Attack-Pattern', [
      { name: 'Valid Accounts', x_mitre_id: 'T1078' }, { name: 'Remote Desktop Protocol', x_mitre_id: 'T1021.001' },
      { name: 'Exfiltration to Cloud Storage', x_mitre_id: 'T1567.002' },
    ]);
    each('Vulnerability', ['CVE-2023-46805', 'CVE-2024-21762', 'CVE-2022-41040']);
    each('Course-Of-Action', [
      { name: 'Multi-factor Authentication', x_mitre_id: 'M1032' }, { name: 'Disable or Remove Feature or Program', x_mitre_id: 'M1042' },
      { name: 'Update Software', x_mitre_id: 'M1051' },
    ]);
    each('Infrastructure', ['C2 Lynx (VPS)', 'Botnet OwlNet', 'Serveur de staging Tern']);
    each('Incident', ['Intrusion sur le portail fournisseurs', 'Compromission de messagerie', 'Défiguration du site institutionnel']);
    each('Event', ['Sommet régional sur le numérique', 'Élections municipales (démo)', 'Coupe continentale de football']);
    each('Channel', ['Canal Marée Grise', 'Forum Sel Noir', 'Compte relais Tern']);
    each('Narrative', ['Pénurie organisée', 'Fraude électorale supposée', 'Panne générale imminente']);
    each('Language', ['Portugais', 'Swahili', 'Vietnamien']);
    const sources = each('Data-Source', ['Process', 'Network Traffic', 'Logon Session']);
    each('Data-Component', [
      { name: 'Process Creation', dataSource: sources[0].id }, { name: 'Network Traffic Flow', dataSource: sources[1].id },
      { name: 'Logon Session Creation', dataSource: sources[2].id },
    ]);
    each('Malware-Analysis', [
      { product: 'Sandbox Atelier', result_name: 'TernWorm – échantillon A' },
      { product: 'Sandbox Atelier', result_name: 'LynxBot – échantillon B' },
      { product: 'Analyse statique', result_name: 'OwlWiper – échantillon C' },
    ]);
    // Indicateurs : un motif valide par type de motif
    each('Indicator', [
      { name: '198.51.100.23', pattern_type: 'stix', pattern: "[ipv4-addr:value = '198.51.100.23']", x_opencti_main_observable_type: 'IPv4-Addr' },
      { name: 'cobalt-lynx.example', pattern_type: 'stix', pattern: "[domain-name:value = 'cobalt-lynx.example']", x_opencti_main_observable_type: 'Domain-Name' },
      { name: 'Règle YARA OwlWiper', pattern_type: 'yara', pattern: 'rule OwlWiper { strings: $a = "OWL_WIPE" condition: $a }', x_opencti_main_observable_type: 'StixFile' },
      { name: 'Sigma : lancement de Rclone', pattern_type: 'sigma', pattern: 'title: Rclone\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: \'\\rclone.exe\'\n  condition: selection', x_opencti_main_observable_type: 'Process' },
    ]);

    // --- Observables (adresses et domaines réservés à la documentation)
    each('IPv4-Addr', [{ value: '198.51.100.23' }, { value: '203.0.113.77' }, { value: '192.0.2.140' }]);
    each('IPv6-Addr', [{ value: '2001:db8::1f' }, { value: '2001:db8:4::53' }]);
    each('Domain-Name', [{ value: 'cobalt-lynx.example' }, { value: 'update-cdn.example.net' }, { value: 'mail-relay.example.org' }]);
    each('Hostname', [{ value: 'srv-build-02.corp.example' }, { value: 'ws-0142.corp.example' }]);
    each('Url', [{ value: 'https://update-cdn.example.net/dl/agent.bin' }, { value: 'http://198.51.100.23/gate.php' }]);
    each('Mac-Addr', [{ value: '00:1a:2b:3c:4d:5e' }, { value: '02:42:ac:11:00:02' }]);
    each('Autonomous-System', [{ number: 64512, name: 'AS64512 Démo Hébergement', rir: 'RIPE NCC' }, { number: 64513, name: 'AS64513 Démo Transit', rir: 'AFRINIC' }]);
    each('Email-Addr', [{ value: 'factures@mail-relay.example.org', display_name: 'Service factures' }, { value: 'rh@corp.example', display_name: 'Ressources humaines' }]);
    each('Email-Message', [
      { subject: 'Facture en attente', body: 'Veuillez trouver la facture en pièce jointe.', is_multipart: true, attribute_date: '2026-04-02T08:12:00.000Z', content_type: 'multipart/mixed', message_id: '<a1b2@mail-relay.example.org>', received_lines: ['from mail-relay.example.org by mx.corp.example'] },
      { subject: 'Mise à jour de vos accès', body: 'Votre mot de passe expire aujourd’hui.', is_multipart: false, attribute_date: '2026-06-15T14:40:00.000Z', content_type: 'text/plain', message_id: '<c3d4@mail-relay.example.org>', received_lines: ['from 203.0.113.77 by mx.corp.example'] },
    ]);
    each('Email-Mime-Part-Type', [{ body: 'Facture_042026.iso', content_type: 'application/x-iso9660-image', content_disposition: 'attachment' }, { body: 'Bonjour,', content_type: 'text/plain', content_disposition: 'inline' }]);
    each('StixFile', [
      { name: 'agent.bin', size: 482304, mime_type: 'application/x-dosexec', name_enc: 'utf-8', magic_number_hex: '4D5A', ctime: '2026-03-01T10:00:00.000Z', mtime: '2026-03-01T10:00:00.000Z', atime: '2026-03-02T09:00:00.000Z', x_opencti_additional_names: ['update.exe'] },
      { name: 'Facture_042026.iso', size: 1048576, mime_type: 'application/x-iso9660-image', name_enc: 'utf-8', magic_number_hex: '4344303031', ctime: '2026-04-02T08:00:00.000Z', mtime: '2026-04-02T08:00:00.000Z', atime: '2026-04-02T08:15:00.000Z', x_opencti_additional_names: [] },
    ]);
    each('Artifact', [
      { mime_type: 'application/zip', url: 'https://update-cdn.example.net/dl/pack.zip', encryption_algorithm: 'mime-type-indicated', decryption_key: 'infected', x_opencti_additional_names: ['pack.zip'] },
      { mime_type: 'application/octet-stream', url: 'http://198.51.100.23/stage2.dat', encryption_algorithm: 'mime-type-indicated', decryption_key: 'lynx', x_opencti_additional_names: ['stage2.dat'] },
    ]);
    each('Directory', [{ path: 'C:\\ProgramData\\Lynx', path_enc: 'utf-8', ctime: '2026-02-10T07:00:00.000Z', mtime: '2026-02-11T07:00:00.000Z', atime: '2026-02-12T07:00:00.000Z' }, { path: '/tmp/.owl', path_enc: 'utf-8', ctime: '2026-05-01T00:00:00.000Z', mtime: '2026-05-01T00:00:00.000Z', atime: '2026-05-02T00:00:00.000Z' }]);
    each('Process', [
      { pid: 4120, command_line: 'rclone.exe copy C:\\Partage remote:sauvegarde', cwd: 'C:\\Users\\Public', created_time: '2026-05-03T22:10:00.000Z', is_hidden: false, aslr_enabled: true, dep_enabled: true, priority: 'NORMAL_PRIORITY_CLASS', owner_sid: 'S-1-5-21-1004336348-1177238915-682003330-1001', window_title: 'rclone', integrity_level: 'medium', environment_variables: ['TEMP=C:\\Temp'], descriptions: ['Copie vers un stockage distant'] },
      { pid: 812, command_line: 'svchost.exe -k LynxSvc', cwd: 'C:\\Windows\\System32', created_time: '2026-05-02T03:00:00.000Z', is_hidden: true, aslr_enabled: true, dep_enabled: true, priority: 'HIGH_PRIORITY_CLASS', owner_sid: 'S-1-5-18', window_title: '', integrity_level: 'system', service_name: 'LynxSvc', display_name: 'Lynx Update Service', group_name: 'netsvcs', start_type: 'SERVICE_AUTO_START', service_type: 'SERVICE_WIN32_OWN_PROCESS', service_status: 'SERVICE_RUNNING', environment_variables: [], descriptions: ['Service de persistance'] },
    ]);
    each('Network-Traffic', [
      { dst_port: 443, src_port: 51522, protocols: ['ipv4', 'tcp', 'tls'], start: '2026-05-03T22:11:00.000Z', end: '2026-05-03T22:40:00.000Z', is_active: false, src_byte_count: 1048576000, dst_byte_count: 52000, src_packets: 720000, dst_packets: 41000 },
      { dst_port: 8080, src_port: 49712, protocols: ['ipv4', 'tcp', 'http'], start: '2026-06-01T10:00:00.000Z', end: '2026-06-01T10:00:05.000Z', is_active: false, src_byte_count: 1200, dst_byte_count: 4800, src_packets: 12, dst_packets: 14 },
    ]);
    each('User-Account', [
      { user_id: '1001', account_login: 'svc_backup', account_type: 'windows-domain', display_name: 'Compte de sauvegarde', is_service_account: true, is_privileged: true, can_escalate_privs: true, is_disabled: false, account_created: '2022-01-10T09:00:00.000Z', account_expires: '2027-01-10T09:00:00.000Z', credential_last_changed: '2025-11-02T09:00:00.000Z', account_first_login: '2022-01-10T09:05:00.000Z', account_last_login: '2026-05-03T22:05:00.000Z' },
      { user_id: '1520', account_login: 'j.ostrander', account_type: 'unix', display_name: 'Jonas Ostrander', is_service_account: false, is_privileged: false, can_escalate_privs: false, is_disabled: true, account_created: '2024-03-01T09:00:00.000Z', account_expires: '2026-03-01T09:00:00.000Z', credential_last_changed: '2025-03-01T09:00:00.000Z', account_first_login: '2024-03-01T09:30:00.000Z', account_last_login: '2026-02-27T18:00:00.000Z' },
    ]);
    each('User-Agent', [{ value: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) LynxBot/2.1' }, { value: 'curl/8.4.0' }]);
    each('Mutex', [{ name: 'Global\\OwlWiperMtx' }, { name: 'Local\\LynxBotSingle' }]);
    each('Windows-Registry-Key', [
      { attribute_key: 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\LynxUpd', modified_time: '2026-05-02T03:01:00.000Z', number_of_subkeys: 0 },
      { attribute_key: 'HKEY_CURRENT_USER\\Software\\OwlCfg', modified_time: '2026-07-11T19:20:00.000Z', number_of_subkeys: 2 },
    ]);
    each('Windows-Registry-Value-Type', [{ name: 'LynxUpd', data: 'C:\\ProgramData\\Lynx\\upd.exe', data_type: 'REG_SZ' }, { name: 'OwlKey', data: '0x00000001', data_type: 'REG_DWORD' }]);
    each('X509-Certificate', [{ is_self_signed: false, version: '3', serial_number: '04:aa:12:9e', signature_algorithm: 'ecdsa-with-SHA256', issuer: 'CN=Demo CA R3, O=Demo Trust', subject: 'CN=update-cdn.example.net', subject_public_key_algorithm: 'id-ecPublicKey', subject_public_key_exponent: 0, validity_not_before: '2026-03-01T00:00:00.000Z', validity_not_after: '2026-05-30T00:00:00.000Z', key_usage: 'digitalSignature', extended_key_usage: 'serverAuth, clientAuth' }, { is_self_signed: true, version: '3', serial_number: '0f:3a:91:7c', signature_algorithm: 'sha256WithRSAEncryption', issuer: 'CN=cobalt-lynx.example', subject: 'CN=cobalt-lynx.example', subject_public_key_algorithm: 'rsaEncryption', subject_public_key_exponent: 65537, validity_not_before: '2026-01-01T00:00:00.000Z', validity_not_after: '2027-01-01T00:00:00.000Z', key_usage: 'digitalSignature, keyEncipherment', extended_key_usage: 'serverAuth' }]);
    each('Cryptocurrency-Wallet', [{ value: 'bc1qdemo0wallet0lynx0000000000000000000' }, { value: '0x00000000000000000000000000000000000d3m0' }]);
    each('Cryptographic-Key', [{ value: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyOnlyForTheMockDataSet lynx@build' }, { value: 'AES-256 : 6b1f0c9a3d2e4f5a7b8c9d0e1f2a3b4c' }]);
    each('Bank-Account', [{ iban: 'FR7630006000011234567890189', bic: 'AGRIFRPP882', account_number: '12345678901' }, { iban: 'DE89370400440532013000', bic: 'COBADEFFXXX', account_number: '0532013000' }]);
    each('Credential', [{ value: 'svc_backup:Ete2026!' }, { value: 'admin:changeme' }]);
    each('Payment-Card', [{ card_number: '4111111111111111', expiration_date: '2028-09-30T00:00:00.000Z', cvv: 123, holder_name: 'M QUELL' }, { card_number: '5555555555554444', expiration_date: '2027-03-31T00:00:00.000Z', cvv: 456, holder_name: 'V SALTAN' }]);
    each('Phone-Number', [{ value: '+33 1 99 00 12 34' }, { value: '+254 20 000 0000' }]);
    each('Text', [{ value: 'Code de mise à jour : 7F-LYNX-22' }, { value: 'Mot de passe de l’archive : lynx' }]);
    each('Tracking-Number', [{ value: '1Z999AA10123456784' }, { value: 'LX123456789FR' }]);
    each('Media-Content', [
      { title: 'Vidéo : panne générale imminente', content: 'Montage vidéo relayant le narratif de panne.', media_category: 'video', url: 'https://video.example/watch?v=demo42', publication_date: '2026-08-14T12:00:00.000Z' },
      { title: 'Article : pénurie organisée', content: 'Article repris par plusieurs canaux.', media_category: 'article', url: 'https://news.example/penurie', publication_date: '2026-08-20T08:00:00.000Z' },
    ]);
    each('Persona', [{ persona_name: 'saltan_v', persona_type: 'nickname' }, { persona_name: 'M. Quell', persona_type: 'true name' }]);
    each('Software', [
      { name: 'Ivanti Connect Secure', vendor: 'Ivanti', version: '22.7', cpe: 'cpe:2.3:a:ivanti:connect_secure:22.7:*:*:*:*:*:*:*' },
      { name: 'FortiOS', vendor: 'Fortinet', version: '7.2.4', cpe: 'cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*' },
      { name: 'Exchange Server', vendor: 'Microsoft', version: '2019 CU12', cpe: 'cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_12:*:*:*:*:*:*' },
    ]);

    // --- Relations : une par sorte autorisée (source, relation, cible), entre objets du catalogue
    const counters = {};
    const nth = (type, offset = 0) => { const list = byType[type]; if (!list || !list.length) return null; const k = (counters[type] = (counters[type] || 0) + 1); return list[(k + offset) % list.length]; };
    // Source et cible ; pour une relation d'un type vers lui-même, deux objets distincts.
    function pair(a, b) {
      if (a !== b) return [nth(a), nth(b)];
      const list = byType[a] || [];
      const k = (counters[a] = (counters[a] || 0) + 1);
      return [list[k % list.length], list[(k + 1) % list.length]];
    }
    const rels = [];
    function rel(type, f, t) {
      if (!f || !t || f.id === t.id) return null;
      const start = iso(at(2024, 2026));
      const created = iso(Date.parse(start) + R() * 20 * 86400e3);
      const r = {
        id: uuid(R), standard_id: `relationship--${uuid(R)}`, entity_type: type, parent_types: parentsOf('stix-core-relationship'), relationship_type: type,
        fromId: f.id, toId: t.id, confidence: int(30, 100), created, modified: created, created_at: created, updated_at: created,
        start_time: start, stop_time: iso(Date.parse(start) + (30 + R() * 400) * 86400e3),
        description: `${representativeOf(f)} ${type} ${t.relationship_type ? `la relation ${t.relationship_type}` : representativeOf(t)}.`,
        createdBy: pick(ctx.authors).id, labels: R() < 0.2 ? [pick(newLabels)] : [], markings: [pick(TLP)],
        killChainPhases: type === 'uses' && t.entity_type === 'Attack-Pattern' ? (t.killChainPhases || []).slice(0, 1) : [],
      };
      relationships.push(r);
      rels.push(r);
      return r;
    }
    // Paires imposées quand le sens de la relation l'exige (source → cible, par nom affiché)
    const EXPLICIT = {
      'Software|has|Vulnerability': [['Ivanti Connect Secure (22.7)', 'CVE-2023-46805'], ['FortiOS (7.2.4)', 'CVE-2024-21762'], ['Exchange Server (2019 CU12)', 'CVE-2022-41040']],
      'Indicator|based-on|IPv4-Addr': [['198.51.100.23', '198.51.100.23']],
      'Indicator|based-on|Domain-Name': [['cobalt-lynx.example', 'cobalt-lynx.example']],
      'Malware-Analysis|analysis-of|Malware': [['TernWorm – échantillon A', 'TernWorm'], ['LynxBot – échantillon B', 'LynxBot'], ['OwlWiper – échantillon C', 'OwlWiper']],
      'Malware-Analysis|characterizes|Malware': [['TernWorm – échantillon A', 'TernWorm']],
      'Data-Component|detects|Attack-Pattern': [['Process Creation', '[T1021.001] Remote Desktop Protocol'], ['Logon Session Creation', '[T1078] Valid Accounts']],
      'Course-Of-Action|mitigates|Attack-Pattern': [['[M1032] Multi-factor Authentication', '[T1078] Valid Accounts'], ['[M1042] Disable or Remove Feature or Program', '[T1021.001] Remote Desktop Protocol']],
      'Course-Of-Action|mitigates|Vulnerability': [['[M1051] Update Software', 'CVE-2024-21762']],
      'Domain-Name|resolves-to|IPv4-Addr': [['cobalt-lynx.example', '198.51.100.23'], ['update-cdn.example.net', '203.0.113.77']],
      'City|located-at|Country': [['Lisbonne', 'Portugal'], ['Nairobi', 'Kenya'], ['Hô Chi Minh-Ville', 'Viêt Nam']],
      'Country|located-at|Region': [['Portugal', 'Europe de l’Ouest'], ['Kenya', 'Afrique de l’Est'], ['Viêt Nam', 'Asie du Sud-Est']],
      'Administrative-Area|located-at|Country': [['Région de Lisbonne', 'Portugal'], ['Comté de Nairobi', 'Kenya']],
      'Threat-Actor-Individual|known-as|Persona': [['Viktor Saltan', 'saltan_v'], ['Mara Quell', 'M. Quell']],
    };
    const named = (type, n) => (byType[type] || []).find((e) => representativeOf(e) === n);
    const mapping = (root.OD && root.OD.relationsMapping && root.OD.relationsMapping.mapping) || {};
    const isRelType = (t) => !byType[t] && /^[a-z-]+$/.test(t);
    const later = []; // relations dont une extrémité est une relation
    Object.entries(mapping).forEach(([key, types]) => {
      const [a, b] = key.split('_');
      types.forEach((rt) => {
        if (isRelType(a) || isRelType(b)) { later.push([a, rt, b]); return; }
        if (CONTAINER_TYPES.includes(a) || CONTAINER_TYPES.includes(b)) { later.push([a, rt, b]); return; }
        const fixed = EXPLICIT[`${a}|${rt}|${b}`];
        if (fixed && fixed.length) {
          fixed.forEach(([x, y]) => { const f = named(a, x), t = named(b, y); if (!f || !t) throw new Error(`Paire inconnue ${a} ${x} → ${b} ${y}`); rel(rt, f, t); });
          return;
        }
        const [f, t] = pair(a, b);
        rel(rt, f, t);
      });
    });
    // « related-to » est toujours autorisé : quelques liens entre familles d'objets
    const pool = Object.values(byType).flat().filter((e) => !CONTAINER_TYPES.includes(e.entity_type));
    for (let i = 0; i < 30; i++) rel('related-to', pick(pool), pick(pool));

    // --- Conteneurs (contenu : objets du catalogue et relations entre eux)
    const nonCont = (types) => pool.filter((e) => types.includes(e.entity_type));
    const sampleOf = (list, n) => { const c = list.slice(); const out = []; while (out.length < n && c.length) out.push(c.splice(Math.floor(R() * c.length), 1)[0].id); return out; };
    const threats = ['Intrusion-Set', 'Threat-Actor-Group', 'Threat-Actor-Individual', 'Campaign', 'Malware', 'Tool', 'Attack-Pattern', 'Vulnerability', 'Infrastructure', 'Incident'];
    const targets = ['Organization', 'Sector', 'Country', 'Region', 'City'];
    each('Report', [
      { name: 'Cobalt Lynx : exfiltration vers le stockage en ligne', published: '2026-09-18T09:00:00.000Z', report_types: ['threat-report'], objects: sampleOf(nonCont([...threats, ...targets]), 10) },
      { name: 'Saffron Tern et la campagne Verre Brisé', published: '2026-10-07T09:00:00.000Z', report_types: ['internal-report'], objects: sampleOf(nonCont([...threats, ...targets, 'Channel', 'Narrative', 'Event']), 9) },
    ].map((x) => ({ ...x, created: x.published })));
    each('Grouping', [{ name: 'Pistes Granite Owl', context: 'malware-analysis', objects: sampleOf(nonCont(threats), 6) }, { name: 'Infrastructures à qualifier', context: 'unspecified', objects: sampleOf(nonCont(['Infrastructure', 'IPv4-Addr', 'Domain-Name', 'Url']), 5) }]);
    each('Note', [
      { attribute_abstract: 'Recoupement Cobalt Lynx / LynxBot', content: 'Les mêmes certificats auto-signés apparaissent sur les serveurs de commande.', objects: sampleOf(nonCont(threats), 3) },
      { attribute_abstract: 'Doute sur l’attribution de Granite Owl', content: 'Le chevauchement d’infrastructure reste faible.', objects: sampleOf(nonCont(threats), 2) },
    ]);
    each('Opinion', [{ opinion: 'agree', explanation: 'Attribution cohérente avec les indicateurs réseau.', objects: sampleOf(nonCont(['Intrusion-Set', 'Campaign']), 2) }, { opinion: 'disagree', explanation: 'Les éléments techniques sont insuffisants.', objects: sampleOf(nonCont(['Threat-Actor-Group']), 1) }]);
    each('Observed-Data', [{ objects: sampleOf(nonCont(['IPv4-Addr', 'Domain-Name', 'Url']), 3) }, { objects: sampleOf(nonCont(['StixFile', 'Process', 'Mutex']), 3) }]);
    each('Case-Incident', [{ name: 'Fuite de données – portail fournisseurs', objects: sampleOf(nonCont([...threats, 'IPv4-Addr', 'User-Account', 'StixFile']), 6) }, { name: 'Messagerie compromise', objects: sampleOf(nonCont(['Email-Addr', 'Email-Message', 'Url', 'Incident']), 4) }]);
    each('Case-Rfi', [{ name: 'Demande : exposition à CVE-2024-21762', objects: sampleOf(nonCont(['Vulnerability', 'Software']), 2) }, { name: 'Demande : activité de Brine Syndicate', objects: sampleOf(nonCont(['Threat-Actor-Group']), 1) }]);
    each('Case-Rft', [{ name: 'Retrait du domaine cobalt-lynx.example', objects: sampleOf(nonCont(['Domain-Name']), 1) }, { name: 'Retrait de la vidéo de désinformation', objects: sampleOf(nonCont(['Media-Content', 'Channel']), 2) }]);
    each('Feedback', [{ name: 'Retour sur le rapport Cobalt Lynx', objects: sampleOf(nonCont(['Intrusion-Set']), 1) }, { name: 'Retour sur les indicateurs Tern', objects: sampleOf(nonCont(['Indicator']), 2) }]);
    each('Task', [{ name: 'Bloquer les adresses du C2 Lynx', objects: sampleOf(nonCont(['IPv4-Addr', 'Infrastructure']), 2) }, { name: 'Réinitialiser les comptes exposés', objects: sampleOf(nonCont(['User-Account']), 2) }, { name: 'Vérifier les correctifs FortiOS', objects: sampleOf(nonCont(['Software', 'Vulnerability']), 2) }]);
    // Un conteneur cite aussi les relations entre les objets qu'il contient
    entities.filter((e) => e.objects && byType[e.entity_type] && byType[e.entity_type].includes(e)).forEach((c) => {
      const inside = new Set(c.objects);
      c.objects = [...c.objects, ...rels.filter((r) => inside.has(r.fromId) && inside.has(r.toId)).map((r) => r.id)];
    });

    // Relations dont une extrémité est un conteneur ou une relation (créées après eux dans OpenCTI)
    later.forEach(([a, rt, b]) => {
      const ofType = (t) => (isRelType(t) ? rels.find((r) => r.relationship_type === t && !r.relOfRel) : nth(t));
      const [f, t] = a === b ? pair(a, b) : [ofType(a), ofType(b)];
      const r = rel(rt, f, t);
      if (r) r.relOfRel = isRelType(a) || isRelType(b) || undefined;
    });
    rels.forEach((r) => { if (!r.relOfRel) delete r.relOfRel; });
    return { byType, labels: newLabels };
  }

  /** Complète une relation existante : période, description, auteur, dates. */
  function completeRelation(r, R, byId, authors) {
    if (!r.createdBy) r.createdBy = authors[Math.floor(R() * authors.length)].id;
    const name = (id) => { const o = byId.get(id); return o ? (o.relationship_type ? `la relation ${o.relationship_type}` : representativeOf(o)) : id; };
    const base = Date.parse(r.created);
    if (!r.start_time) r.start_time = new Date(base - (20 + R() * 300) * 86400e3).toISOString();
    if (!r.stop_time) r.stop_time = new Date(Math.min(Date.parse(r.start_time) + (60 + R() * 500) * 86400e3, Date.UTC(2026, 10, 30))).toISOString();
    if (!r.description) r.description = `${name(r.fromId)} ${r.relationship_type} ${name(r.toId)}.`;
    if (!r.modified) r.modified = r.created;
    if (!r.killChainPhases) r.killChainPhases = [];
    return r;
  }

  // Types parents de chaque type (parent_types d'OpenCTI), pour tous les types du catalogue.
  const ALL_TYPES = ['Attack-Pattern', 'Campaign', 'Channel', 'Course-Of-Action', 'Data-Component', 'Data-Source', 'Event', 'Incident', 'Indicator',
    'Infrastructure', 'Intrusion-Set', 'Language', 'Malware', 'Malware-Analysis', 'Narrative', 'Threat-Actor-Group', 'Threat-Actor-Individual',
    'Tool', 'Vulnerability', 'Report', 'Grouping', 'Note', 'Opinion', 'Observed-Data', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Feedback', 'Task',
    'Individual', 'Organization', 'Sector', 'System', 'SecurityPlatform', 'Administrative-Area', 'City', 'Country', 'Position', 'Region',
    'Artifact', 'Autonomous-System', 'Bank-Account', 'Credential', 'Cryptocurrency-Wallet', 'Cryptographic-Key', 'Directory', 'Domain-Name',
    'Email-Addr', 'Email-Message', 'Email-Mime-Part-Type', 'Hostname', 'IPv4-Addr', 'IPv6-Addr', 'Mac-Addr', 'Media-Content', 'Mutex',
    'Network-Traffic', 'Payment-Card', 'Persona', 'Phone-Number', 'Process', 'Software', 'StixFile', 'Text', 'Tracking-Number', 'Url',
    'User-Account', 'User-Agent', 'Windows-Registry-Key', 'Windows-Registry-Value-Type', 'X509-Certificate'];
  const PARENTS = Object.fromEntries([...ALL_TYPES, 'stix-core-relationship'].map((t) => [t, parentsOf(t)]));

  function build() {
    const r = rng(20260707);
    const pick = (arr) => arr[Math.floor(r() * arr.length)];
    const sample = (arr, n) => {
      const copy = arr.slice();
      const out = [];
      while (out.length < n && copy.length) out.push(copy.splice(Math.floor(r() * copy.length), 1)[0]);
      return out;
    };
    const date = (y0, y1) => {
      const t0 = Date.UTC(y0, 0, 1), t1 = Date.UTC(y1, 9, 31);
      return new Date(t0 + r() * (t1 - t0)).toISOString();
    };

    const labels = [
      ['ransomware', '#c2410c'], ['espionnage', '#4338ca'], ['phishing', '#0e7490'],
      ['loader', '#a16207'], ['infra-critique', '#be123c'], ['financier', '#15803d'],
      ['à-revoir', '#6b7280'],
    ].map(([value, color]) => ({ id: uuid(r), standard_id: `label--${uuid(r)}`, entity_type: 'Label', value, color }));
    const L = Object.fromEntries(labels.map((l) => [l.value, l.id]));

    const markings = [
      ['TLP:CLEAR', '#ffffff', 1], ['TLP:GREEN', '#2e7d32', 2], ['TLP:AMBER', '#d84315', 3], ['TLP:RED', '#c62828', 4],
    ].map(([definition, color, order]) => ({
      id: uuid(r), standard_id: `marking-definition--${uuid(r)}`, entity_type: 'Marking-Definition',
      definition_type: 'TLP', definition, x_opencti_color: color, x_opencti_order: order,
    }));
    const M = Object.fromEntries(markings.map((m) => [m.definition, m.id]));

    const entities = [];
    const byName = {};
    function add(entity_type, name, extra = {}) {
      const created = extra.created || date(2024, 2026);
      const e = {
        id: uuid(r),
        standard_id: `${entity_type.toLowerCase()}--${uuid(r)}`,
        entity_type,
        parent_types: PARENTS[entity_type],
        name,
        description: extra.description || null,
        created,
        modified: created,
        created_at: created,
        updated_at: created,
        confidence: extra.confidence ?? 50 + Math.floor(r() * 50),
        createdBy: extra.createdBy || null,
        labels: extra.labels || [],
        markings: extra.markings || [M['TLP:GREEN']],
        ...extra,
      };
      entities.push(e);
      byName[name] = e;
      return e;
    }

    // Auteurs
    const authors = ['CERT-Lumen', 'Halcyon Threat Intel', 'SOC interne (mock)'].map((n) =>
      add('Organization', n, { description: 'Organisation fictive productrice de renseignement.', markings: [M['TLP:CLEAR']] }));
    const A = Object.fromEntries(authors.map((a) => [a.name, a.id]));
    const anyAuthor = () => pick(authors).id;

    // Pays et secteurs (réels)
    const countries = ['France', 'Allemagne', 'Ukraine', 'Japon', 'Brésil', 'États-Unis', 'Inde', 'Canada']
      .map((n) => add('Country', n, { markings: [M['TLP:CLEAR']] }));
    const sectors = ['Énergie', 'Finance', 'Santé', 'Administration', 'Télécommunications', 'Industrie', 'Transport']
      .map((n) => add('Sector', n, { markings: [M['TLP:CLEAR']] }));

    // Techniques ATT&CK (réelles)
    const attackPatterns = [
      ['T1566.001', 'Spearphishing Attachment'], ['T1059.001', 'PowerShell'], ['T1486', 'Data Encrypted for Impact'],
      ['T1055', 'Process Injection'], ['T1071.001', 'Web Protocols'], ['T1003.001', 'LSASS Memory'],
      ['T1190', 'Exploit Public-Facing Application'], ['T1105', 'Ingress Tool Transfer'],
      ['T1027', 'Obfuscated Files or Information'], ['T1547.001', 'Registry Run Keys / Startup Folder'],
    ].map(([x_mitre_id, n]) => add('Attack-Pattern', n, { x_mitre_id, aliases: [], markings: [M['TLP:CLEAR']] }));

    // Vulnérabilités (réelles)
    const vulns = [
      ['CVE-2021-44228', 10.0], ['CVE-2023-4966', 9.4], ['CVE-2023-34362', 9.8], ['CVE-2024-3400', 10.0],
    ].map(([n, s]) => add('Vulnerability', n, { x_opencti_cvss_base_score: s, markings: [M['TLP:CLEAR']] }));

    // Outils
    const tools = ['Cobalt Strike', 'Mimikatz', 'PsExec', 'AnyDesk']
      .map((n) => add('Tool', n, { tool_types: ['remote-access'], aliases: [] }));

    // Malwares (fictifs)
    const malwareDefs = [
      ['QuartzLoader', ['loader'], ['loader'], ['QZL', 'Quartz']],
      ['PetalRAT', ['remote-access-trojan'], ['espionnage'], ['Petal']],
      ['ShadowLoom', ['backdoor'], ['espionnage'], []],
      ['MistDrop', ['dropper'], ['phishing'], []],
      ['CinderLock', ['ransomware'], ['ransomware'], ['Cinder']],
      ['ReedShell', ['webshell'], [], []],
      ['GlassKey', ['spyware'], ['financier'], ['GK-Stealer']],
      ['Lanternfly', ['backdoor'], ['espionnage'], []],
    ];
    const malwares = malwareDefs.map(([n, types, labs, aliases]) => add('Malware', n, {
      malware_types: types, is_family: true, aliases, labels: labs.map((l) => L[l]), createdBy: anyAuthor(),
      description: `Famille de malware fictive (${types.join(', ')}).`,
    }));

    // Modes opératoires (fictifs)
    const isDefs = [
      ['Crimson Heron', ['CH-17', 'Heron Group'], 'espionage', ['espionnage']],
      ['Glass Viper', ['GV'], 'financial-gain', ['financier']],
      ['Tidal Fox', ['TA-Fox'], 'espionage', ['espionnage']],
      ['Night Orchid', [], 'ideology', []],
      ['Iron Sparrow', ['Sparrow'], 'financial-gain', ['ransomware']],
      ['Pale Lantern', [], 'espionage', ['espionnage']],
      ['Copper Moth', ['CopperMoth', 'UNC-M0TH'], 'financial-gain', ['phishing']],
      ['Velvet Kraken', [], 'financial-gain', ['ransomware']],
      ['Silent Quarry', ['SQ'], 'espionage', ['infra-critique']],
      ['Hollow Reed', [], 'dominance', []],
      ['Amber Gecko', ['Gecko Team'], 'espionage', ['espionnage']],
      ['Ashen Wren', [], 'organizational-gain', ['à-revoir']],
    ];
    const intrusionSets = isDefs.map(([n, aliases, motivation, labs]) => add('Intrusion-Set', n, {
      aliases, primary_motivation: motivation, resource_level: pick(['team', 'organization', 'government']),
      first_seen: date(2019, 2023), last_seen: date(2025, 2026), goals: [],
      labels: labs.map((l) => L[l]), createdBy: anyAuthor(),
      markings: [pick([M['TLP:GREEN'], M['TLP:AMBER'], M['TLP:AMBER'], M['TLP:RED']])],
      description: 'Mode opératoire fictif utilisé pour le mock OpenDashboard.',
    }));

    const tags = [
      add('Threat-Actor-Group', 'Quarry Collective', { threat_actor_types: ['crime-syndicate'], aliases: [], createdBy: A['CERT-Lumen'] }),
      add('Threat-Actor-Group', 'Ninefold', { threat_actor_types: ['nation-state'], aliases: [], createdBy: A['Halcyon Threat Intel'] }),
    ];

    const campaigns = [
      ['Operation Low Tide', 'Tidal Fox'], ['Operation Paper Lantern', 'Pale Lantern'], ['Operation Cold Forge', 'Iron Sparrow'],
    ].map(([n]) => add('Campaign', n, { aliases: [], first_seen: date(2025, 2025), last_seen: date(2026, 2026), objective: null, createdBy: anyAuthor() }));

    // Relations
    const relationships = [];
    const relKey = new Set();
    function rel(type, from, to, extra = {}) {
      const f = typeof from === 'string' ? byName[from] : from;
      const t = typeof to === 'string' ? byName[to] : to;
      if (!f || !t) throw new Error(`Relation inconnue ${type} ${from} -> ${to}`);
      const k = `${f.id}|${type}|${t.id}`;
      if (relKey.has(k)) return null;
      relKey.add(k);
      const created = date(2025, 2026);
      const rr = {
        id: uuid(r), standard_id: `relationship--${uuid(r)}`, entity_type: type,
        parent_types: PARENTS['stix-core-relationship'], relationship_type: type,
        fromId: f.id, toId: t.id, confidence: 40 + Math.floor(r() * 60), created, created_at: created, updated_at: created,
        start_time: null, stop_time: null, description: null, createdBy: extra.createdBy || anyAuthor(),
        labels: [], markings: [M['TLP:GREEN']],
      };
      relationships.push(rr);
      return rr;
    }

    // --- Scénario QuartzLoader (déterministe) ---
    ['Crimson Heron', 'Tidal Fox', 'Copper Moth', 'Amber Gecko', 'Silent Quarry'].forEach((n) => rel('uses', n, 'QuartzLoader'));
    rel('drops', 'QuartzLoader', 'PetalRAT');
    rel('drops', 'QuartzLoader', 'CinderLock');
    rel('uses', 'QuartzLoader', 'Spearphishing Attachment');
    rel('uses', 'QuartzLoader', 'PowerShell');
    rel('uses', 'QuartzLoader', 'Obfuscated Files or Information');

    // Relations de fond (aucune n'implique QuartzLoader pour garder le scénario lisible)
    const otherMalwares = malwares.filter((m) => m.name !== 'QuartzLoader');
    intrusionSets.forEach((is) => {
      sample(otherMalwares, 1 + Math.floor(r() * 3)).forEach((m) => rel('uses', is, m));
      sample(tools, Math.floor(r() * 3)).forEach((t) => rel('uses', is, t));
      sample(attackPatterns, 2 + Math.floor(r() * 4)).forEach((ap) => rel('uses', is, ap));
      sample(sectors, 1 + Math.floor(r() * 3)).forEach((s) => rel('targets', is, s));
      sample(countries, 1 + Math.floor(r() * 3)).forEach((c) => rel('targets', is, c));
      if (r() < 0.35) rel('targets', is, pick(vulns));
    });
    otherMalwares.forEach((m) => sample(attackPatterns, 2 + Math.floor(r() * 3)).forEach((ap) => rel('uses', m, ap)));
    rel('attributed-to', 'Silent Quarry', 'Quarry Collective');
    rel('attributed-to', 'Hollow Reed', 'Quarry Collective');
    rel('attributed-to', 'Pale Lantern', 'Ninefold');
    rel('attributed-to', 'Operation Low Tide', 'Tidal Fox');
    rel('attributed-to', 'Operation Paper Lantern', 'Pale Lantern');
    rel('attributed-to', 'Operation Cold Forge', 'Iron Sparrow');
    rel('uses', 'Operation Cold Forge', 'CinderLock');

    // Rapports du scénario
    const ids = (...names) => names.map((n) => byName[n].id);
    // Comme OpenCTI : la date de création STIX d'un rapport est sa date de publication.
    const report = (name, objectNames, extra = {}) => { const published = extra.published || date(2025, 2026); return add('Report', name, {
      created: published, report_types: extra.report_types || ['threat-report'], published,
      objects: ids(...objectNames), createdBy: extra.createdBy || anyAuthor(), labels: (extra.labels || []).map((l) => L[l]),
      markings: [extra.marking ? M[extra.marking] : M['TLP:AMBER']],
      description: extra.description || null,
    }); };
    report("QuartzLoader : nouvelle chaîne d'infection via fichiers ISO", ['Crimson Heron', 'Glass Viper', 'Spearphishing Attachment', 'France'],
      { labels: ['loader', 'phishing'], createdBy: A['CERT-Lumen'], published: '2026-03-12T09:00:00.000Z' });
    report('Analyse technique de QuartzLoader v3', ['QuartzLoader', 'Tidal Fox', 'PetalRAT', 'Obfuscated Files or Information'],
      { labels: ['loader'], createdBy: A['Halcyon Threat Intel'], published: '2026-05-02T09:00:00.000Z', report_types: ['malware-analysis'] });
    report('Campagne de phishing ciblant le secteur énergétique', ['QuartzLoader', 'Copper Moth', 'Night Orchid', 'Énergie', 'France', 'MistDrop'],
      { labels: ['phishing', 'infra-critique'], createdBy: A['CERT-Lumen'], published: '2026-06-18T09:00:00.000Z' });
    report('Bilan trimestriel ransomware T2 2026', ['CinderLock', 'QuartzLoader', 'Iron Sparrow', 'Velvet Kraken', 'Data Encrypted for Impact'],
      { labels: ['ransomware'], createdBy: A['SOC interne (mock)'], published: '2026-07-05T09:00:00.000Z', marking: 'TLP:RED' });
    report('Activité cyber en Asie-Pacifique', ['Amber Gecko', 'Japon', 'Inde', 'Lanternfly'],
      { labels: ['espionnage'], createdBy: A['Halcyon Threat Intel'], published: '2026-02-20T09:00:00.000Z' });

    // Rapports de fond (sans QuartzLoader ni dans le nom ni dans le contenu)
    const subjects = [
      ['Ransomware', ['ransomware']], ['Espionnage', ['espionnage']], ['Hameçonnage', ['phishing']],
      ['Vol de données bancaires', ['financier']], ['Infrastructures critiques', ['infra-critique']],
    ];
    // Silent Quarry reste volontairement absent de tout rapport (angle mort du scénario).
    const fillerIS = intrusionSets.filter((is) => is.name !== 'Silent Quarry');
    const pool = [...fillerIS, ...otherMalwares, ...tools, ...attackPatterns, ...sectors, ...countries, ...vulns, ...campaigns];
    for (let i = 0; i < 38; i++) {
      const [subject, labs] = pick(subjects);
      const target = pick([...sectors, ...countries]);
      const anchor = pick(fillerIS);
      const objs = new Set([anchor.name, target.name, ...sample(pool, 2 + Math.floor(r() * 5)).map((e) => e.name)]);
      report(`${subject} : activité de ${anchor.name} (${target.name})`, [...objs], {
        labels: r() < 0.2 ? [...labs, 'à-revoir'] : labs,
        report_types: [pick(['threat-report', 'threat-report', 'malware-analysis', 'internal-report'])],
        published: date(2025, 2026),
        marking: pick(['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER', 'TLP:RED']),
      });
    }

    add('Grouping', 'Pistes en cours — loaders', {
      context: 'suspicious-activity', objects: ids('QuartzLoader', 'MistDrop', 'Hollow Reed', 'Ashen Wren'), createdBy: A['SOC interne (mock)'],
    });

    // Extension géographique (générateur séparé : le scénario ci-dessus reste identique).
    // Les pays OpenCTI portent leurs codes ISO dans x_opencti_aliases : c'est ce que la carte utilise.
    const ISO = {
      'France': ['FRA', 'FR'], 'Allemagne': ['DEU', 'DE'], 'Ukraine': ['UKR', 'UA'], 'Japon': ['JPN', 'JP'],
      'Brésil': ['BRA', 'BR'], 'États-Unis': ['USA', 'US'], 'Inde': ['IND', 'IN'], 'Canada': ['CAN', 'CA'],
    };
    countries.forEach((c) => { c.x_opencti_aliases = ISO[c.name]; });
    const r2 = rng(424242);
    const pick2 = (arr) => arr[Math.floor(r2() * arr.length)];
    const moreCountries = [
      ['Royaume-Uni', 'GBR', 'GB'], ['Pologne', 'POL', 'PL'], ['Italie', 'ITA', 'IT'], ['Espagne', 'ESP', 'ES'],
      ['Corée du Sud', 'KOR', 'KR'], ['Australie', 'AUS', 'AU'], ['Arabie saoudite', 'SAU', 'SA'], ['Mexique', 'MEX', 'MX'],
      ['Afrique du Sud', 'ZAF', 'ZA'], ['Norvège', 'NOR', 'NO'], ['Taïwan', 'TWN', 'TW'], ['Égypte', 'EGY', 'EG'],
    ].map(([n, a3, a2]) => add('Country', n, { x_opencti_aliases: [a3, a2], markings: [M['TLP:CLEAR']], confidence: 100 }));
    const allCountries = [...countries, ...moreCountries];
    intrusionSets.forEach((is) => {
      const n = 1 + Math.floor(r2() * 4);
      for (let i = 0; i < n; i++) rel('targets', is, pick2(allCountries));
    });
    campaigns.forEach((c) => { rel('targets', c, pick2(allCountries)); rel('targets', c, pick2(sectors)); });
    // Favoris (bookmarks OpenCTI) de l'utilisateur fictif
    const bookmarks = ['QuartzLoader', 'Crimson Heron', 'Tidal Fox', 'CinderLock', 'Silent Quarry'].map((n) => byName[n].id);

    // Contenu principal (onglet « Contenu » d'OpenCTI, champ content) : HTML, comme l'éditeur de
    // l'interface. Généré à partir des objets du conteneur, plus quelques phrases distinctives.
    const escH = (s) => String(s).replace(/[&<>]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[ch]));
    const byIdLocal = new Map(entities.map((e) => [e.id, e]));
    const EXTRA = {
      'Bilan trimestriel ransomware T2 2026': 'Hausse de la double extorsion et du chiffrement intermittent sur les hyperviseurs.',
      'Campagne de phishing ciblant le secteur énergétique': 'Pièces jointes ISO piégées envoyées aux opérateurs de réseaux électriques ; le loader récupère ensuite une charge chiffrée.',
      "QuartzLoader : nouvelle chaîne d'infection via fichiers ISO": 'Les fichiers ISO contournent le marquage Mark-of-the-Web ; persistance par tâche planifiée.',
      'Analyse technique de QuartzLoader v3': 'Déchiffrement de la configuration par XOR roulant ; communication C2 sur HTTPS avec certificat auto-signé.',
    };
    entities.filter((e) => e.entity_type === 'Report' || e.entity_type === 'Grouping').forEach((e) => {
      const names = (e.objects || []).map((id) => byIdLocal.get(id)).filter(Boolean).map((o) => o.name);
      e.content = `<h2>Synthèse</h2><p>${escH(e.description || `Note d’analyse : ${e.name}.`)}</p>`
        + (EXTRA[e.name] ? `<p>${escH(EXTRA[e.name])}</p>` : '')
        + `<h2>Entités observées</h2><ul>${names.map((n) => `<li>${escH(n)}</li>`).join('')}</ul>`;
    });

    // Phases de kill chain (MITRE ATT&CK), puis catalogue de tous les types d'objets (tirages séparés).
    const rk = rng(7070);
    const killChainPhases = PHASES.map((phase_name, i) => ({
      id: uuid(rk), standard_id: `kill-chain-phase--${uuid(rk)}`, entity_type: 'Kill-Chain-Phase', kill_chain_name: 'mitre-attack', phase_name, x_opencti_order: i + 1,
    }));
    const phase = Object.fromEntries(killChainPhases.map((k) => [k.phase_name, k.id]));
    const before = new Set([...entities, ...relationships].map((x) => x.id));
    buildCatalog({ M, entities, relationships, byName, labels, authors, phase });
    const catalogIds = new Set([...entities, ...relationships].map((x) => x.id).filter((id) => !before.has(id)));

    // Workflows de statut (OpenCTI : Paramètres → Personnalisation → <type> → Workflow).
    // Modèles par défaut d'OpenCTI ; un statut = un modèle placé à un rang dans le workflow d'un type.
    const statusTemplates = [
      { id: 'a1f2c3d4-0001-4000-8000-00000000st01', name: 'NEW', color: '#ff9800' },
      { id: 'a1f2c3d4-0002-4000-8000-00000000st02', name: 'IN_PROGRESS', color: '#5c7bf5' },
      { id: 'a1f2c3d4-0003-4000-8000-00000000st03', name: 'PENDING', color: '#b0b0b0' },
      { id: 'a1f2c3d4-0004-4000-8000-00000000st04', name: 'TO_BE_QUALIFIED', color: '#d3a62c' },
      { id: 'a1f2c3d4-0005-4000-8000-00000000st05', name: 'ANALYZED', color: '#4caf50' },
      { id: 'a1f2c3d4-0006-4000-8000-00000000st06', name: 'CLOSED', color: '#607d8b' },
    ];
    const T = Object.fromEntries(statusTemplates.map((t) => [t.name, t.id]));
    const WORKFLOWS = {
      Report: ['NEW', 'IN_PROGRESS', 'ANALYZED', 'CLOSED'],
      'Intrusion-Set': ['NEW', 'TO_BE_QUALIFIED', 'ANALYZED'],
      Malware: ['NEW', 'IN_PROGRESS', 'ANALYZED'],
    };
    const statuses = [];
    Object.entries(WORKFLOWS).forEach(([type, names], ti) => names.forEach((n, order) => statuses.push({
      id: `b2e3f4a5-${String(ti).padStart(4, '0')}-4000-8000-${String(order).padStart(12, '0')}`, template_id: T[n], type, order: order + 1,
    })));
    // Tirage séparé pour ne pas déplacer le reste du jeu de données ; 1 entité sur 8 reste sans statut
    // (créée avant la mise en place du workflow).
    const rst = rng(5150);
    entities.forEach((e) => {
      const wf = statuses.filter((x) => x.type === e.entity_type);
      if (!wf.length || rst() < 0.125) return;
      e.status = wf[Math.floor(rst() * wf.length)].id;
    });

    // Observables, ajoutés en dernier avec leur propre tirage : le reste du jeu ne bouge pas.
    const ro = rng(6767);
    const oid = () => uuid(ro);
    const odate = () => new Date(Date.UTC(2025, 0, 1) + ro() * 600 * 86400e3).toISOString();
    function obs(entity_type, attrs, extra = {}) {
      const d = odate();
      const e = {
        id: oid(), standard_id: `${entity_type.toLowerCase()}--${oid()}`, entity_type, parent_types: PARENTS[entity_type],
        created_at: d, updated_at: d, createdBy: extra.createdBy || null, labels: extra.labels || [], markings: [M['TLP:GREEN']],
        x_opencti_score: 20 + Math.floor(ro() * 80), x_opencti_description: null, ...attrs,
      };
      entities.push(e);
      if (attrs.name) byName[attrs.name] = e; else byName[attrs.value] = e;
      return e;
    }
    function orel(type, f, t) {
      const d = odate();
      relationships.push({
        id: oid(), standard_id: `relationship--${oid()}`, entity_type: type, parent_types: PARENTS['stix-core-relationship'], relationship_type: type,
        fromId: f.id, toId: t.id, confidence: 50 + Math.floor(ro() * 50), created: d, created_at: d, updated_at: d,
        start_time: null, stop_time: null, description: null, createdBy: null, labels: [], markings: [M['TLP:GREEN']],
      });
    }
    const sw = [
      ['Apache Log4j', 'Apache', '2.14.1', 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*', ['CVE-2021-44228']],
      ['Apache Log4j', 'Apache', '2.15.0', 'cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*', ['CVE-2021-44228']],
      ['NetScaler ADC', 'Citrix', '13.1', 'cpe:2.3:a:citrix:netscaler_application_delivery_controller:13.1:*:*:*:*:*:*:*', ['CVE-2023-4966']],
      ['MOVEit Transfer', 'Progress', '2023.0.1', 'cpe:2.3:a:progress:moveit_transfer:2023.0.1:*:*:*:*:*:*:*', ['CVE-2023-34362']],
      ['PAN-OS', 'Palo Alto Networks', '11.1.0', 'cpe:2.3:o:paloaltonetworks:pan-os:11.1.0:*:*:*:*:*:*:*', ['CVE-2024-3400']],
      ['VMware vCenter Server', 'VMware', '8.0', 'cpe:2.3:a:vmware:vcenter_server:8.0:*:*:*:*:*:*:*', ['CVE-2021-44228', 'CVE-2023-34362']],
      ['OpenSSL', 'OpenSSL', '3.0.7', 'cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*', []],
    ].map(([name, vendor, version, cpe, cves]) => {
      const e = obs('Software', { name, vendor, version, cpe });
      cves.forEach((c) => orel('has', e, byName[c]));
      return e;
    });
    ['185.220.101.42', '45.137.21.9', '91.92.240.17'].forEach((v) => orel('related-to', obs('IPv4-Addr', { value: v }), byName['Crimson Heron']));
    ['quartz-cdn.net', 'update-petal.com'].forEach((v) => orel('related-to', obs('Domain-Name', { value: v }), byName.QuartzLoader));
    void sw;

    // Libellés préfixés (« apt: », « secteur: ») et marquages PAP : générateur séparé, données ci-dessus inchangées.
    const rp = rng(6868);
    const addLabel = (value, color) => { const l = { id: uuid(rp), standard_id: `label--${uuid(rp)}`, entity_type: 'Label', value, color }; labels.push(l); return l; };
    const pref = [['apt:crimson-heron', '#b91c1c'], ['apt:copper-moth', '#b91c1c'], ['apt:hollow-reed', '#b91c1c'], ['secteur:énergie', '#1d4ed8'], ['secteur:finance', '#1d4ed8'], ['secteur:santé', '#1d4ed8']].map(([v, c]) => addLabel(v, c));
    [['PAP:CLEAR', '#ffffff', 1], ['PAP:GREEN', '#2e7d32', 2], ['PAP:AMBER', '#d84315', 3], ['PAP:RED', '#c62828', 4]].forEach(([definition, color, order]) => markings.push({
      id: uuid(rp), standard_id: `marking-definition--${uuid(rp)}`, entity_type: 'Marking-Definition', definition_type: 'PAP', definition, x_opencti_color: color, x_opencti_order: order,
    }));
    // Comme un import STIX : un conteneur cite aussi les relations entre les entités qu'il contient.
    entities.filter((e) => Array.isArray(e.objects)).forEach((c) => {
      const inside = new Set(c.objects);
      const rels = relationships.filter((rl) => inside.has(rl.fromId) && inside.has(rl.toId)).map((rl) => rl.id);
      c.objects = [...c.objects, ...rels];
    });
    const PAP = markings.filter((m) => m.definition_type === 'PAP');
    const reports = entities.filter((e) => e.entity_type === 'Report');
    reports.forEach((rep, i) => {
      // Le libellé apt: suit le mode opératoire cité dans le nom du rapport, quand il y en a un
      const apt = pref.slice(0, 3).find((l) => rep.name.toLowerCase().includes(l.value.slice(4).replace('-', ' ')));
      if (apt) rep.labels = [...rep.labels, apt.id];
      if (rp() < 0.4) rep.labels = [...rep.labels, pref[3 + Math.floor(rp() * 3)].id];
      if (i % 3 === 0) rep.markings = [...rep.markings, PAP[Math.floor(rp() * 4)].id];
    });

    // Objets du scénario (et observables d'origine) : chaque attribut vide de leur type est renseigné,
    // chaque relation reçoit une période et une description. Tirage séparé : les valeurs existantes restent.
    const rc = rng(7272);
    const completeOld = makeCompleter(rc, { authors, phase });
    entities.filter((e) => !catalogIds.has(e.id)).forEach(completeOld);
    const byIdAll = new Map([...entities, ...relationships].map((x) => [x.id, x]));
    relationships.forEach((rl) => completeRelation(rl, rc, byIdAll, authors));

    // Vocabulaires (listes ouvertes OpenCTI) : valeurs par défaut d'OpenCTI 6.7.7 + valeurs utilisées dans le jeu.
    const VOCAB = Object.fromEntries(Object.entries(OV).map(([k, v]) => [k, v.slice()]));
    const usages = {};
    entities.forEach((e) => Object.keys(VOCAB_OF).forEach((field) => {
      const cat = vocabOf(field, e.entity_type);
      if (!cat || e[field] == null) return;
      [].concat(e[field]).forEach((v) => {
        if (!VOCAB[cat].includes(v)) VOCAB[cat].push(v);
        usages[`${cat}|${v}`] = (usages[`${cat}|${v}`] || 0) + 1;
      });
    }));
    const rv = rng(7373);
    const vocabularies = [];
    Object.entries(VOCAB).forEach(([category, names]) => names.forEach((name, order) => vocabularies.push({
      id: uuid(rv), standard_id: `vocabulary--${uuid(rv)}`, category, name, description: null,
      usages: usages[`${category}|${name}`] || 0, aliases: [], builtIn: true, order,
    })));

    return { entities, relationships, labels, markings, vocabularies, bookmarks, statusTemplates, statuses, killChainPhases, parents: PARENTS };
  }

  OD.mockData = { build, representative: representativeOf, parentsOf, vocabOf, TYPES: ALL_TYPES };
})(typeof window !== 'undefined' ? window : globalThis);
