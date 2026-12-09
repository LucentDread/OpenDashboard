/*
 * OpenDashboard — traduction d'une requête DSL en phrase française lisible.
 *
 *   OD.phrase.query(q, { html: true })
 *   → « les rapports publiés à partir du 1er janvier 2026 et qui contiennent des
 *       modes opératoires qui ciblent des secteurs dont le nom est « Énergie » ou « Transport » »
 *
 * Gère les articles et l'élision, l'accord en genre, les verbes des relations
 * (actif / passif selon le sens), la négation (« ne … pas de », « ni … ni »,
 * « aucun des ») et les dates en toutes lettres.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});
  const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);

  // ---------------------------------------------------------------------------
  // Noms des types : [singulier, pluriel, genre]
  // ---------------------------------------------------------------------------
  const NOUNS = {
    'Intrusion-Set': ['mode opératoire', 'modes opératoires', 'm'],
    'Threat-Actor-Group': ['acteur', 'acteurs', 'm'],
    'Threat-Actor-Individual': ['acteur individuel', 'acteurs individuels', 'm'],
    'Campaign': ['campagne', 'campagnes', 'f'],
    'Malware': ['malware', 'malwares', 'm'],
    'Tool': ['outil', 'outils', 'm'],
    'Attack-Pattern': ['technique', 'techniques', 'f'],
    'Vulnerability': ['vulnérabilité', 'vulnérabilités', 'f'],
    'Indicator': ['indicateur', 'indicateurs', 'm'],
    'Infrastructure': ['infrastructure', 'infrastructures', 'f'],
    'Incident': ['incident', 'incidents', 'm'],
    'Course-Of-Action': ['contre-mesure', 'contre-mesures', 'f'],
    'Channel': ['canal', 'canaux', 'm'],
    'Narrative': ['narratif', 'narratifs', 'm'],
    'Event': ['événement', 'événements', 'm'],
    'Report': ['rapport', 'rapports', 'm'],
    'Stix-Cyber-Observable': ['observable', 'observables', 'm'],
    'Stix-Core-Object': ['entité ou observable', 'entités ou observables', 'f'],
    'Software': ['logiciel', 'logiciels', 'm'],
    'IPv4-Addr': ['adresse IPv4', 'adresses IPv4', 'f'],
    'IPv6-Addr': ['adresse IPv6', 'adresses IPv6', 'f'],
    'Domain-Name': ['nom de domaine', 'noms de domaine', 'm'],
    'Hostname': ['nom d’hôte', 'noms d’hôte', 'm'],
    'Url': ['URL', 'URL', 'f'],
    'StixFile': ['fichier', 'fichiers', 'm'],
    'Email-Addr': ['adresse e-mail', 'adresses e-mail', 'f'],
    'Email-Message': ['e-mail', 'e-mails', 'm'],
    'Autonomous-System': ['système autonome', 'systèmes autonomes', 'm'],
    'Mac-Addr': ['adresse MAC', 'adresses MAC', 'f'],
    'Windows-Registry-Key': ['clé de registre', 'clés de registre', 'f'],
    'Artifact': ['artefact', 'artefacts', 'm'],
    'User-Account': ['compte utilisateur', 'comptes utilisateur', 'm'],
    'Cryptocurrency-Wallet': ['portefeuille de cryptomonnaie', 'portefeuilles de cryptomonnaie', 'm'],
    'X509-Certificate': ['certificat X.509', 'certificats X.509', 'm'],
    'Process': ['processus', 'processus', 'm'],
    'Network-Traffic': ['flux réseau', 'flux réseau', 'm'],
    'Mutex': ['mutex', 'mutex', 'm'],
    'User-Agent': ['user-agent', 'user-agents', 'm'],
    'Grouping': ['grouping', 'groupings', 'm'],
    'Note': ['note', 'notes', 'f'],
    'Case-Incident': ['cas', 'cas', 'm'],
    'Opinion': ['opinion', 'opinions', 'f'],
    'Observed-Data': ['donnée observée', 'données observées', 'f'],
    'Case-Rfi': ['demande d’information', 'demandes d’information', 'f'],
    'Case-Rft': ['demande de retrait', 'demandes de retrait', 'f'],
    'Feedback': ['commentaire', 'commentaires', 'm'],
    'Task': ['tâche', 'tâches', 'f'],
    'Language': ['langue', 'langues', 'f'],
    'Data-Component': ['composant de données', 'composants de données', 'm'],
    'Data-Source': ['source de données', 'sources de données', 'f'],
    'Malware-Analysis': ['analyse de code malveillant', 'analyses de code malveillant', 'f'],
    'System': ['système', 'systèmes', 'm'],
    'SecurityPlatform': ['plateforme de sécurité', 'plateformes de sécurité', 'f'],
    'Position': ['position', 'positions', 'f'],
    'Administrative-Area': ['zone', 'zones', 'f'],
    'Location': ['lieu', 'lieux', 'm'],
    'Bank-Account': ['compte bancaire', 'comptes bancaires', 'm'],
    'Credential': ['information d’identification', 'informations d’identification', 'f'],
    'Cryptographic-Key': ['clé cryptographique', 'clés cryptographiques', 'f'],
    'Directory': ['dossier', 'dossiers', 'm'],
    'Email-Mime-Part-Type': ['partie MIME', 'parties MIME', 'f'],
    'Media-Content': ['contenu média', 'contenus média', 'm'],
    'Payment-Card': ['carte de paiement', 'cartes de paiement', 'f'],
    'Persona': ['persona', 'personas', 'm'],
    'Phone-Number': ['numéro de téléphone', 'numéros de téléphone', 'm'],
    'Text': ['texte', 'textes', 'm'],
    'Tracking-Number': ['numéro de suivi', 'numéros de suivi', 'm'],
    'Windows-Registry-Value-Type': ['valeur de registre', 'valeurs de registre', 'f'],
    'Container': ['conteneur', 'conteneurs', 'm'],
    'Country': ['pays', 'pays', 'm'],
    'Region': ['région', 'régions', 'f'],
    'City': ['ville', 'villes', 'f'],
    'Sector': ['secteur', 'secteurs', 'm'],
    'Organization': ['organisation', 'organisations', 'f'],
    'Individual': ['individu', 'individus', 'm'],
    'Identity': ['identité', 'identités', 'f'],
    'Stix-Domain-Object': ['entité', 'entités', 'f'],
    'Stix-Core-Object': ['entité', 'entités', 'f'],
    'stix-core-relationship': ['relation', 'relations', 'f'],
  };
  function nounOf(type) {
    const t = asList(type)[0];
    const n = NOUNS[t] || [t, t, 'm'];
    return { sg: n[0], pl: n[1], g: n[2] };
  }
  /** Nom d'un type au singulier (n = 1) ou au pluriel. */
  const noun = (type, n = 2) => { const x = nounOf(type); return n === 1 ? x.sg : x.pl; };

  // ---------------------------------------------------------------------------
  // Outils de langue
  // ---------------------------------------------------------------------------
  const startsWithVowel = (w) => /^[aeiouyhàâäéèêëîïôöûüù]/i.test(w);
  /** {s} → s / es, {e} → '' / e, {es} → '' / es selon le genre. */
  const agree = (tpl, g) => tpl.replace(/\{s\}/g, g === 'f' ? 'es' : 's').replace(/\{es\}/g, g === 'f' ? 'es' : '').replace(/\{e\}/g, g === 'f' ? 'e' : '');
  /** Négation d'un groupe verbal : « utilisent » → « n’utilisent pas », « font partie de » → « ne font pas partie de ». */
  function negateVerb(vp) {
    const words = vp.split(' ');
    if (words[0] === 'se' && words.length > 1) return `ne se ${words[1]} pas${words.length > 2 ? ` ${words.slice(2).join(' ')}` : ''}`;
    const [first, ...rest] = words;
    return `${startsWithVowel(first) ? 'n’' : 'ne '}${first} pas${rest.length ? ` ${rest.join(' ')}` : ''}`;
  }

  function makeCtx(opts) {
    const html = !!opts.html;
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    return {
      html,
      b: (s) => (html ? `<b>${esc(s)}</b>` : s),
      t: (s) => (html ? esc(s) : s),
      q: (v) => `« ${html ? esc(v) : v} »`,
    };
  }

  /** « « a » », « « a » ou « b » », « « a », « b » ou « c » » */
  function joinValues(values, ctx, last = 'ou') {
    const v = values.map(ctx.q);
    if (v.length <= 1) return v[0] || '';
    return `${v.slice(0, -1).join(', ')} ${last} ${v[v.length - 1]}`;
  }
  /** « ni « a » ni « b » » */
  const neither = (values, ctx) => values.map((v) => `ni ${ctx.q(v)}`).join(' ');

  const MONTHS = ['janvier', 'février', 'mars', 'avril', 'mai', 'juin', 'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'];
  function longDate(v) {
    const d = new Date(v);
    if (Number.isNaN(d.getTime())) return String(v);
    const day = d.getUTCDate();
    return `${day === 1 ? '1er' : day} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  }

  // ---------------------------------------------------------------------------
  // Champs : [groupe nominal, genre] ; dates : participe accordé au sujet.
  // Mêmes termes que js/labels.js (libellés d'OpenCTI), mis en phrase.
  // ---------------------------------------------------------------------------
  const FIELDS = {
    name: ['le nom', 'm'], alias: ['un alias', 'm'], description: ['la description', 'f'], content: ['le contenu principal', 'm'],
    confidence: ['le niveau de confiance', 'm'], primary_motivation: ['la motivation première', 'f'],
    report_types: ['le type de rapport', 'm'], x_mitre_id: ['l’identifiant MITRE', 'm'], malware_types: ['le type de code malveillant', 'm'],
    resource_level: ['le niveau de ressource', 'm'], tool_types: ['le type d’outil', 'm'], threat_actor_types: ['le type d’acteur', 'm'],
    context: ['le contexte', 'm'], entity_type: ['le type d’entité', 'm'],
    value: ['la valeur', 'f'], x_opencti_score: ['le score', 'm'], vendor: ['l’éditeur', 'm'], version: ['la version', 'f'], cpe: ['le CPE', 'm'],
    created: ['la date de création originale', 'f'], published: ['la date de publication', 'f'], created_at: ['la date de création de la plate-forme', 'f'],
    modified: ['la date de modification originale', 'f'], updated_at: ['la date de modification', 'f'],
    first_seen: ['la première observation', 'f'], last_seen: ['la dernière observation', 'f'],
    start_time: ['le début d’observation', 'm'], stop_time: ['la fin d’observation', 'f'],
  };
  /** Groupe nominal d'un champ : connu ci-dessus, sinon son libellé OpenCTI entre guillemets. */
  const fieldNoun = (key, ctx) => {
    if (FIELDS[key]) return FIELDS[key];
    const l = OD.LABELS ? OD.LABELS.label(key) : key;
    return [`le champ ${ctx.q(l)}`, 'm'];
  };
  const fieldKind = (key) => (OD.fields && OD.fields.kind ? OD.fields.kind(key, ['Stix-Core-Object', 'stix-core-relationship']) : null);
  const DATE_PARTICIPLES = {
    created: 'créé{s}', published: 'publié{s}', created_at: 'créé{s} dans la plate-forme', modified: 'modifié{s}', updated_at: 'modifié{s} dans la plate-forme',
    first_seen: 'observé{s} pour la première fois', last_seen: 'observé{s} pour la dernière fois',
  };
  const DATE_KEYS = new Set(Object.keys(DATE_PARTICIPLES));
  const DATE_OPS = { eq: 'le', gt: 'après le', gte: 'à partir du', lt: 'avant le', lte: 'jusqu’au', not_eq: 'ailleurs que le' };
  const NUM_OPS = { gt: 'supérieur{e} à', gte: 'supérieur{e} ou égal{e} à', lt: 'inférieur{e} à', lte: 'inférieur{e} ou égal{e} à' };

  function fieldClause(c, subjectG, ctx) {
    const [label, fg] = fieldNoun(c.field, ctx);
    const op = c.op || 'eq';
    const kind = fieldKind(c.field);
    let values = asList(c.value).filter((v) => v !== '' && v !== null);
    // Booléens : Oui / Non comme dans OpenCTI
    if (kind === 'boolean') values = values.map((v) => (String(v) === 'true' ? 'Oui' : String(v) === 'false' ? 'Non' : v));
    if (op === 'nil') return `dont ${label} n’est pas renseigné${fg === 'f' ? 'e' : ''}`;
    if (op === 'not_nil') return `dont ${label} est renseigné${fg === 'f' ? 'e' : ''}`;

    if (DATE_KEYS.has(c.field) && DATE_OPS[op]) {
      const dates = values.map((v) => ctx.t(longDate(v)));
      const part = agree(DATE_PARTICIPLES[c.field], subjectG);
      // « à partir du 1er janvier » / « avant le 3 mars »
      return `${part} ${DATE_OPS[op]} ${dates.join(' ou ')}`;
    }
    // Autres dates (échéance, début d'observation…) : « dont la date … est à partir du … »
    if (kind === 'date' && DATE_OPS[op]) return `dont ${label} est ${DATE_OPS[op]} ${values.map((v) => ctx.t(longDate(v))).join(' ou ')}`;
    if (NUM_OPS[op]) return `dont ${label} est ${agree(NUM_OPS[op], fg)} ${values.map(ctx.t).join(' ou ')}`;

    const one = values.length <= 1;
    const all = c.mode === 'and' ? 'et' : 'ou';
    // Champs longs : recherche plein texte (contains y est traité comme search par le moteur).
    const TEXTUAL = c.field === 'description' || c.field === 'content';
    if (op === 'search' || (TEXTUAL && (op === 'contains' || op === 'not_contains'))) {
      const neg = op === 'not_contains' || !!c.negate;
      return `dont ${label} ${neg ? 'ne contient pas' : 'contient'} le texte ${neg && !one ? values.map(ctx.q).join(' ni ') : joinValues(values, ctx, all)}`;
    }
    switch (op) {
      case 'eq': return `dont ${label} ${!one && c.mode === 'and' ? 'comprend' : 'est'} ${joinValues(values, ctx, all)}`;
      case 'not_eq': return one ? `dont ${label} n’est pas ${joinValues(values, ctx)}` : `dont ${label} n’est ${neither(values, ctx)}`;
      case 'contains': return `dont ${label} contient ${joinValues(values, ctx, all)}`;
      case 'not_contains': return one ? `dont ${label} ne contient pas ${joinValues(values, ctx)}` : `dont ${label} ne contient ${neither(values, ctx)}`;
      case 'starts_with': return `dont ${label} commence par ${joinValues(values, ctx, all)}`;
      case 'not_starts_with': return `dont ${label} ne commence pas par ${joinValues(values, ctx)}`;
      case 'ends_with': return `dont ${label} se termine par ${joinValues(values, ctx, all)}`;
      case 'not_ends_with': return `dont ${label} ne se termine pas par ${joinValues(values, ctx)}`;
      default: return `dont ${label} ${op} ${joinValues(values, ctx)}`;
    }
  }

  // ---------------------------------------------------------------------------
  // Relations : [forme active (sujet = source), forme passive (sujet = cible)]
  // {s} s'accorde avec le sujet. null = pas de tournure naturelle → formulation générique.
  // ---------------------------------------------------------------------------
  const RELATIONS = {
    'uses': ['utilisent', 'sont utilisé{s} par'],
    'targets': ['ciblent', 'sont ciblé{s} par'],
    'attributed-to': ['sont attribué{s} à', 'se voient attribuer'],
    'drops': ['déposent', 'sont déposé{s} par'],
    'delivers': ['livrent', 'sont livré{s} par'],
    'downloads': ['téléchargent', 'sont téléchargé{s} par'],
    'exploits': ['exploitent', 'sont exploité{s} par'],
    'indicates': ['signalent', 'sont signalé{s} par'],
    'located-at': ['sont localisé{s} dans', null],
    'part-of': ['font partie de', 'comprennent'],
    'authored-by': ['sont créé{s} par', 'ont créé'],
    'mitigates': ['atténuent', 'sont atténué{s} par'],
    'communicates-with': ['communiquent avec', 'communiquent avec'],
    'variant-of': ['sont des variantes de', 'ont pour variantes'],
    'derived-from': ['dérivent de', null],
    'originates-from': ['sont originaires de', null],
    'subtechnique-of': ['sont des sous-techniques de', 'ont pour sous-techniques'],
    'compromises': ['compromettent', 'sont compromis{es} par'],
    'hosts': ['hébergent', 'sont hébergé{s} par'],
    'owns': ['possèdent', 'sont possédé{s} par'],
    'controls': ['contrôlent', 'sont contrôlé{s} par'],
    'belongs-to': ['appartiennent à', 'possèdent'],
    'impersonates': ['usurpent l’identité de', null],
    'based-on': ['sont fondé{s} sur', 'servent de base à'],
    'consists-of': ['se composent de', 'composent'],
    'characterizes': ['caractérisent', 'sont caractérisé{s} par'],
    'analysis-of': ['analysent', 'sont analysé{s} par'],
    'static-analysis-of': ['analysent (statiquement)', 'sont analysé{s} statiquement par'],
    'dynamic-analysis-of': ['analysent (dynamiquement)', 'sont analysé{s} dynamiquement par'],
    'remediates': ['corrigent', 'sont corrigé{s} par'],
    'detects': ['détectent', 'sont détecté{s} par'],
    'cooperates-with': ['coopèrent avec', 'coopèrent avec'],
    'participates-in': ['participent à', 'impliquent'],
    'employed-by': ['sont employé{s} par', 'emploient'],
    'reports-to': ['rendent compte à', 'supervisent'],
    'supports': ['soutiennent', 'sont soutenu{s} par'],
    'amplifies': ['amplifient', 'sont amplifié{s} par'],
    'publishes': ['publient', 'sont publié{s} par'],
    'related-to': ['sont lié{s} à', 'sont lié{s} à'],
    'revoked-by': ['sont révoqué{s} par', 'révoquent'],
    'investigates': ['enquêtent sur', 'font l’objet d’enquêtes de'],
    'has': ['ont', 'appartiennent à'],
    'beacons-to': ['émettent des balises vers', 'reçoivent des balises de'],
    'exfiltrates-to': ['exfiltrent des données vers', 'reçoivent des données exfiltrées par'],
    'should-cover': ['devraient couvrir', 'devraient être couvert{s} par'],
    'obs_belongs-to': ['appartiennent à', 'possèdent'],
    'obs_resolves-to': ['se résolvent en', null],
    'resolves-to': ['se résolvent en', null],
  };
  const SYMMETRIC = new Set(['communicates-with', 'cooperates-with', 'related-to']);
  const PREPOSITIONS = new Set(['à', 'de', 'par', 'avec', 'sur', 'dans', 'pour', 'vers', 'en']);

  /**
   * Complément après un groupe verbal : « utilisent des X » / « n’utilisent pas de X »,
   * « font partie de X », « sont attribués à des X ».
   */
  function objectAfter(vp, objNoun, plainNoun, negative) {
    const de = startsWithVowel(plainNoun) ? `d’${objNoun}` : `de ${objNoun}`;
    const last = vp.split(' ').pop();
    if (last === 'de') return { vp: vp.slice(0, -3), obj: de };
    if (PREPOSITIONS.has(last) || ['variantes', 'sous-techniques'].includes(last)) return { vp, obj: `des ${objNoun}` };
    return { vp, obj: negative ? de : `des ${objNoun}` };
  }

  // ---------------------------------------------------------------------------
  // Conditions
  // ---------------------------------------------------------------------------
  const isGroup = (c) => c && (Array.isArray(c.all) || Array.isArray(c.any));

  function joinClauses(parts, mode) {
    if (parts.length <= 1) return parts[0] || '';
    const word = mode === 'and' ? 'et' : 'ou';
    return `${parts.slice(0, -1).join(', ')} ${word} ${parts[parts.length - 1]}`;
  }

  function groupClause(c, subject, ctx, parentMode, trailing) {
    const mode = c.all ? 'and' : 'or';
    const list = c.all || c.any;
    const kids = list.map((k, i) => {
      const txt = condClause(k, subject, ctx, mode, trailing && i === list.length - 1);
      // Un participe (« publiés à partir du … ») qui n'ouvre pas le groupe devient « qui sont publiés … »
      const participle = k && k.field && DATE_KEYS.has(k.field) && DATE_OPS[k.op || 'eq'];
      return participle && i > 0 && txt ? `qui sont ${txt}` : txt;
    }).filter(Boolean);
    const text = joinClauses(kids, mode);
    // Parenthèses seulement quand un groupe change de mode à l'intérieur d'un autre
    return parentMode && parentMode !== mode && kids.length > 1 ? `(${text})` : text;
  }

  /**
   * Sous-requête comme complément : « modes opératoires qui ciblent … » (sans article).
   * Si la phrase continue après elle (trailing = false), ses conditions sont mises
   * entre parenthèses pour qu'on sache à quoi se rattache la suite.
   */
  function subQuery(q, ctx, trailing = true) {
    const n = nounOf(q.type);
    let s = ctx.b(n.pl);
    if (q.search) s += ` contenant le mot-clé ${ctx.q(q.search)}`;
    const w = q.where ? condClause(q.where, n, ctx, null, true) : '';
    if (!w) return s;
    return trailing ? `${s} ${w}` : `${s} (${w})`;
  }

  function relationClause(c, subject, ctx, trailing) {
    const rels = asList(c.relationship);
    const dir = c.direction || 'both';
    const neg = !!c.negate;
    const objNoun = subQuery(c.relatedTo, ctx, trailing);
    const g = subject.g;

    if (rels.length === 1 && RELATIONS[rels[0]]) {
      const [act, pass] = RELATIONS[rels[0]];
      let tpl = null;
      if (dir === 'out' || SYMMETRIC.has(rels[0])) tpl = act;
      else if (dir === 'in') tpl = pass;
      if (tpl) {
        const vp0 = agree(tpl, g);
        const { vp, obj } = objectAfter(vp0, objNoun, nounOf(c.relatedTo.type).pl, neg);
        return `qui ${neg ? negateVerb(vp) : vp} ${obj}`;
      }
    }
    const relText = rels.length ? `par une relation ${rels.map(ctx.q).join(' ou ')} ` : '';
    if (dir === 'in' && rels.length) {
      return `qui ${neg ? 'ne sont pas' : 'sont'} la cible d’une relation ${rels.map(ctx.q).join(' ou ')} depuis des ${objNoun}`;
    }
    if (dir === 'out' && rels.length) {
      return `qui ${neg ? 'n’ont pas' : 'ont'} de relation ${rels.map(ctx.q).join(' ou ')} vers des ${objNoun}`;
    }
    const sens = rels.length && dir === 'both' ? '(dans un sens ou l’autre) ' : '';
    const lie = agree('lié{s}', g);
    return `qui ${neg ? `ne sont pas ${lie}` : `sont ${lie}`} ${relText}${sens}à des ${objNoun}`;
  }

  function condClause(c, subject, ctx, parentMode, trailing = true) {
    if (!c) return '';
    if (isGroup(c)) return groupClause(c, subject, ctx, parentMode, trailing);
    if (c.field) return fieldClause(c, subject.g, ctx);
    const neg = !!c.negate || c.op === 'not_eq';
    // Libellé / marquage / statut / auteur : motif sur le nom (commence par, contient, finit par)
    // et/ou critères (couleur, type de marquage, niveau, type d'auteur).
    const hasProps = c.props && Object.values(c.props).some((v) => (Array.isArray(v) ? v.length : v && v.value !== '' && v.value != null));
    if ((c.match && c.match !== 'eq') || hasProps) {
      const kind = ['label', 'marking', 'status', 'author'].find((k) => c[k] !== undefined);
      if (kind) {
        const v = asList(c[kind]).filter((x) => x !== '');
        const match = c.match || 'eq';
        const PART = { eq: 'nommé', starts_with: 'commençant par', contains: 'contenant', ends_with: 'se terminant par' }[match] || match;
        const VERB = { eq: ['est', 'n’est pas'], starts_with: ['commence par', 'ne commence pas par'], contains: ['contient', 'ne contient pas'], ends_with: ['finit par', 'ne finit pas par'] }[match] || [match, `pas ${match}`];
        const pr = c.props || {};
        const AUTHOR = { Organization: 'une organisation', Individual: 'un individu', System: 'un système' };
        const crit = [];
        if (asList(pr.type).length) crit.push(kind === 'author' ? null : `de type ${joinValues(asList(pr.type), ctx)}`);
        if (asList(pr.color).length) crit.push(`de couleur ${joinValues(asList(pr.color), ctx)}`);
        if (pr.level && pr.level.value !== '' && pr.level.value != null) crit.push(`de niveau ${{ gte: 'supérieur ou égal à', lte: 'inférieur ou égal à' }[pr.level.op] || 'égal à'} ${ctx.t(String(pr.level.value))}`);
        const critTxt = crit.filter(Boolean).join(' et ');
        if (kind === 'label' || kind === 'marking') {
          const n = kind === 'label' ? 'libellé' : 'marquage';
          const one = (x) => [x !== undefined ? `${PART} ${ctx.q(x)}` : '', critTxt].filter(Boolean).join(' ');
          if (neg) return `qui ne portent aucun ${n} ${[v.length ? `${PART} ${joinValues(v, ctx)}` : '', critTxt].filter(Boolean).join(' ')}`;
          if (c.mode === 'and' && v.length > 1) return `qui portent ${v.map((x) => `un ${n} ${one(x)}`).join(' et ')}`;
          return `qui portent un ${n} ${[v.length ? `${PART} ${joinValues(v, ctx)}` : '', critTxt].filter(Boolean).join(' ')}`;
        }
        const parts = [];
        if (v.length) parts.push(`${kind === 'status' ? 'le statut' : 'le nom de l’auteur'} ${VERB[neg ? 1 : 0]} ${joinValues(v, ctx, neg ? 'ni' : 'ou')}`);
        if (kind === 'author' && asList(pr.type).length) {
          const t = asList(pr.type).map((x) => AUTHOR[x] || ctx.q(x));
          parts.push(`l’auteur ${neg ? 'n’est pas' : 'est'} ${t.length > 1 ? `${t.slice(0, -1).join(', ')} ${neg ? 'ni' : 'ou'} ${t[t.length - 1]}` : t[0]}`);
        }
        if (kind === 'status' && critTxt) parts.push(`le statut ${neg ? 'n’est pas' : 'est'} ${critTxt}`);
        return `dont ${parts.join(' et dont ')}`;
      }
    }
    if (c.label !== undefined) {
      const v = asList(c.label);
      const what = v.length > 1 ? (c.mode === 'and' && !neg ? `tous les libellés ${joinValues(v, ctx, 'et')}` : `l’un des libellés ${joinValues(v, ctx)}`) : `le libellé ${joinValues(v, ctx)}`;
      return `qui ${neg ? 'ne portent pas' : 'portent'} ${what}`;
    }
    if (c.author !== undefined) {
      const v = asList(c.author);
      return neg ? `dont l’auteur n’est ${v.length > 1 ? neither(v, ctx) : `pas ${joinValues(v, ctx)}`}` : `dont l’auteur est ${joinValues(v, ctx)}`;
    }
    if (c.marking !== undefined) {
      const v = asList(c.marking);
      if (!neg && v.length > 1 && c.mode === 'and') return `qui portent tous les marquages ${joinValues(v, ctx, 'et')}`;
      return neg ? `dont le marquage n’est ${v.length > 1 ? neither(v, ctx) : `pas ${joinValues(v, ctx)}`}` : `dont le marquage est ${joinValues(v, ctx)}`;
    }
    if (c.status !== undefined) {
      const v = asList(c.status);
      return neg ? `dont le statut n’est ${v.length > 1 ? neither(v, ctx) : `pas ${joinValues(v, ctx)}`}` : `dont le statut est ${joinValues(v, ctx)}`;
    }
    if (c.relatedTo) return relationClause(c, subject, ctx, trailing);
    if (c.citesRelation) {
      const r = c.citesRelation;
      const rels = asList(r.relationship);
      const what = rels.length ? `une relation ${rels.map(ctx.q).join(' ou ')}` : 'une relation';
      const generic = (q) => !q || ['Stix-Core-Object', 'Stix-Domain-Object'].includes(asList(q.type)[0]) && !q.where && !q.search;
      const end = (q, prep) => (generic(q) ? '' : ` ${prep} ${subQuery(q, ctx, false)}`);
      return `qui ${c.negate ? 'ne citent aucune' : 'citent'} ${c.negate ? what.replace(/^une /, '') : what}${end(r.from, 'de')}${end(r.to, 'vers des')}`;
    }
    if (c.containedIn) {
      const cn = nounOf(c.containedIn.type);
      const aucun = cn.g === 'f' ? 'aucune' : 'aucun';
      if (c.negate && !c.containedIn.where && !c.containedIn.search) return `qui ne figurent dans ${aucun} ${ctx.b(cn.sg)}`;
      if (c.negate) return `qui ne figurent dans ${aucun} des ${subQuery(c.containedIn, ctx, trailing)}`;
      return `qui figurent dans des ${subQuery(c.containedIn, ctx, trailing)}`;
    }
    if (c.contains) {
      const sq = subQuery(c.contains, ctx, trailing);
      const plain = nounOf(c.contains.type).pl;
      return c.negate ? `qui ne contiennent pas ${startsWithVowel(plain) ? 'd’' : 'de '}${sq}` : `qui contiennent des ${sq}`;
    }
    if (c.ids) return `${c.negate ? 'hors' : 'parmi'} ${asList(c.ids).length} identifiant(s) désigné(s)`;
    // Relations
    if (c.relationshipType !== undefined) {
      const v = asList(c.relationshipType).filter(Boolean);
      if (!v.length) return '';
      return `${c.negate ? 'qui ne sont pas ' : ''}de type ${joinValues(v, ctx, c.negate ? 'ni' : 'ou')}`;
    }
    if (c.killChainPhase !== undefined) {
      const v = asList(c.killChainPhase);
      return c.negate ? `qui ne sont associé{s} à aucune des phases de kill chain ${joinValues(v, ctx)}`.replace('{s}', agree('{s}', subject.g)) : `associé${agree('{s}', subject.g)} à la phase de kill chain ${joinValues(v, ctx)}`;
    }
    for (const [end, pos, negv] of [['from', 'qui partent', 'qui ne partent pas'], ['to', 'qui pointent vers', 'qui ne pointent pas vers'], ['fromOrTo', 'qui impliquent', 'qui n’impliquent pas']]) {
      if (!c[end]) continue;
      const sq = subQuery(c[end], ctx, trailing);
      const plain = nounOf(c[end].type).pl;
      const de = startsWithVowel(plain) ? 'd’' : 'de ';
      if (end === 'from') return `${c.negate ? negv : pos} ${de}${sq}`;
      if (end === 'to') return `${c.negate ? negv : pos} des ${sq}`;
      return c.negate ? `${negv} ${de}${sq}` : `${pos} des ${sq}`;
    }
    return '';
  }

  /** Phrase complète : « les rapports publiés … ». */
  function query(q, opts = {}) {
    const ctx = makeCtx(opts);
    return `les ${subQuery(q, ctx)}`;
  }

  OD.phrase = { query, noun, nounOf, longDate, RELATIONS };
})(typeof window !== 'undefined' ? window : globalThis);
