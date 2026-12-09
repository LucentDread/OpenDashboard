/*
 * OpenDashboard — requêtes d'exemple et tableaux de bord par défaut.
 * Les noms (QuartzLoader, CinderLock…) correspondent au jeu de données du mock.
 */
(function (root) {
  'use strict';
  const OD = (root.OD = root.OD || {});

  const entityNamed = (name) => ({
    type: 'Stix-Domain-Object',
    where: { any: [{ field: 'name', op: 'eq', value: name }, { field: 'alias', op: 'eq', value: name }] },
  });

  const examples = [
    {
      id: 'moa-quartzloader',
      title: 'MOA liés à QuartzLoader et présents dans des rapports qui en parlent',
      description: "MOA contenus dans un rapport dont le nom contient « QuartzLoader » ou qui contient l'entité QuartzLoader, et eux-mêmes reliés à QuartzLoader.",
      query: {
        type: 'Intrusion-Set',
        where: {
          all: [
            {
              containedIn: {
                type: 'Report',
                where: {
                  any: [
                    { field: 'name', op: 'contains', value: 'QuartzLoader' },
                    { contains: entityNamed('QuartzLoader') },
                  ],
                },
              },
            },
            { relatedTo: entityNamed('QuartzLoader') },
          ],
        },
      },
    },
    {
      id: 'reports-energy-2026',
      title: 'Rapports 2026 contenant un MOA qui cible le secteur Énergie',
      description: 'Rapports publiés depuis le 1er janvier 2026 qui contiennent au moins un MOA ayant une relation « targets » vers le secteur Énergie.',
      query: {
        type: 'Report',
        where: {
          all: [
            { field: 'published', op: 'gte', value: '2026-01-01T00:00:00.000Z' },
            {
              contains: {
                type: 'Intrusion-Set',
                where: { relatedTo: { type: 'Sector', where: { field: 'name', op: 'eq', value: 'Énergie' } }, relationship: ['targets'], direction: 'out' },
              },
            },
          ],
        },
      },
    },
    {
      id: 'malware-ransomware-moa',
      title: 'Malwares utilisés par les MOA étiquetés ransomware',
      description: 'Malwares ciblés par une relation « uses » depuis un MOA portant le libellé ransomware (MOA → malware).',
      query: {
        type: 'Malware',
        where: { relatedTo: { type: 'Intrusion-Set', where: { label: ['ransomware'] } }, relationship: ['uses'], direction: 'in' },
      },
    },
    {
      id: 'ttp-tlp-red',
      title: 'Techniques des MOA cités dans des rapports TLP:RED',
      description: 'Attack patterns utilisés par des MOA qui apparaissent dans au moins un rapport marqué TLP:RED.',
      query: {
        type: 'Attack-Pattern',
        where: {
          relatedTo: { type: 'Intrusion-Set', where: { containedIn: { type: 'Report', where: { marking: ['TLP:RED'] } } } },
          relationship: ['uses'],
          direction: 'in',
        },
      },
    },
    {
      id: 'reports-espionnage',
      title: "Rapports contenant un MOA d'espionnage",
      description: 'Rapports qui contiennent un MOA dont la motivation principale est « espionage ».',
      query: {
        type: 'Report',
        where: { contains: { type: 'Intrusion-Set', where: { field: 'primary_motivation', op: 'eq', value: 'espionage' } } },
      },
    },
    {
      id: 'moa-not-in-reports',
      title: 'MOA utilisant QuartzLoader absents de tout rapport',
      description: "Angles morts : MOA reliés à QuartzLoader qui n'apparaissent dans aucun rapport.",
      query: {
        type: 'Intrusion-Set',
        where: {
          all: [
            { relatedTo: entityNamed('QuartzLoader'), relationship: ['uses'], direction: 'out' },
            { containedIn: { type: 'Report' }, negate: true },
          ],
        },
      },
    },
    {
      id: 'rel-moa-malwares',
      title: 'Relations « uses » des MOA vers des malwares, observées depuis 2026',
      description: 'Les relations elles-mêmes (page Relations d’OpenCTI) : type, source, cible et début d’observation.',
      query: {
        type: 'stix-core-relationship',
        where: {
          all: [
            { relationshipType: ['uses'] },
            { from: { type: 'Intrusion-Set' } },
            { to: { type: 'Malware' } },
            { field: 'start_time', op: 'gte', value: '2026-01-01T00:00:00.000Z' },
          ],
        },
      },
    },
    {
      id: 'rel-quartzloader-rapports',
      title: 'Relations autour de QuartzLoader citées dans des rapports',
      description: 'Relations dont QuartzLoader est la source ou la cible, et qu’au moins un rapport cite.',
      query: {
        type: 'stix-core-relationship',
        where: {
          all: [
            { fromOrTo: entityNamed('QuartzLoader') },
            { containedIn: { type: 'Report' } },
          ],
        },
      },
    },
    {
      id: 'vuln-kev-critiques',
      title: 'Vulnérabilités du catalogue CISA KEV avec un score CVSS ≥ 9',
      description: 'Filtres sur les attributs propres aux vulnérabilités (booléen et nombre décimal).',
      query: {
        type: 'Vulnerability',
        where: {
          all: [
            { field: 'x_opencti_cisa_kev', op: 'eq', value: 'true' },
            { field: 'x_opencti_cvss_base_score', op: 'gte', value: 9 },
          ],
        },
      },
    },
  ];

  const byId = Object.fromEntries(examples.map((e) => [e.id, e]));

  // Tableaux de bord par défaut. Modèle d'un widget :
  //   { id, type, title, layout: { w: 1..12 colonnes, h: lignes de 72 px },
  //     dataSelection: [{ label, query }], params: { … selon le type } }
  const W = (id, type, title, w, h, dataSelection = [], params = {}) => ({ id, type, title, layout: { w, h }, dataSelection, params });
  const sel = (query, label = '') => ({ label, query });
  const Q = byId;
  const reports = (where) => ({ type: 'Report', ...(where ? { where } : {}) });
  const IS = { type: 'Intrusion-Set' };
  const isTargeting = { attribute: 'related', related: { relationship: ['targets'], direction: 'out', targetType: 'Country' } };

  const defaultDashboards = {
    version: 3,
    activeId: 'd-quartz',
    items: [
      {
        id: 'd-quartz',
        title: 'Suivi QuartzLoader',
        description: 'Requêtes en profondeur autour du loader QuartzLoader.',
        time: { field: 'auto', op: 'all' },
        widgets: [
          W('w1', 'number', 'MOA confirmés (rapports + relations)', 3, 3, [sel(Q['moa-quartzloader'].query)]),
          W('w2', 'number', 'MOA sans rapport', 3, 3, [sel(Q['moa-not-in-reports'].query)]),
          W('w3', 'number', 'Rapports Énergie 2026', 3, 3, [sel(Q['reports-energy-2026'].query)], { dateField: 'published' }),
          W('w9', 'attribute', 'Fiche QuartzLoader', 3, 3, [sel({ type: 'Malware', where: { field: 'name', op: 'eq', value: 'QuartzLoader' } })], { attributes: ['aliases', 'malware_types', 'created'] }),
          W('w4', 'list', 'MOA liés à QuartzLoader et cités dans les rapports', 12, 4, [sel(Q['moa-quartzloader'].query)]),
          W('w5', 'vertical-bar', "Rapports d'espionnage par mois de publication", 6, 4, [sel(Q['reports-espionnage'].query, 'Rapports')], { dateField: 'published', interval: 'month' }),
          W('w6', 'horizontal-bar', 'Malwares des MOA ransomware, par libellé', 6, 4, [sel(Q['malware-ransomware-moa'].query, 'Malwares')], { attribute: 'label' }),
          W('w7', 'list', 'Techniques des MOA cités en TLP:RED', 6, 4, [sel(Q['ttp-tlp-red'].query)]),
          W('w8', 'donut', 'Rapports 2026 « Énergie » par auteur', 6, 4, [sel(Q['reports-energy-2026'].query)], { attribute: 'author' }),
        ],
      },
      {
        id: 'd-panorama',
        title: 'Panorama de la menace',
        description: 'Un exemple de chaque type de widget proposé par OpenCTI.',
        time: { field: 'auto', op: 'all' },
        widgets: [
          W('p1', 'text', 'À propos', 4, 3, [], { text: '## Panorama de la menace\n\nCe tableau montre **chaque type de widget** d’OpenCTI, alimenté par des requêtes en profondeur.\n\n- passez en *mode mise en page* pour déplacer ou redimensionner\n- cliquez une entité pour ouvrir sa page dans OpenCTI (sa fiche en mode mock)' }),
          W('p2', 'number', 'Modes opératoires', 2, 3, [sel(IS)]),
          W('p3', 'number', 'Rapports', 2, 3, [sel(reports())], { dateField: 'published' }),
          W('p4', 'bookmark', 'Mes favoris', 4, 3, [sel({ type: 'Stix-Domain-Object' })]),
          W('p5', 'map', 'Pays ciblés par les modes opératoires', 8, 6, [sel(IS, 'MOA')], isTargeting),
          W('p6', 'distribution-list', 'Pays les plus ciblés', 4, 6, [sel(IS, 'MOA')], isTargeting),
          W('p7', 'vertical-bar', 'Rapports publiés par mois et par thème', 8, 5, [
            sel(reports({ label: ['ransomware'] }), 'Ransomware'),
            sel(reports({ label: ['espionnage'] }), 'Espionnage'),
            sel(reports({ label: ['phishing'] }), 'Hameçonnage'),
          ], { dateField: 'published', interval: 'quarter', stacked: true, legend: true }),
          W('p8', 'donut', 'MOA par motivation', 4, 5, [sel(IS)], { attribute: 'motivation' }),
          W('p9', 'line', 'Rapports TLP:RED et TLP:AMBER', 6, 4, [
            sel(reports({ marking: ['TLP:RED'] }), 'TLP:RED'),
            sel(reports({ marking: ['TLP:AMBER'] }), 'TLP:AMBER'),
          ], { dateField: 'published', interval: 'quarter', legend: true }),
          W('p10', 'area', 'Rapports par auteur', 6, 4, [
            sel(reports({ author: ['CERT-Lumen'] }), 'CERT-Lumen'),
            sel(reports({ author: ['Halcyon Threat Intel'] }), 'Halcyon'),
          ], { dateField: 'published', interval: 'quarter', stacked: true, legend: true }),
          W('p11', 'heatmap', 'Activité par libellé (rapports)', 12, 4, [
            sel(reports({ label: ['ransomware'] }), 'ransomware'),
            sel(reports({ label: ['espionnage'] }), 'espionnage'),
            sel(reports({ label: ['phishing'] }), 'phishing'),
            sel(reports({ label: ['financier'] }), 'financier'),
            sel(reports({ label: ['infra-critique'] }), 'infra-critique'),
          ], { dateField: 'published', interval: 'month' }),
          W('p12', 'horizontal-bar', 'Secteurs ciblés : espionnage vs gain financier', 6, 5, [
            sel({ type: 'Intrusion-Set', where: { field: 'primary_motivation', op: 'eq', value: 'espionage' } }, 'Espionnage'),
            sel({ type: 'Intrusion-Set', where: { field: 'primary_motivation', op: 'eq', value: 'financial-gain' } }, 'Gain financier'),
          ], { attribute: 'related', related: { relationship: ['targets'], direction: 'out', targetType: 'Sector' } }),
          W('p13', 'radar', 'Techniques utilisées par les MOA', 6, 5, [sel(IS)],
            { attribute: 'related', related: { relationship: ['uses'], direction: 'out', targetType: 'Attack-Pattern' } }),
          W('p14', 'polar-area', 'Malwares par type', 4, 5, [sel({ type: 'Malware' })], { attribute: 'malware_types' }),
          W('p15', 'tree', 'Rapports par libellé', 4, 5, [sel(reports())], { attribute: 'label', distributed: true }),
          W('p16', 'wordcloud', 'Techniques des malwares', 4, 5, [sel({ type: 'Malware' })],
            { attribute: 'related', related: { relationship: ['uses'], direction: 'out', targetType: 'Attack-Pattern' } }),
          W('p17', 'timeline', 'Chronologie des rapports TLP:RED', 6, 5, [sel(reports({ marking: ['TLP:RED'] }))], { dateField: 'published' }),
          W('p18', 'list', 'Derniers rapports', 6, 5, [sel(reports())], { dateField: 'published' }),
        ],
      },
    ],
  };

  OD.examples = examples;
  OD.defaultDashboards = defaultDashboards;
})(typeof window !== 'undefined' ? window : globalThis);
