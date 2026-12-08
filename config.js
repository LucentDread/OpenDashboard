/*
 * Réglages par défaut du déploiement OpenDashboard.
 *
 * Ces valeurs s’appliquent tant que l’utilisateur n’a rien enregistré dans
 * Réglages (ses choix, gardés dans son navigateur, restent prioritaires).
 *
 *   mode : 'mock' (données fictives intégrées) ou 'live' (instance OpenCTI)
 *   url  : adresse de la plateforme OpenCTI, sans /graphql.
 *          Vide = même serveur que la page (reverse proxy devant OpenCTI ou tools/serve.js).
 *   strategy : 'regardingOf' (filtre natif) ou 'relationships' (parcours des relations)
 *   pageSize, maxItems : taille des pages GraphQL et garde-fou par étape.
 *
 * Le jeton API n’a rien à faire ici : chaque utilisateur colle le sien.
 */
window.OD_CONFIG = {
  mode: 'mock',
  url: '',
};
