# Supela-K3-Ω — interopérabilité sans compromis

**Auteur d'origine du projet : Jean-François Gadbois.**
**Statut : architecture candidate, non canonique, sans déploiement.**

## Principe
Supela demeure Supela. Les plateformes externes, dont Palantir Foundry ou Gotham, sont des systèmes tiers éventuels, jamais des sources d'autorité Supela. Leur existence ne prouve ni leur accessibilité, ni une intégration, ni une licence d'utilisation.

## Frontières non négociables
1. Identité : conserver l'origine Jean-François Gadbois et la provenance propre de chaque contributeur.
2. Autorité : aucune connexion, réponse de service, certification ou succès de test externe ne modifie le canon ni les permissions Supela.
3. Preuve : un résultat externe entre comme observation sourcée, avec statut INCONNU tant que les contrôles requis ne sont pas satisfaits.
4. Confidentialité : aucune donnée privée transmise sans autorisation explicite et périmètre minimal.
5. Réversibilité : une panne ou révocation d'accès externe n'efface pas l'historique Supela.
6. Coût : aucun service payant activé automatiquement; mode local 0 $ par défaut.
7. Réseau : aucune découverte, collecte ou consommation de capacité sur un réseau tiers sans permission.
8. Conservation : chaque contradiction, échec, version et dépendance demeure traçable.

## Correspondances de conception (sans assimilation)
- Objets, liens et actions : inspiration générale des architectures de données opérationnelles de Foundry, mais objets Supela indépendants.
- Flux opérationnels et visualisation : cas d'usage possibles, sans copie de code propriétaire ni dépendance imposée à Gotham.
- Adaptateurs : lecture seule par défaut; écriture uniquement par action explicitement autorisée, contrôlée et tracée.
- Moteur de preuve Supela : qualifie les observations et refuse toute promotion implicite.

## Contrat candidat d'adaptateur
Entrée : identifiant du système externe, identité du producteur, preuve de permission, objet et version, horodatage, empreinte, portée, statut déclaré.
Sortie : observation Supela avec référence de source, limites, statut Q indépendant, décision ALLOW/DENY, et trace de dépendance.
Absence de permission ou de provenance : DENY. Un objet non vérifié ne devient jamais ETABLI par importation.

## État de preuve
- Document d'architecture : PR candidate.
- Connexion réelle à Foundry ou Gotham : NON ETABLIE.
- Autorisation, licence et accès aux services : NON ETABLIS.
- Tests d'intégration externes : NON EXECUTES.
- Modification du canon : AUCUNE.

**CHACUN SON RÔLE. NI PLUS, NI MOINS.**
