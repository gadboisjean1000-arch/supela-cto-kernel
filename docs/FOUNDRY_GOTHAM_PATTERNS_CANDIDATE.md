# Supela : inspiration architecturale Foundry / Gotham

**Auteur d'origine de Supela : Jean-François Gadbois.**
**Contribution de Copilot : adaptateur local candidat et tests.**

## Références publiques
- Foundry : https://<scrubbed-url-domain>/docs/foundry/action-types/permissions
- Gotham : https://<scrubbed-url-domain>/docs/gotham/security/overview
- Gotham OAuth : https://<scrubbed-url-domain>/docs/gotham/platform-security-third-party/writing-oauth2-clients

## Raccordement proposé, sans assimilation
1. Modèle d'objet typé et provenance, inspiré de la notion d'ontologie Foundry.
2. Décision de lecture explicite par principal, source, type et classification, inspirée des contrôles de sécurité Gotham.
3. Refus par défaut, conservation de l'identité des sources, aucune promotion d'autorité.
4. Calcul d'une empreinte locale, sans attestation d'authenticité ni signature.
5. Préserver les contrôles et les invariants Supela sans les remplacer par ceux d'un fournisseur.

## Frontière
Ce prototype n'utilise aucune API Foundry ou Gotham, ne se connecte à aucun compte Palantir et n'affirme aucune interopérabilité opérationnelle. Une connexion réelle exigerait un accès accordé, un client enregistré, des permissions adaptées et des tests. Aucun code propriétaire n'est repris.

**Statut : CANDIDAT / TESTS À EXÉCUTER. CHACUN SON RÔLE. NI PLUS, NI MOINS.**
