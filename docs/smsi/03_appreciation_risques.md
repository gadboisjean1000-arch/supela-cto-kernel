# 03 — Appréciation des risques de sécurité

> **Avertissement.** Ce document fait partie d'un dossier de système de
> management de la sécurité de l'information (SMSI) rédigé **en convergence
> vers ISO/IEC 27001:2022**, avec ITSG-33 et NIST SP 800-53 comme
> correspondances. **Ce n'est ni une certification, ni une déclaration de
> conformité, ni un audit.** Aucun organisme accrédité n'a évalué Supela.
> Aucune approbation humaine n'est inscrite dans ce dossier.

- Propriétaire et seul responsable : Jean Gadbois
  (compte GitHub `gadboisjean1000-arch`).
- État des preuves : branches `main` lues le 2026-12-13 par le connecteur
  GitHub (lecture seule).
- Version du dossier : 0.1 (projet, non approuvé).

## 1. Méthode (6.1.2)

- **Identification.** Les risques sont tirés des menaces réellement
  observées dans les dépôts : analyse d'écart du 2026-12-09
  (`rapport.md`) et relecture des branches `main` du 2026-12-13.
- **Propriétaire du risque.** Chaque risque a un propriétaire :
  Jean Gadbois.
- **Vraisemblance (V)** : 1 rare, 2 peu probable, 3 probable,
  4 très probable.
- **Impact (I)** : 1 mineur, 2 modéré, 3 majeur, 4 critique. L'impact
  porte sur la confidentialité, l'intégrité et la disponibilité du
  code, de l'historique et des preuves.
- **Niveau** = V × I : 1 à 4 faible, 5 à 8 moyen, 9 à 12 élevé,
  13 à 16 critique.
- **Seuil d'acceptation proposé** : un risque de niveau moyen ou plus
  doit être traité ou accepté explicitement par le propriétaire. Ce
  seuil est une proposition ; il n'est pas approuvé.
- **Limite.** Les cotations sont un jugement documenté, pas une mesure.
  Elles doivent être revues par le propriétaire.

Les propriétés visées : confidentialité (C), intégrité (I),
disponibilité (D).

## 2. Registre des risques

### R01 — Écriture directe ou réécriture de `main`

- Menace : modification non revue, force-push ou suppression de
  `main`, par erreur ou après compromission du compte.
- Constat : l'API indique `protected: false` sur `main` des 8 dépôts
  (2026-12-13). Les rulesets n'ont pas été lus. `CODEOWNERS` existe
  dans UT, EG, K3O, SG et K3W, mais n'est pas appliqué sans protection.
- Propriétés : I, D. V = 2, I = 4. **Niveau 8 (moyen).**
- Mesures : A.5.15, A.8.4, A.8.32.

### R02 — Perte des dépôts sans copie hors site

- Menace : perte du compte, du fournisseur ou suppression ; les
  artefacts de sauvegarde sont chez le même fournisseur.
- Constat : `backup.yml` (bundle, SHA-256, essai de restauration,
  artefact 90 jours) est sur `main` de UT, EG, K3O, SG et K3W.
  AIMS : sur `main` depuis la fusion de la PR #6 (`9cb6e54f`). CTO
  et OZ : absent de `main` ; leurs PR de vague 2 sont ouvertes
  (CTO #9, OZ #22).
  Pour K3W, la branche par défaut est `supela-k3-gouvernance` :
  l'exécution planifiée depuis `main` n'est pas acquise.
- Propriétés : D, I. V = 2, I = 4. **Niveau 8 (moyen).**
- Mesures : A.8.13, A.5.29, A.5.30.

### R03 — Indisponibilité du propriétaire unique

- Menace : la seule personne qui détient les accès et les décisions
  devient indisponible.
- Constat : un seul propriétaire humain ; aucune procédure de
  succession ou d'accès de secours documentée.
- Propriétés : D. V = 2, I = 3. **Niveau 6 (moyen).**
- Mesures : A.5.2, A.5.3, A.5.29.

### R04 — Erreur non détectée faute de séparation des tâches

- Menace : la même personne écrit, vérifie et fusionne ; une erreur
  ou une affirmation excessive passe.
- Constat : organisation à une personne ; aucune revue indépendante
  réalisée.
- Propriétés : I. V = 3, I = 2. **Niveau 6 (moyen).**
- Mesures : A.5.3, A.5.35, A.8.32.

### R05 — Compromission de la chaîne d'approvisionnement

- Menace : action GitHub, dépendance ou binaire CI compromis.
- Constat : les actions des workflows lus sont épinglées par SHA.
  Les binaires OPA, cosign (OZ, K3O), Trivy (K3O) et gitleaks (K3W)
  sont vérifiés par SHA-256. Des PR Dependabot sont ouvertes (K3O, OZ,
  EG, AIMS, CTO). Certains audits pip-audit sont en
  `continue-on-error` (OZ, SG, AIMS).
- Propriétés : I, C. V = 2, I = 3. **Niveau 6 (moyen).**
- Mesures : A.5.21, A.8.8, A.8.19.

### R06 — Fuite de secret

- Menace : jeton, clé privée ou mot de passe commité ou journalisé.
- Constat : gitleaks en CI dans K3W seulement. `KEY_MANAGEMENT.md`
  interdit de commiter un secret dans UT, EG, K3O, SG et K3W.
  L'activation de l'analyse des secrets GitHub n'est pas vérifiée.
- Propriétés : C. V = 2, I = 3. **Niveau 6 (moyen).**
- Mesures : A.5.17, A.8.12, A.8.24.

### R07 — Cryptographie ECDSA P-256 écrite en Python pur

- Menace : défaut d'implémentation ou canal auxiliaire dans une
  signature maison ; perte de confiance dans les preuves signées.
- Constat : depuis la fusion de la PR #6, le `supela_p256.py`
  d'AIMS sur `main` signe via la bibliothèque `cryptography` ;
  l'ancien code est conservé dans `quarantine/supela_p256.py`. En
  revanche, si `cryptography` ne reproduit pas le vecteur
  RFC 6979, le calcul du nonce `k` reprend une fonction de ce
  fichier en quarantaine (`KEY_MANAGEMENT.md` d'AIMS). CTO contient
  encore `supela_kernel/ecdsa_p256.py` sur `main`. La PR CTO #9
  déplace l'ancien code vers
  `quarantine/ecdsa_p256_stdlib.py` et passe à `cryptography` ; elle
  n'est pas fusionnée.
- Propriétés : I. V = 2, I = 3. **Niveau 6 (moyen).**
- Mesures : A.8.24.

### R08 — Exposition par GitHub Pages

- Menace : publication de fichiers non prévus, dont `quarantine/`.
- Constat : SG et OZ publient sur Pages. SG exclut `quarantine` par
  `_config.yml`, et le job `site` vérifie l'absence dans la sortie.
  OZ publie l'encyclopédie par `pages-encyclopedie.yml`.
- Propriétés : C, I. V = 2, I = 2. **Niveau 4 (faible).**
- Mesures : A.8.3, A.8.9.

### R09 — Compromission du compte GitHub

- Menace : vol d'identifiants ou de jeton du compte unique.
- Constat : MFA, jetons et clés SSH du compte ne sont pas lisibles
  depuis les dépôts.
- Propriétés : C, I, D. V = 2, I = 4. **Niveau 8 (moyen).**
- Mesures : A.5.16, A.5.17, A.8.2, A.8.5.

### R10 — Vulnérabilité connue non corrigée

- Menace : dépendance ou code vulnérable non traité.
- Constat : CodeQL présent dans EG, AIMS, SG, CTO, OZ et K3W ; absent
  de UT et K3O (K3O fait un scan Trivy de configuration). Le
  signalement privé est décrit dans les `SECURITY.md` ; son
  activation n'est pas vérifiée.
- Propriétés : I, C. V = 3, I = 2. **Niveau 6 (moyen).**
- Mesures : A.8.8, A.6.8.

### R11 — Absence de surveillance et de revue des journaux

- Menace : un événement anormal n'est pas détecté.
- Constat : des workflows planifiés rejouent des tests chaque semaine,
  mais aucune revue périodique des journaux n'est enregistrée.
- Propriétés : I. V = 3, I = 2. **Niveau 6 (moyen).**
- Mesures : A.8.15, A.8.16.

### R12 — Serveur HTTP d'omega-zero-4d exposé sans authentification

- Menace : accès non autorisé si le serveur est exposé sans jeton.
- Constat : `SECURITY.md` d'OZ indique une écoute `127.0.0.1` par
  défaut, un jeton `SUPELA_BEARER_TOKEN` facultatif (désactivé s'il
  est vide), HTTP en clair dans le processus, et `0.0.0.0` fixé par
  le `Dockerfile` pour Cloud Run.
- Propriétés : C, I. V = 2, I = 3. **Niveau 6 (moyen).**
- Mesures : A.8.5, A.8.20.

### R13 — Affirmation de conformité non fondée

- Menace : un document ou une publication présente Supela comme
  certifié ou conforme.
- Constat : les `SECURITY.md` interdisent cette revendication. Des
  affirmations antérieures ont été mises en quarantaine (OZ, AIMS).
- Propriétés : I (intégrité des affirmations). V = 2, I = 2.
  **Niveau 4 (faible).**
- Mesures : A.5.31, A.5.36.

## 3. Synthèse

- Élevé (9 à 12) : aucun
- Moyen (5 à 8) : R01, R02, R03, R04, R05, R06, R07, R09, R10, R11, R12
- Faible (1 à 4) : R08, R13

## 4. Validation

La validation de la méthode, des cotations et du seuil est
**à réaliser par le propriétaire (Jean Gadbois)**. Non signé.

- Date : ____________
- Signature : ____________
