# 04 — Traitement des risques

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

## 1. Principes (6.1.3)

- Options : modifier (réduire), conserver (accepter), éviter, partager.
- Pour chaque risque, le plan indique l'option, les mesures de
  l'Annexe A, l'action, le responsable et le risque résiduel estimé.
- Le risque résiduel est une estimation avant réalisation complète des
  actions. Il ne doit pas être lu comme un niveau mesuré.
- La comparaison avec la SoA (6.1.3 d) figure dans
  `05_declaration_applicabilite.md`.

## 2. Plan de traitement

### R01 — Écriture directe ou réécriture de `main` (niveau 8)

- Option : modifier.
- Mesures : A.5.15, A.8.4, A.8.32.
- Action : activer sur `main` une protection contre le force-push et
  la suppression ; décider ensuite si les PR et la CI deviennent
  obligatoires. Ajouter `CODEOWNERS` à CTO et OZ
  (PR CTO #9 et OZ #22 ouvertes).
- Responsable : Jean Gadbois (réglage GitHub).
- Résiduel estimé : 4 (faible).
- État : non réalisé ; réglage non vérifié.

### R02 — Perte des dépôts sans copie hors site (niveau 8)

- Option : modifier.
- Mesures : A.8.13.
- Action : AIMS #6 est fusionnée ; fusionner les PR de vague 2 de
  CTO (#9) et OZ (#22) quand leur CI est verte ;
  décider d'une copie hors site, chiffrée, chez un autre fournisseur ;
  régler la branche par défaut de K3W ou y placer le workflow.
- Responsable : Jean Gadbois.
- Résiduel estimé : 4 (faible) avec copie hors site ; 6 sans elle.
- État : partiel (6 dépôts sur 8 ont `backup.yml` sur `main`).

### R03 — Indisponibilité du propriétaire unique (niveau 6)

- Option : modifier et conserver.
- Mesures : A.5.29, A.5.30.
- Action : documenter où sont les accès de secours (codes de
  récupération MFA, copie hors site) sans les écrire dans un dépôt.
- Responsable : Jean Gadbois.
- Résiduel estimé : 4 (faible).
- État : non réalisé.

### R04 — Erreur non détectée faute de séparation (niveau 6)

- Option : modifier.
- Mesures : A.5.3, A.5.35, A.8.32.
- Action : garder la CI obligatoire avant fusion ; planifier une revue
  indépendante externe.
- Responsable : Jean Gadbois.
- Résiduel estimé : 4 (faible) ; la limite d'une seule personne reste.
- État : CI présente ; revue indépendante non réalisée.

### R05 — Chaîne d'approvisionnement (niveau 6)

- Option : modifier.
- Mesures : A.5.21, A.8.8, A.8.19.
- Action : examiner les PR Dependabot selon les règles du
  propriétaire ; lire les journaux pip-audit même quand l'étape ne
  bloque pas.
- Responsable : Jean Gadbois.
- Résiduel estimé : 3 (faible).
- État : épinglage en place ; suivi non enregistré.

### R06 — Fuite de secret (niveau 6)

- Option : modifier.
- Mesures : A.5.17, A.8.12.
- Action : activer l'analyse des secrets et la protection contre le
  push ; étendre la détection de secrets aux dépôts sans gitleaks.
- Responsable : Jean Gadbois (réglages) ; changement de CI par PR.
- Résiduel estimé : 3 (faible).
- État : non vérifié.

### R07 — ECDSA P-256 en Python pur (niveau 6)

- Option : modifier.
- Mesures : A.8.24.
- Action : AIMS #6 est fusionnée ; fusionner la PR #9 de CTO quand
  sa CI est verte ; vérifier le repli du nonce RFC 6979 d'AIMS vers
  le code en quarantaine.
- Responsable : Jean Gadbois.
- Résiduel estimé : 2 (faible).
- État : en cours.

### R08 — Exposition par GitHub Pages (niveau 4)

- Option : conserver, avec contrôle existant.
- Mesures : A.8.3, A.8.9.
- Action : garder l'exclusion de `quarantine` dans SG ; vérifier
  après chaque changement de Pages.
- Responsable : Jean Gadbois.
- Résiduel estimé : 4 (faible).
- État : contrôle SG prouvé par le job `site`.

### R09 — Compromission du compte GitHub (niveau 8)

- Option : modifier.
- Mesures : A.5.16, A.5.17, A.8.5.
- Action : vérifier que la MFA est active, revoir les jetons et clés
  SSH, conserver les codes de récupération hors ligne.
- Responsable : Jean Gadbois.
- Résiduel estimé : 4 (faible).
- État : non vérifié.

### R10 — Vulnérabilité connue non corrigée (niveau 6)

- Option : modifier.
- Mesures : A.8.8, A.6.8.
- Action : activer le signalement privé et les alertes Dependabot ;
  ajouter CodeQL à UT et K3O si pertinent ; suivre les alertes.
- Responsable : Jean Gadbois.
- Résiduel estimé : 3 (faible).
- État : partiel.

### R11 — Absence de surveillance (niveau 6)

- Option : modifier.
- Mesures : A.8.15, A.8.16.
- Action : consigner une revue mensuelle des exécutions planifiées,
  des alertes et des artefacts de sauvegarde.
- Responsable : Jean Gadbois.
- Résiduel estimé : 3 (faible).
- État : non réalisé.

### R12 — Serveur HTTP d'OZ (niveau 6)

- Option : modifier.
- Mesures : A.8.5, A.8.20.
- Action : exiger un jeton pour tout déploiement exposé ; documenter
  la terminaison TLS du proxy.
- Responsable : Jean Gadbois.
- Résiduel estimé : 3 (faible).
- État : partiel (jeton facultatif).

### R13 — Affirmation de conformité non fondée (niveau 4)

- Option : modifier.
- Mesures : A.5.31, A.5.36.
- Action : maintenir les avertissements ; relire toute publication.
- Responsable : Jean Gadbois.
- Résiduel estimé : 2 (faible).
- État : avertissements présents.

## 3. Acceptation des risques résiduels

**À réaliser par le propriétaire (Jean Gadbois).** Non signé.

- R01 : résiduel estimé 4 ; décision : ____________
- R02 : résiduel estimé 4 ou 6 ; décision : ____________
- R03 : résiduel estimé 4 ; décision : ____________
- R04 : résiduel estimé 4 ; décision : ____________
- R05 : résiduel estimé 3 ; décision : ____________
- R06 : résiduel estimé 3 ; décision : ____________
- R07 : résiduel estimé 2 ; décision : ____________
- R08 : résiduel estimé 4 ; décision : ____________
- R09 : résiduel estimé 4 ; décision : ____________
- R10 : résiduel estimé 3 ; décision : ____________
- R11 : résiduel estimé 3 ; décision : ____________
- R12 : résiduel estimé 3 ; décision : ____________
- R13 : résiduel estimé 2 ; décision : ____________

- Date : ____________
- Signature : ____________
