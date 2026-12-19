# 06 — Objectifs de sécurité et mesure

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

## 1. Objectifs (6.2)

Les objectifs ci-dessous sont des propositions. Ils doivent être
approuvés par le propriétaire. Aucun n'est déclaré atteint.

- ID : O1
  - Objectif : Protéger `main` contre la réécriture
  - Mesure : Dépôts avec protection de `main` contre force-push et suppression
  - Cible proposée : 8 sur 8
  - État au 2026-12-13 : 0 sur 8 (`protected: false`) ; rulesets non lus

- ID : O2
  - Objectif : Disposer d'une sauvegarde restaurable
  - Mesure : Dépôts avec `backup.yml` et essai de restauration sur `main`
  - Cible proposée : 8 sur 8
  - État au 2026-12-13 : 6 sur 8

- ID : O3
  - Objectif : Disposer d'une copie hors site
  - Mesure : Copie hors site, chez un autre fournisseur
  - Cible proposée : 8 sur 8
  - État au 2026-12-13 : 0 sur 8

- ID : O4
  - Objectif : Supprimer la cryptographie ECDSA maison
  - Mesure : Dépôts où `main` contient encore une ECDSA P-256 en Python pur
  - Cible proposée : 0
  - État au 2026-12-13 : 1 (CTO) ; AIMS corrigé par la PR #6

- ID : O5
  - Objectif : Identifier un propriétaire du code
  - Mesure : Dépôts avec `.github/CODEOWNERS` sur `main`
  - Cible proposée : 8 sur 8
  - État au 2026-12-13 : 6 sur 8

- ID : O6
  - Objectif : Garder la CI verte avant fusion
  - Mesure : PR fusionnées avec CI verte au commit de tête
  - Cible proposée : 100 %
  - État au 2026-12-13 : Non mesuré sur une période

- ID : O7
  - Objectif : Aucune revendication de certification
  - Mesure : Documents du périmètre qui revendiquent une certification
  - Cible proposée : 0
  - État au 2026-12-13 : Non mesuré de façon exhaustive

- ID : O8
  - Objectif : Fermer les non-conformités
  - Mesure : Non-conformités ouvertes du registre 08
  - Cible proposée : Décroissant
  - État au 2026-12-13 : 10 ouvertes (voir 08)

- ID : O9
  - Objectif : Réaliser l'audit interne et la revue de direction
  - Mesure : Réalisations datées et signées
  - Cible proposée : 1 par an
  - État au 2026-12-13 : 0

## 2. Planification

Pour chaque objectif, le propriétaire doit fixer : ce qui sera fait,
les ressources, le responsable, l'échéance et la méthode
d'évaluation. Ces éléments sont **à réaliser par le propriétaire
(Jean Gadbois)**.

## 3. Surveillance, mesure, analyse et évaluation (9.1)

- Ce qui doit être surveillé : résultats de CI sur `main`, exécutions
  planifiées, essais de restauration, alertes de dépendances et de
  secrets, PR ouvertes, état de la protection de branche.
- Méthode : lecture des exécutions GitHub Actions et de l'API des
  dépôts ; consignation datée.
- Fréquence proposée : mensuelle.
- Qui mesure : Jean Gadbois. Un agent logiciel peut préparer le relevé,
  mais ne doit pas le valider à sa place.
- Conservation : les relevés doivent être conservés dans le dépôt
  choisi par le propriétaire.

## 4. Modèle de relevé mensuel

**À réaliser par le propriétaire (Jean Gadbois).** Non signé.

- Période : ____________
- CI sur `main` des 8 dépôts : ____________
- Essais de restauration réussis : ____________
- Alertes ouvertes : ____________
- Protection de `main` : ____________
- Écarts constatés : ____________
- Date et signature : ____________
