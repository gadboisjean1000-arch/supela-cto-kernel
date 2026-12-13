# 08 — Amélioration et non-conformités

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

## 1. Amélioration continue (10.1)

Le SMSI doit être amélioré en continu. Les écarts constatés doivent
être inscrits au registre ci-dessous, traités, puis vérifiés.

## 2. Non-conformité et action corrective (10.2)

Quand une non-conformité survient, le propriétaire doit :

1. réagir, la maîtriser et la corriger ;
2. en analyser la cause ;
3. décider si des non-conformités semblables existent ailleurs ;
4. mettre en œuvre l'action corrective ;
5. vérifier l'efficacité de l'action ;
6. modifier le SMSI si nécessaire.

Chaque étape doit laisser une trace datée. Aucune clôture ne doit être
inscrite sans vérification.

## 3. Registre des non-conformités et écarts

État au 2026-12-13. Toutes les lignes sont **ouvertes**. Aucune n'est
clôturée.

### NC-01 — `main` non protégée

- Constat : `protected: false` sur `main` des 8 dépôts.
- Exigence : 02 §1.3 ; A.8.4, A.8.32.
- Action : réglage GitHub par le propriétaire.
- Responsable : Jean Gadbois. État : ouverte.

### NC-02 — Sauvegarde absente de deux dépôts

- Constat : pas de `backup.yml` sur `main` de CTO et d'OZ. Leurs PR
  de vague 2 (CTO #9, OZ #22) sont ouvertes. AIMS l'a depuis la
  fusion de la PR #6.
- Exigence : A.8.13.
- Action : fusionner CTO #9 et OZ #22 quand leur CI est verte.
- Responsable : Jean Gadbois. État : ouverte.

### NC-03 — Aucune copie hors site

- Constat : les artefacts de sauvegarde restent chez GitHub, 90 jours.
- Exigence : A.8.13.
- Action : décider et réaliser une copie hors site.
- Responsable : Jean Gadbois. État : ouverte.

### NC-04 — ECDSA P-256 en Python pur

- Constat : `supela_kernel/ecdsa_p256.py` (CTO) sur `main`. AIMS
  signe désormais via `cryptography` ; un repli du calcul du nonce
  vers le code en quarantaine reste possible (voir R07).
- Exigence : A.8.24.
- Action : fusionner CTO #9 quand sa CI est verte.
- Responsable : Jean Gadbois. État : ouverte.

### NC-05 — `CODEOWNERS` absent de deux dépôts

- Constat : absent de CTO et d'OZ sur `main`.
- Exigence : A.8.4.
- Action : voir NC-02.
- Responsable : Jean Gadbois. État : ouverte.

### NC-06 — Branche par défaut de K3W différente de `main`

- Constat : la branche par défaut est `supela-k3-gouvernance`.
  GitHub n'exécute les workflows planifiés que depuis la branche par
  défaut. `BACKUP.md` de K3W le signale.
- Exigence : A.8.13, A.8.16.
- Action : décision du propriétaire sur la branche par défaut.
- Responsable : Jean Gadbois. État : ouverte.

### NC-07 — Audit interne non réalisé

- Constat : aucun audit interne.
- Exigence : clause 9.2 ; A.5.35.
- Action : désigner un auditeur indépendant et réaliser l'audit.
- Responsable : Jean Gadbois. État : ouverte.

### NC-08 — Revue de direction non réalisée

- Constat : aucune revue de direction.
- Exigence : clause 9.3.
- Action : tenir la revue avec le modèle 07.
- Responsable : Jean Gadbois. État : ouverte.

### NC-09 — Politique, risques et SoA non approuvés

- Constat : ce dossier est un projet non signé.
- Exigence : clauses 5.2, 6.1.2, 6.1.3.
- Action : approbation par le propriétaire.
- Responsable : Jean Gadbois. État : ouverte.

### NC-10 — Réglages de sécurité GitHub non vérifiés

- Constat : signalement privé, alertes Dependabot, analyse des
  secrets, protection contre le push et MFA non vérifiés.
- Exigence : A.5.17, A.6.8, A.8.8, A.8.12.
- Action : vérification et activation par le propriétaire.
- Responsable : Jean Gadbois. État : ouverte.

## 4. Modèle de fiche d'action corrective

**À réaliser par le propriétaire (Jean Gadbois).** Non signé.

- Référence : ____________
- Réaction et correction : ____________
- Cause : ____________
- Étendue (autres dépôts) : ____________
- Action corrective : ____________
- Vérification d'efficacité : ____________
- Date de clôture et signature : ____________
