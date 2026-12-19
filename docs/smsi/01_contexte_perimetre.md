# 01 — Contexte et périmètre du SMSI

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

## 1. Contexte de l'organisation (4.1)

### 1.1 Enjeux internes

- Organisation à une seule personne : Jean Gadbois conçoit, maintient
  et décide seul. La disponibilité et la continuité dépendent de lui.
- Huit dépôts de code, de documentation et de sites statiques, avec des
  historiques, des manifestes d'intégrité et des journaux.
- Des agents logiciels assistent le travail (préparation de branches,
  de PR et de documents). Ils ne sont pas des approbateurs humains.
- Règle du propriétaire : rien n'est supprimé ; ce qui est retiré de
  l'usage est déplacé en `quarantine/`.

### 1.2 Enjeux externes

- Hébergement chez un fournisseur unique, GitHub (dépôts, CI GitHub
  Actions, artefacts, GitHub Pages).
- Sept dépôts publics ; `supela-k3-workspace` est privé.
- Dépendances externes : actions GitHub, bibliothèques Python, Rust,
  binaires téléchargés en CI (OPA, cosign, Trivy, gitleaks).
- Cadres de référence visés comme objectif : ISO/IEC 27001:2022,
  ITSG-33, NIST SP 800-53. Exigences légales possibles (par exemple
  Loi 25 au Québec) : non évaluées dans ce dossier.

## 2. Parties intéressées (4.2)

- Partie : Jean Gadbois (propriétaire)
  - Attente retenue : Intégrité, traçabilité, vérité des affirmations
  - Preuve ou limite : Règles permanentes du propriétaire

- Partie : Utilisateurs et lecteurs des dépôts publics
  - Attente retenue : Code et documents exacts, sans fausse certification
  - Preuve ou limite : Avertissements dans `SECURITY.md`

- Partie : Signaleurs de vulnérabilités
  - Attente retenue : Canal privé, accusé sous 7 jours visé
  - Preuve ou limite : `SECURITY.md` des 8 dépôts ; activation du réglage
    non vérifiée

- Partie : GitHub (fournisseur)
  - Attente retenue : Respect des conditions d'utilisation
  - Preuve ou limite : Contrat non lu ici

- Partie : Organismes d'audit ou clients éventuels
  - Attente retenue : Preuves vérifiables
  - Preuve ou limite : Aucun audit réalisé

Aucune exigence légale ou contractuelle n'est déclarée satisfaite.

## 3. Périmètre (4.3)

### 3.1 Inclus

Le SMSI couvre les huit dépôts suivants, branche `main` :

- Code : UT
  - Dépôt : `utilise`
  - Visibilité : public
  - HEAD `main` lu : `c0f2910f`

- Code : EG
  - Dépôt : `supela-epistemic-graph`
  - Visibilité : public
  - HEAD `main` lu : `4b9f9ae7`

- Code : K3O
  - Dépôt : `Supela-K3-Omega`
  - Visibilité : public
  - HEAD `main` lu : `f186f7d3`

- Code : AIMS
  - Dépôt : `supela-aims-audit`
  - Visibilité : public
  - HEAD `main` lu : `9cb6e54f`

- Code : SG
  - Dépôt : `sevengate-store`
  - Visibilité : public
  - HEAD `main` lu : `f21af15c`

- Code : CTO
  - Dépôt : `supela-cto-kernel`
  - Visibilité : public
  - HEAD `main` lu : `1acadd05`

- Code : OZ
  - Dépôt : `omega-zero-4d`
  - Visibilité : public
  - HEAD `main` lu : `03da8b9a`

- Code : K3W
  - Dépôt : `supela-k3-workspace`
  - Visibilité : privé
  - HEAD `main` lu : `7d60a8db`

Il couvre aussi :

- l'hébergement GitHub de ces dépôts (branches, PR, réglages) ;
- la CI GitHub Actions de chaque dépôt et ses artefacts ;
- les sites GitHub Pages publiés par `sevengate-store` et
  `omega-zero-4d` ;
- les dossiers `quarantine/` conservés dans les dépôts ;
- le compte GitHub `gadboisjean1000-arch`, en tant que point d'accès
  unique.

### 3.2 Interfaces et dépendances

- GitHub : disponibilité, sauvegardes internes du fournisseur,
  réglages de sécurité (protection de branche, analyse des secrets,
  signalement privé). Ces réglages ne sont pas lisibles sans droits
  d'administration et ne sont pas prouvés ici.
- Services tiers cités par les dépôts (Zenodo, autorités RFC 3161,
  Sigstore) : utilisés pour l'archivage ou l'horodatage ; leur état
  n'est pas vérifié dans ce dossier.

### 3.3 Exclusions

- Les 12 forks du compte.
- Les branches autres que `main`, sauf mention (la branche par défaut
  de K3W est `supela-k3-gouvernance`, voir 08).
- Le poste de travail, le réseau domestique et les supports physiques
  du propriétaire : hors du périmètre documentaire des dépôts ; ils
  restent sous la responsabilité du propriétaire.
- Les déploiements externes éventuels (par exemple Cloud Run pour OZ) :
  leur configuration n'est pas dans les dépôts.

Une exclusion du périmètre documentaire ne supprime pas le risque.
Les mesures physiques sont marquées `Exclu (justification)` dans la
SoA pour cette raison, et le propriétaire doit décider s'il élargit le
périmètre.

## 4. Le SMSI (4.4)

Le SMSI est constitué de ce dossier, des politiques déjà présentes dans
les dépôts (`SECURITY.md`, `BACKUP.md`, `KEY_MANAGEMENT.md`,
`CODEOWNERS`, matrices `docs/conformite/`) et des contrôles
automatisés de la CI. Il est au stade de projet. Son fonctionnement
(audit interne, revue de direction, amélioration suivie) n'est pas
encore démontré.
