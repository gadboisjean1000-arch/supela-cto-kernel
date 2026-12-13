# Dossier SMSI Supela — ISO/IEC 27001:2022 (en convergence)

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

## 1. Objet

Ce dossier formalise l'information documentée d'un SMSI pour les huit
dépôts Supela de Jean Gadbois. Il rassemble le périmètre, la politique,
l'appréciation et le traitement des risques, la Déclaration
d'applicabilité (SoA) des 93 mesures de l'Annexe A, les objectifs et la
mesure, les modèles d'audit interne et de revue de direction, et le
registre des non-conformités.

## 2. Sommaire

- `README.md` : Index, objectif, statut
- `01_contexte_perimetre.md` : Contexte, parties, périmètre (4.1 à 4.4)
- `02_politique_securite.md` : Politique et rôles (5.2, 5.3)
- `03_appreciation_risques.md` : Méthode et registre (6.1.2)
- `04_traitement_risques.md` : Plan de traitement (6.1.3)
- `05_declaration_applicabilite.md` : SoA, 93 mesures (6.1.3 d)
- `06_objectifs_mesure.md` : Objectifs et mesure (6.2, 9.1)
- `07_audit_interne_revue_direction.md` : Modèles (9.2, 9.3)
- `08_amelioration_nonconformites.md` : Amélioration, registre (10)

## 3. Objectif

L'objectif est la **convergence vers ISO/IEC 27001:2022**. Cet objectif
ne doit pas être lu comme un acquis. Le dossier ne doit pas être cité
comme preuve de certification ou de conformité, à ISO/IEC 27001,
ITSG-33, NIST SP 800-53, FIPS ou tout autre référentiel.

## 4. Statut du dossier

- Rédaction : projet technique, version 0.1, non approuvé.
- Approbation de la politique : **à réaliser par le propriétaire
  (Jean Gadbois)**.
- Appréciation et acceptation des risques : **à réaliser par le
  propriétaire (Jean Gadbois)**.
- Audit interne (9.2) : **non réalisé**.
- Revue de direction (9.3) : **non réalisée**.
- Certification : **aucune**.

## 5. Règles de statut

- `Couvert` : la mesure doit être entièrement prouvée dans le dépôt,
  par un fichier **et** un job de CI qui la vérifie, sur tous les dépôts
  où elle s'applique. Sinon, le statut ne doit pas être `Couvert`.
- `Partiel` : une preuve existe, mais elle est incomplète, déclarative,
  ou absente d'une partie des dépôts.
- `Absent` : aucune preuve trouvée.
- `Exclu (justification)` : la mesure ne s'applique pas au périmètre
  retenu ; la justification est écrite.

Quand les dépôts diffèrent, le niveau le plus faible l'emporte.

## 6. Organisation à une seule personne

Supela est tenu par une seule personne, Jean Gadbois. La séparation des
tâches (A.5.3) est donc limitée : la même personne rédige, modifie,
fusionne et décide. Des agents logiciels préparent des changements,
mais ils ne sont pas des personnes et ne remplacent pas une revue
indépendante. Ce dossier ne doit pas présenter cette situation comme
une séparation des tâches.
