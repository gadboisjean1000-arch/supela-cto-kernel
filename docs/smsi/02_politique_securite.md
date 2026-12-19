# 02 — Politique de sécurité de l'information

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

## 1. Politique (5.2)

### 1.1 Engagement

Jean Gadbois, propriétaire des huit dépôts Supela, est le seul
responsable de la sécurité de l'information de ce périmètre. La
présente politique fixe les règles applicables. Elle est un projet
tant qu'elle n'est pas approuvée par le propriétaire.

### 1.2 Règles générales

- Toute affirmation de sécurité doit être prouvée par une trace dans le
  dépôt (fichier, test ou job de CI). Une affirmation non prouvée ne
  doit pas être publiée comme un fait.
- Aucun document, message ou page ne doit revendiquer une certification
  ou une conformité ISO/IEC 27001, ITSG-33, FIPS ou autre. La formule
  « en convergence vers » ne doit désigner qu'un objectif.
- Aucun changement ne doit être fusionné dans `main` si la CI du
  commit de tête n'est pas entièrement verte.
- Aucun fichier ne doit être supprimé. Un fichier retiré de l'usage
  doit être déplacé dans `quarantine/`.
- Aucun force-push ne doit être effectué sur une branche partagée.
- Les réglages GitHub, le DNS et les secrets ne doivent pas être
  modifiés par un agent sans décision explicite du propriétaire.
- Aucune approbation, signature ou revue humaine ne doit être inventée.

### 1.3 Contrôle d'accès et changements

- Toute modification doit passer par une pull request dont la CI est
  vérifiée au commit de tête.
- La branche `main` doit être protégée contre le force-push et la
  suppression. Cette protection est un réglage du propriétaire.
- `.github/CODEOWNERS` désigne `@gadboisjean1000-arch`. Ce fichier ne
  doit pas être présenté comme une restriction effective tant que la
  protection de branche ne l'exige pas.
- Les droits des workflows doivent être limités à `contents: read`,
  sauf besoin démontré et écrit.

### 1.4 Chaîne d'approvisionnement

- Toute action tierce utilisée en CI doit être épinglée sur un SHA de
  commit complet.
- Tout binaire téléchargé en CI doit être vérifié par son empreinte
  SHA-256 avant exécution.
- Les dépendances doivent être surveillées (Dependabot, pip-audit,
  CodeQL) et les résultats doivent être lus.

### 1.5 Secrets et cryptographie

- Aucun secret, jeton, mot de passe ou clé privée ne doit être commité.
- La cryptographie doit s'appuyer sur une bibliothèque maintenue. Une
  implémentation écrite à la main ne doit pas être utilisée pour de
  nouvelles signatures sans revue spécialisée.
- La gestion des clés doit suivre `KEY_MANAGEMENT.md` de chaque dépôt.

### 1.6 Sauvegarde et continuité

- Chaque dépôt doit produire une archive `git bundle` restaurable,
  avec essai de restauration, selon `BACKUP.md`.
- Cette archive reste chez GitHub. Elle ne doit pas être présentée
  comme une sauvegarde hors site ou chiffrée.
- Une copie hors site doit être décidée et réalisée par le
  propriétaire.

### 1.7 Incidents

- Une vulnérabilité doit être signalée en privé, par le signalement
  privé GitHub du dépôt concerné.
- Un signalement ne doit pas être ouvert en issue ou PR publique.
- L'accusé de réception doit être visé sous 7 jours. Aucun délai de
  correction ne doit être garanti.

### 1.8 Publication

- Un site GitHub Pages ne doit publier que le contenu prévu. Les
  dossiers `quarantine/` ne doivent pas être servis.

### 1.9 Communication et revue

- La politique doit être disponible dans chaque dépôt, sous
  `docs/smsi/`.
- La politique doit être revue au moins une fois par an, et après tout
  incident majeur. Cette revue est à réaliser par le propriétaire.

## 2. Approbation de la politique

**À réaliser par le propriétaire (Jean Gadbois).** Non signé.

- Décision : approuvée / refusée / à modifier : ____________
- Date : ____________
- Signature : ____________

## 3. Rôles, responsabilités et autorités (5.3)

- Rôle : Propriétaire, direction, responsable du SMSI
  - Titulaire : Jean Gadbois
  - Responsabilités : Approuver la politique, accepter les risques, décider
    des réglages, fusionner

- Rôle : Mainteneur
  - Titulaire : Jean Gadbois
  - Responsabilités : Corriger, traiter les signalements

- Rôle : Auditeur interne
  - Titulaire : Non désigné
  - Responsabilités : L'audit interne n'est pas réalisé

- Rôle : Assistance logicielle
  - Titulaire : Agents logiciels
  - Responsabilités : Préparer des branches, PR et documents ; aucune
    autorité d'approbation

### 3.1 Limite de séparation des tâches

Comme une seule personne tient tous les rôles humains, la séparation
des tâches est limitée. Les contrôles compensatoires possibles sont :
la CI obligatoire avant fusion, l'historique Git, les journaux
d'activité GitHub, et une revue externe indépendante. Aucune revue
externe n'a été réalisée à ce jour.
