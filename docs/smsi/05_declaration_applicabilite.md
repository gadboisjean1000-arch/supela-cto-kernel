# 05 — Déclaration d'applicabilité (SoA)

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

## 1. Règles

- Les 93 mesures de l'Annexe A d'ISO/IEC 27001:2022 sont listées.
- \`Couvert\` exige une preuve complète : fichier et job de CI, sur
  tous les dépôts où la mesure s'applique. Aucune mesure n'atteint
  ce niveau à ce jour.
- La correspondance ITSG-33 / NIST SP 800-53 est indicative : les
  identifiants sont ceux de NIST SP 800-53 (Rév. 4, base d'ITSG-33).
  Elle ne doit pas être lue comme une équivalence démontrée.
- Les intitulés sont des traductions de travail.
- Cette SoA est un projet. Son approbation est **à réaliser par le
  propriétaire (Jean Gadbois)**.

## 2. Synthèse

- Couvert : 0
- Partiel : 55
- Absent : 10
- Exclu (justification) : 28
- **Total** : **93**

## 3. Mesures

### A.5.1

Intitulé :
Politiques de sécurité de l'information

- Applicable : Oui
- Justification : Des règles de sécurité doivent être définies pour le
  périmètre.
- Mise en œuvre : Politique SMSI en projet (02) ; SECURITY.md, BACKUP.md,
  KEY_MANAGEMENT.md dans les dépôts.
- Preuve : docs/smsi/02_politique_securite.md ; SECURITY.md des 8 dépôts.
  Aucun job ne vérifie l'approbation.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PL-1, PM-1

### A.5.2

Intitulé :
Fonctions et responsabilités liées à la sécurité de l'information

- Applicable : Oui
- Justification : Les responsabilités doivent être attribuées.
- Mise en œuvre : Rôles décrits en 02 §3 ; une seule personne tient tous les
  rôles humains.
- Preuve : docs/smsi/02_politique_securite.md §3 ; AIMS
  AUTHORITY_MATRIX.json (brouillon).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PM-2, PS-7

### A.5.3

Intitulé :
Séparation des tâches

- Applicable : Oui
- Justification : Les tâches conflictuelles doivent être séparées autant que
  possible.
- Mise en œuvre : Séparation limitée : une seule personne. Compensation : CI
  avant fusion, historique Git.
- Preuve : Workflows CI des 8 dépôts. Aucune seconde personne.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-5

### A.5.4

Intitulé :
Responsabilités de la direction

- Applicable : Oui
- Justification : La direction doit exiger l'application de la sécurité.
- Mise en œuvre : Engagement en projet ; approbation non faite.
- Preuve : docs/smsi/02_politique_securite.md §2 (non signé).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PM-1

### A.5.5

Intitulé :
Contacts avec les autorités

- Applicable : Oui
- Justification : Les contacts utiles avec les autorités doivent être prévus.
- Mise en œuvre : Aucun registre de contacts.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-6

### A.5.6

Intitulé :
Contacts avec des groupes d'intérêt spécifiques

- Applicable : Oui
- Justification : Les contacts avec des groupes spécialisés doivent être prévus.
- Mise en œuvre : Aucun registre.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : PM-15

### A.5.7

Intitulé :
Renseignements sur les menaces

- Applicable : Oui
- Justification : Les informations sur les menaces doivent être collectées
  et analysées.
- Mise en œuvre : Alertes de dépendances possibles (Dependabot, pip-audit) ;
  pas de processus de veille.
- Preuve : Job pip-audit (AIMS, SG, OZ, K3W) ; journaux non revus.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PM-16, RA-3

### A.5.8

Intitulé :
Sécurité de l'information dans la gestion de projet

- Applicable : Oui
- Justification : La sécurité doit être intégrée aux projets.
- Mise en œuvre : Changements par PR avec CI ; briefs de vague normative.
- Preuve : Historique des PR fusionnées ; docs/conformite/MATRICE_VAGUE2.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-3, SA-15

### A.5.9

Intitulé :
Inventaire des informations et autres actifs associés

- Applicable : Oui
- Justification : Les actifs doivent être inventoriés avec un propriétaire.
- Mise en œuvre : Liste des 8 dépôts dans 01 §3 ; manifestes SHA-256 dans
  plusieurs dépôts.
- Preuve : docs/smsi/01_contexte_perimetre.md §3 ; manifestes vérifiés en CI
  (AIMS, EG, CTO). Pas d'inventaire des comptes et clés.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-8

### A.5.10

Intitulé :
Utilisation acceptable des informations et des autres actifs associés

- Applicable : Oui
- Justification : Les règles d'utilisation doivent être définies.
- Mise en œuvre : Règles d'usage dans la politique 02, en projet.
- Preuve : docs/smsi/02_politique_securite.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PL-4

### A.5.11

Intitulé :
Restitution des actifs

- Applicable : Non
- Justification : Organisation à une seule personne, sans employé ni actif
  confié à un tiers dans le périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-4

### A.5.12

Intitulé :
Classification des informations

- Applicable : Oui
- Justification : L'information doit être classée selon les besoins de sécurité.
- Mise en œuvre : Aucune classification. Seule distinction : K3W privé, 7
  dépôts publics.
- Preuve : Visibilité des dépôts (API).
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : RA-2

### A.5.13

Intitulé :
Marquage des informations

- Applicable : Oui
- Justification : Le marquage doit suivre la classification.
- Mise en œuvre : Aucun marquage, faute de classification.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : MP-3

### A.5.14

Intitulé :
Transfert des informations

- Applicable : Oui
- Justification : Les transferts doivent être protégés.
- Mise en œuvre : Dépôts publics lisibles par choix ; appels réseau
  restreints dans certains dépôts (CTO : pas de redirection ni proxy vers la
  TSA).
- Preuve : Code CTO rfc3161_client.py (analyse du 2026-12-09). Pas de
  politique de transfert.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-4, SC-8

### A.5.15

Intitulé :
Contrôle d'accès

- Applicable : Oui
- Justification : L'accès doit être contrôlé selon des règles.
- Mise en œuvre : main protected: false sur les 8 dépôts ; CODEOWNERS dans 6
  dépôts sur 8 (UT, EG, K3O, AIMS, SG, K3W).
- Preuve : API de branche ; .github/CODEOWNERS.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-3

### A.5.16

Intitulé :
Gestion des identités

- Applicable : Oui
- Justification : Le cycle de vie des identités doit être géré.
- Mise en œuvre : Un seul compte GitHub propriétaire ; PKI logicielle AIMS.
- Preuve : Réglages du compte non lisibles ici.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-2, IA-4

### A.5.17

Intitulé :
Informations d'authentification

- Applicable : Oui
- Justification : Les informations d'authentification doivent être gérées et
  protégées.
- Mise en œuvre : Interdiction de commiter un secret (KEY_MANAGEMENT.md) ;
  MFA du compte non vérifiée.
- Preuve : KEY_MANAGEMENT.md (6 dépôts sur 8 (UT, EG, K3O, AIMS, SG, K3W)).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IA-5

### A.5.18

Intitulé :
Droits d'accès

- Applicable : Oui
- Justification : Les droits doivent être attribués et revus.
- Mise en œuvre : Collaborateurs et droits du compte non lus.
- Preuve : Aucune preuve dans les dépôts.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-2, AC-6

### A.5.19

Intitulé :
Sécurité de l'information dans les relations avec les fournisseurs

- Applicable : Oui
- Justification : La sécurité doit être traitée avec les fournisseurs, dont
  GitHub.
- Mise en œuvre : Aucun registre de fournisseurs.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-9, SR-6

### A.5.20

Intitulé :
La sécurité de l'information dans les accords conclus avec les fournisseurs

- Applicable : Oui
- Justification : Les exigences doivent être établies avec chaque fournisseur.
- Mise en œuvre : Conditions GitHub non lues ; aucun accord propre.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-9

### A.5.21

Intitulé :
Gestion de la sécurité de l'information dans la chaîne d'approvisionnement des TIC

- Applicable : Oui
- Justification : Les risques de la chaîne TIC doivent être gérés.
- Mise en œuvre : Actions épinglées par SHA ; binaires CI vérifiés par
  SHA-256 ; Dependabot configuré.
- Preuve : Workflows .github/workflows/*.yml des 8 dépôts ;
  .github/dependabot.yml.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-12, SR-3

### A.5.22

Intitulé :
Suivi, révision et gestion des changements des services fournisseurs

- Applicable : Oui
- Justification : Les changements des fournisseurs doivent être suivis.
- Mise en œuvre : PR Dependabot ouvertes ; aucun suivi enregistré.
- Preuve : Liste des PR ouvertes.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-9

### A.5.23

Intitulé :
Sécurité de l'information pour l'utilisation de services en nuage

- Applicable : Oui
- Justification : L'usage des services en nuage doit être sécurisé.
- Mise en œuvre : permissions: contents: read dans les workflows lus ; pas
  de politique d'usage du nuage.
- Preuve : Workflows des 8 dépôts.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-9

### A.5.24

Intitulé :
Planification et préparation de la gestion des incidents

- Applicable : Oui
- Justification : La gestion des incidents doit être planifiée.
- Mise en œuvre : SECURITY.md décrit le canal et le délai visé de 7 jours ;
  pas de plan complet.
- Preuve : SECURITY.md des 8 dépôts.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-8

### A.5.25

Intitulé :
Évaluation des événements de sécurité de l'information et prise de décision

- Applicable : Oui
- Justification : Les événements doivent être évalués.
- Mise en œuvre : Triage automatique des issues VR dans OZ ; pas de
  procédure générale.
- Preuve : OZ vr-governance-triage.yml.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-4

### A.5.26

Intitulé :
Réponse aux incidents de sécurité de l'information

- Applicable : Oui
- Justification : Les incidents doivent être traités selon une procédure.
- Mise en œuvre : Délais écrits ; aucun incident traité enregistré.
- Preuve : SECURITY.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-4, IR-6

### A.5.27

Intitulé :
Tirer des enseignements des incidents de sécurité de l'information

- Applicable : Oui
- Justification : Les incidents doivent servir à améliorer la sécurité.
- Mise en œuvre : Journaux d'actions correctives AIMS ; quarantaine des
  affirmations.
- Preuve : AIMS CORRECTIVE_ACTION_LOG.jsonl ; quarantine/.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-4

### A.5.28

Intitulé :
Collecte de preuves

- Applicable : Oui
- Justification : Les preuves doivent être collectées et préservées.
- Mise en œuvre : Manifestes SHA-256, ancrages RFC 3161, journaux chaînés ;
  historique Git.
- Preuve : CI : vérification des manifestes (AIMS, EG, CTO) ; WORM logique
  (OZ, K3O).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AU-9, AU-10

### A.5.29

Intitulé :
Sécurité de l'information pendant une perturbation

- Applicable : Oui
- Justification : La sécurité doit être maintenue pendant une perturbation.
- Mise en œuvre : Aucun plan de continuité.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : CP-2

### A.5.30

Intitulé :
Préparation des TIC pour la continuité d'activité

- Applicable : Oui
- Justification : La continuité des TIC doit être préparée.
- Mise en œuvre : Sauvegarde partielle seulement (voir 8.13).
- Preuve : BACKUP.md (6 dépôts sur 8 (UT, EG, K3O, AIMS, SG, K3W)).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CP-10

### A.5.31

Intitulé :
Exigences légales, statutaires, réglementaires et contractuelles

- Applicable : Oui
- Justification : Les exigences applicables doivent être identifiées.
- Mise en œuvre : Cartographie OZ avec statuts NON_VERIFIABLE ; pas de
  registre légal.
- Preuve : OZ docs/constitution/MATRICE_CONFORMITE_INSTITUTIONNELLE.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PL-1

### A.5.32

Intitulé :
Droits de propriété intellectuelle

- Applicable : Oui
- Justification : Les droits de propriété intellectuelle doivent être protégés.
- Mise en œuvre : LICENSE présent dans les 8 dépôts (Apache-2.0 ou avis de
  réserve de droits).
- Preuve : LICENSE de chaque dépôt. Aucun job ne vérifie son contenu.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-10

### A.5.33

Intitulé :
Protection des enregistrements

- Applicable : Oui
- Justification : Les enregistrements doivent être protégés.
- Mise en œuvre : Manifestes et horodatages ; sauvegarde partielle ; pas de
  règle de rétention générale.
- Preuve : CI de vérification des manifestes ; artefacts 90 jours.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AU-9, AU-11

### A.5.34

Intitulé :
Vie privée et protection des données à caractère personnel

- Applicable : Oui
- Justification : Les données personnelles doivent être protégées.
- Mise en œuvre : SG déclare ne poser ni témoin ni formulaire ; conformité
  Loi 25 non vérifiable (OZ).
- Preuve : SG index.html §Mentions (analyse du 2026-12-09).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PT-1

### A.5.35

Intitulé :
Révision indépendante de la sécurité de l'information

- Applicable : Oui
- Justification : La sécurité doit être revue de façon indépendante.
- Mise en œuvre : Programme d'audit AIMS rédigé ; aucune revue indépendante
  réalisée.
- Preuve : AIMS INTERNAL_AUDIT_PROGRAM.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CA-2, CA-7

### A.5.36

Intitulé :
Conformité aux politiques, règles et normes de sécurité de l'information

- Applicable : Oui
- Justification : La conformité aux politiques doit être vérifiée.
- Mise en œuvre : Contrôles VR et verify_claims en CI dans OZ ; ce dossier.
- Preuve : OZ omega-zero-ci.yml.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CA-2, PL-2

### A.5.37

Intitulé :
Procédures d'exploitation documentées

- Applicable : Oui
- Justification : Les procédures d'exploitation doivent être documentées.
- Mise en œuvre : BACKUP.md, KEY_MANAGEMENT.md, SECURITY.md, matrices de
  vague 2.
- Preuve : Fichiers cités, présents dans 6 dépôts sur 8 (UT, EG, K3O, AIMS,
  SG, K3W) ; SECURITY.md partout.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : PL-2

### A.6.1

Intitulé :
Sélection des candidats

- Applicable : Non
- Justification : Aucun recrutement : organisation à une seule personne.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-3

### A.6.2

Intitulé :
Termes et conditions d'embauche

- Applicable : Non
- Justification : Aucun contrat d'emploi dans le périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-6

### A.6.3

Intitulé :
Sensibilisation, enseignement et formation à la sécurité de l'information

- Applicable : Oui
- Justification : Le propriétaire doit maintenir sa sensibilisation à la
  sécurité.
- Mise en œuvre : Journal AIMS de sensibilisation sans attestation humaine.
- Preuve : AIMS AWARENESS_LOG.jsonl (human_attestations_count: 0, analyse du
  2026-12-09).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AT-2

### A.6.4

Intitulé :
Processus disciplinaire

- Applicable : Non
- Justification : Aucun personnel à encadrer disciplinairement.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-8

### A.6.5

Intitulé :
Responsabilités après la cessation ou le changement d'emploi

- Applicable : Non
- Justification : Aucun emploi ni changement d'emploi dans le périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-4, PS-5

### A.6.6

Intitulé :
Engagements de confidentialité ou de non-divulgation

- Applicable : Non
- Justification : Aucun tiers sous engagement dans le périmètre ; à revoir
  si un tiers intervient.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PS-6

### A.6.7

Intitulé :
Travail à distance

- Applicable : Oui
- Justification : Le travail à distance du propriétaire doit être sécurisé.
- Mise en œuvre : Poste et réseau du propriétaire hors périmètre
  documentaire ; aucune règle écrite.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-17

### A.6.8

Intitulé :
Déclaration des événements de sécurité de l'information

- Applicable : Oui
- Justification : Les événements doivent être signalés par un canal prévu.
- Mise en œuvre : Canal de signalement privé décrit dans SECURITY.md des 8
  dépôts ; activation non vérifiée.
- Preuve : SECURITY.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IR-6

### A.7.1

Intitulé :
Périmètres de sécurité physique

- Applicable : Non
- Justification : Périmètre documentaire limité aux dépôts, à la CI et à
  Pages ; locaux hors périmètre.
- Mise en œuvre : Sans objet ici ; responsabilité du propriétaire.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-3

### A.7.2

Intitulé :
Entrées physiques

- Applicable : Non
- Justification : Locaux hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-3

### A.7.3

Intitulé :
Sécurisation des bureaux, des salles et des équipements

- Applicable : Non
- Justification : Locaux hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-3, PE-5

### A.7.4

Intitulé :
Surveillance de la sécurité physique

- Applicable : Non
- Justification : Locaux hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-6

### A.7.5

Intitulé :
Protection contre les menaces physiques et environnementales

- Applicable : Non
- Justification : Locaux hors périmètre ; centres de données gérés par GitHub.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-13

### A.7.6

Intitulé :
Travail dans les zones sécurisées

- Applicable : Non
- Justification : Aucune zone sécurisée dans le périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-3

### A.7.7

Intitulé :
Bureau propre et écran vide

- Applicable : Non
- Justification : Poste du propriétaire hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-11, MP-4

### A.7.8

Intitulé :
Emplacement et protection du matériel

- Applicable : Non
- Justification : Matériel hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-18

### A.7.9

Intitulé :
Sécurité des actifs hors des locaux

- Applicable : Non
- Justification : Matériel hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-17

### A.7.10

Intitulé :
Supports de stockage

- Applicable : Non
- Justification : Supports physiques hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : MP-2, MP-6

### A.7.11

Intitulé :
Services généraux

- Applicable : Non
- Justification : Alimentation et services des locaux hors périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-9

### A.7.12

Intitulé :
Sécurité du câblage

- Applicable : Non
- Justification : Câblage hors périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : PE-4

### A.7.13

Intitulé :
Maintenance du matériel

- Applicable : Non
- Justification : Matériel hors périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : MA-2

### A.7.14

Intitulé :
Mise au rebut ou recyclage sécurisé du matériel

- Applicable : Non
- Justification : Matériel hors périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : MP-6

### A.8.1

Intitulé :
Terminaux finaux des utilisateurs

- Applicable : Non
- Justification : Poste du propriétaire hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-19

### A.8.2

Intitulé :
Droits d'accès privilégié

- Applicable : Oui
- Justification : Les droits privilégiés doivent être restreints et gérés.
- Mise en œuvre : Propriétaire unique ; droits du compte non lus.
- Preuve : Aucune preuve dans les dépôts.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-6

### A.8.3

Intitulé :
Restriction d'accès à l'information

- Applicable : Oui
- Justification : L'accès à l'information doit être restreint.
- Mise en œuvre : K3W privé ; SG exclut quarantine/ du site Pages.
- Preuve : SG job site : « Assert quarantine is absent from the Pages output ».
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-3

### A.8.4

Intitulé :
Accès au code source

- Applicable : Oui
- Justification : L'accès au code source doit être géré.
- Mise en œuvre : CODEOWNERS dans 6 dépôts sur 8 (UT, EG, K3O, AIMS, SG,
  K3W) ; main non protégée (8/8).
- Preuve : API de branche ; .github/CODEOWNERS.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-5

### A.8.5

Intitulé :
Authentification sécurisée

- Applicable : Oui
- Justification : L'authentification doit être sécurisée.
- Mise en œuvre : OZ : jeton porteur facultatif ; AIMS sidecar en loopback ;
  MFA GitHub non vérifiée.
- Preuve : OZ SECURITY.md §Serveur HTTP.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : IA-2

### A.8.6

Intitulé :
Dimensionnement

- Applicable : Oui
- Justification : Les ressources doivent être surveillées et ajustées.
- Mise en œuvre : OZ : corps limité à 64 Kio, limite de débit décrite ; pas
  de suivi de capacité.
- Preuve : OZ SECURITY.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AU-4, SC-5

### A.8.7

Intitulé :
Protection contre les programmes malveillants

- Applicable : Non
- Justification : Protection des hôtes hors périmètre ; les exécuteurs CI
  sont gérés par GitHub.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : SI-3

### A.8.8

Intitulé :
Gestion des vulnérabilités techniques

- Applicable : Oui
- Justification : Les vulnérabilités doivent être identifiées et traitées.
- Mise en œuvre : CodeQL (EG, AIMS, SG, CTO, OZ, K3W), pip-audit, Dependabot
  ; résultats non suivis de façon enregistrée.
- Preuve : Workflows codeql.yml ; certains pip-audit en continue-on-error.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : RA-5, SI-2

### A.8.9

Intitulé :
Gestion des configurations

- Applicable : Oui
- Justification : Les configurations doivent être définies et surveillées.
- Mise en œuvre : Configuration en code (workflows, _config.yml) ; pas de
  revue enregistrée.
- Preuve : SG _config.yml ; workflows.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-2, CM-6

### A.8.10

Intitulé :
Suppression d'information

- Applicable : Oui
- Justification : L'information qui n'est plus nécessaire doit être
  supprimée ou retirée.
- Mise en œuvre : Règle du propriétaire : rien n'est supprimé, tout va en
  quarantine/.
- Preuve : Dossiers quarantine/ (AIMS, SG, OZ).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : MP-6, SI-12

### A.8.11

Intitulé :
Masquage des données

- Applicable : Non
- Justification : Aucun traitement de données sensibles démontré dans le
  périmètre.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : DM-1

### A.8.12

Intitulé :
Prévention de la fuite de données

- Applicable : Oui
- Justification : Les fuites doivent être prévenues.
- Mise en œuvre : gitleaks en CI dans K3W seulement ; analyse des secrets
  GitHub non vérifiée.
- Preuve : K3W validation.yml, job integrity-and-security.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SI-4

### A.8.13

Intitulé :
Sauvegarde des informations

- Applicable : Oui
- Justification : Des copies de sauvegarde doivent être faites et testées.
- Mise en œuvre : backup.yml (bundle, SHA-256, essai de restauration,
  artefact 90 jours) dans 6 dépôts sur 8 (UT, EG, K3O, AIMS, SG, K3W) ;
  absent de CTO et OZ sur main (PR CTO #9 et OZ #22 ouvertes) ; copie chez
  GitHub, non hors site.
- Preuve : Jobs de sauvegarde : UT sauvegarde, EG/K3O/K3W
  backup-and-restore, SG bundle.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CP-9

### A.8.14

Intitulé :
Redondance des moyens de traitement de l'information

- Applicable : Oui
- Justification : Les moyens de traitement doivent être redondants selon les
  besoins.
- Mise en œuvre : Redondance de GitHub non documentée dans les dépôts.
- Preuve : Aucune.
- Statut : **Absent**
- Correspondance ITSG-33 / NIST SP 800-53 : CP-8

### A.8.15

Intitulé :
Journalisation

- Applicable : Oui
- Justification : Des journaux doivent être produits et conservés.
- Mise en œuvre : Journaux chaînés (OZ, CTO), journaux CI et d'activité
  GitHub ; pas de rétention définie.
- Preuve : OZ worm_ledger.py ; CTO persistence.py.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AU-2, AU-3

### A.8.16

Intitulé :
Activités de surveillance

- Applicable : Oui
- Justification : Les systèmes doivent être surveillés.
- Mise en œuvre : Workflows planifiés hebdomadaires qui rejouent des tests ;
  aucune revue enregistrée.
- Preuve : Exécutions schedule (ex. K3O backup, 2026-12-13 04:31 UTC, succès).
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SI-4

### A.8.17

Intitulé :
Synchronisation des horloges

- Applicable : Oui
- Justification : Les horloges doivent être synchronisées.
- Mise en œuvre : Ancrages RFC 3161 (AIMS, EG, CTO) ; horloge des exécuteurs
  gérée par GitHub.
- Preuve : AIMS CI : étape « Verify RFC 3161 anchor ».
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : AU-8

### A.8.18

Intitulé :
Utilisation de programmes utilitaires à privilèges

- Applicable : Non
- Justification : Utilitaires d'hôte hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : AC-6, CM-7

### A.8.19

Intitulé :
Installation de logiciels sur des systèmes opérationnels

- Applicable : Oui
- Justification : L'installation de logiciels doit être maîtrisée.
- Mise en œuvre : Binaires CI vérifiés par SHA-256 ; dépendances
  verrouillées dans K3W (uv.lock).
- Preuve : OZ, K3O, K3W workflows.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-11

### A.8.20

Intitulé :
Sécurité des réseaux

- Applicable : Oui
- Justification : Les réseaux doivent être sécurisés.
- Mise en œuvre : AIMS sidecar en loopback ; OZ écoute 127.0.0.1 par défaut,
  0.0.0.0 dans le Dockerfile.
- Preuve : OZ SECURITY.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SC-7

### A.8.21

Intitulé :
Sécurité des services réseau

- Applicable : Non
- Justification : Aucun service réseau exploité dans le périmètre hors
  GitHub, géré par le fournisseur.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : SC-7

### A.8.22

Intitulé :
Cloisonnement des réseaux

- Applicable : Non
- Justification : Aucun réseau exploité dans le périmètre ; spécification
  Cilium K3W non déployée.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : SC-7

### A.8.23

Intitulé :
Filtrage web

- Applicable : Non
- Justification : Filtrage du poste hors périmètre documentaire.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : SC-7

### A.8.24

Intitulé :
Utilisation de la cryptographie

- Applicable : Oui
- Justification : La cryptographie, y compris les clés, doit être utilisée
  selon des règles.
- Mise en œuvre : ECDSA P-256 en Python pur encore sur main de CTO ; AIMS
  signe via cryptography depuis la PR #6, avec repli possible du nonce vers
  le code en quarantaine ; KEY_MANAGEMENT.md dans 6 dépôts sur 8 (UT, EG,
  K3O, AIMS, SG, K3W) ; Sigstore keyless en CI (OZ, K3O).
- Preuve : CTO supela_kernel/ecdsa_p256.py ; AIMS supela_p256.py et
  KEY_MANAGEMENT.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SC-12, SC-13

### A.8.25

Intitulé :
Cycle de vie de développement sécurisé

- Applicable : Oui
- Justification : Le développement doit suivre des règles de sécurité.
- Mise en œuvre : PR et CI dans les 8 dépôts ; flux non imposé par
  protection de branche.
- Preuve : Workflows CI.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-3, SA-8

### A.8.26

Intitulé :
Exigences de sécurité des applications

- Applicable : Oui
- Justification : Les exigences de sécurité doivent être définies.
- Mise en œuvre : Spécifications CTO ; modèle de menaces OZ ; pas de liste
  tracée partout.
- Preuve : CTO SPEC_CTO_*.md ; OZ SECURITY.md.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-4

### A.8.27

Intitulé :
Architecture de système sécurisée et principes d'ingénierie

- Applicable : Oui
- Justification : Des principes d'ingénierie sûre doivent être appliqués.
- Mise en œuvre : Fail-closed (OZ Rego, K3W) ; Rust sans unsafe (OZ).
- Preuve : CI OZ, K3O, K3W.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-8

### A.8.28

Intitulé :
Codage sécurisé

- Applicable : Oui
- Justification : Des principes de codage sûr doivent être appliqués.
- Mise en œuvre : ruff, mypy (OZ), clippy (OZ), CodeQL dans 6 dépôts.
- Preuve : CI OZ ; codeql.yml.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-15

### A.8.29

Intitulé :
Tests de sécurité dans le développement et l'acceptation

- Applicable : Oui
- Justification : Les tests de sécurité doivent être définis et réalisés.
- Mise en œuvre : Tests adversariaux (AIMS), mutation (EG), réfutation Rego
  (OZ, K3O). Aucun test d'intrusion externe.
- Preuve : CI des dépôts concernés.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-11

### A.8.30

Intitulé :
Développement externalisé

- Applicable : Non
- Justification : Aucun développement externalisé constaté.
- Mise en œuvre : Sans objet.
- Preuve : Sans objet.
- Statut : **Exclu (justification)**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-9

### A.8.31

Intitulé :
Séparation des environnements de développement, de test et de production

- Applicable : Oui
- Justification : Les environnements doivent être séparés.
- Mise en œuvre : Branches et PR ; Pages OZ publié depuis main ; pas de
  séparation documentée ailleurs.
- Preuve : OZ pages-encyclopedie.yml.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-4

### A.8.32

Intitulé :
Gestion des changements

- Applicable : Oui
- Justification : Les changements doivent être maîtrisés.
- Mise en œuvre : PR avec CI ; fusion squash seulement si CI verte (règle du
  propriétaire) ; main non protégée.
- Preuve : Historique Git ; API de branche.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CM-3

### A.8.33

Intitulé :
Informations de test

- Applicable : Oui
- Justification : Les informations de test doivent être choisies et protégées.
- Mise en œuvre : Clés éphémères jetables en CI (OZ, K3O) ; pas de politique.
- Preuve : OZ SECURITY.md §3.1.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : SA-15

### A.8.34

Intitulé :
Protection des systèmes d'information pendant les tests d'audit

- Applicable : Oui
- Justification : Les tests d'audit doivent être planifiés pour protéger les
  systèmes.
- Mise en œuvre : Audit K3W en lecture seule ; aucun audit réalisé.
- Preuve : K3W k3_audit.
- Statut : **Partiel**
- Correspondance ITSG-33 / NIST SP 800-53 : CA-2

## 4. Approbation

**À réaliser par le propriétaire (Jean Gadbois).** Non signé.

- Date : ____________
- Signature : ____________
