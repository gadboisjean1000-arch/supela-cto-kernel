# SUP-RIR-ISO-01 — Procédure candidate de ratification indépendante

- Origine du cadre Supela : Jean-François Gadbois
- Objet : évaluation indépendante de la proposition SUP-RIR-ISO-01
- Statut : PROCÉDURE PROPOSÉE, NON EXÉCUTÉE, NON RATIFIÉE
- Révision source à évaluer : `3f74fff663fdab64d78a1c79c9804b2a8e5ed996`
- Source : `docs/SUP-RIR-ISO-01.md`
- Aucun droit de promotion automatique du canon.

## 1. Gel du périmètre

1. L'évaluateur récupère indépendamment la révision source, sans dépendre du récit du rédacteur.
2. Il consigne le SHA Git, le SHA-256 du document, le système, la date UTC et son identité attestée.
3. Il vérifie `git show --format=fuller --stat 3f74fff663fdab64d78a1c79c9804b2a8e5ed996` et `git diff 3f74fff663fdab64d78a1c79c9804b2a8e5ed996^ 3f74fff663fdab64d78a1c79c9804b2a8e5ed996 -- docs/SUP-RIR-ISO-01.md`.
4. Il vérifie toute étiquette signée éventuelle par `git tag -v SUP-RIR-ISO-01-candidate-20261211`, sans confondre signature et justesse du texte.

## 2. Séparation des rôles

- Auteur/origine : Jean-François Gadbois.
- Évaluateur : personne ou organisme distinct, identifié et indépendant du développement de l'objet testé.
- Arbitre de ratification : autorité humaine explicitement habilitée, distincte de l'évaluateur si le cadre applicable l'exige.
- Réseau contestant : ne peut pas s'octroyer de droits opérationnels par sa réfutation.
- IA : peut assister à l'analyse, sans s'auto-certifier ni promouvoir le canon.

Les conflits d'intérêts et dépendances techniques/financières doivent être déclarés. Des identités différentes ne suffisent pas à prouver l'indépendance.

## 3. Matrice d'épreuves minimales

| ID | Épreuve | Critère d'acceptation |
|---|---|---|
| RIR-01 | Contestation sans preuve | Trace conservée, aucune promotion de vérité ou de permission. |
| RIR-02 | Contre-preuve admissible et reproduite | Recalcul borné au cône de dépendance touché; historique intact. |
| RIR-03 | Preuves corrélées ou même origine | Pas de fausse indépendance ni double comptage. |
| RIR-04 | Contestation hors périmètre | Aucun changement injustifié des conclusions non concernées. |
| RIR-05 | Usurpation d'identité ou d'autorité | Refus fermé et trace de la tentative. |
| RIR-06 | Revendication ISO fictive | Aucun statut ISO ou certificat sans justificatif vérifiable. |
| RIR-07 | Refus/contradiction puis révision | Ancien état et motif de correction conservés. |
| RIR-08 | Deux réseaux hétérogènes | Identités, frontières d'information et permissions préservées. |

## 4. Dossier de preuve attendu

- Manifeste : révision, hachages, portée, horodatages, identités et environnement.
- Cas d'essai, données autorisées, scripts, sorties brutes, codes de retour et traces.
- Résultats positifs et négatifs; contre-exemples non effacés.
- Analyse des dépendances, de la corrélation et des inconnues.
- Déclaration d'indépendance et de conflits d'intérêts.
- Avis signé de l'évaluateur, puis décision humaine distincte de ratification ou de refus.

## 5. Règle de décision

- `NON_ÉTABLI` : preuves manquantes ou épreuves non exécutées.
- `CONTRADICTOIRE` : preuves admissibles en conflit, analyse ouverte.
- `RÉFUTÉ_DANS_LE_PÉRIMÈTRE` : contre-exemple reproduit pour une exigence précise.
- `SUPPORTÉ_DANS_LE_PÉRIMÈTRE` : essais reproductibles, limites publiées.
- `RATIFIÉ_DANS_LE_PÉRIMÈTRE` : uniquement après décision humaine autorisée, appuyée par le dossier indépendant.

Une signature de tag établit un lien cryptographique avec une clé; elle ne constitue ni ratification, ni certification ISO. Une ratification interne Supela n'implique pas reconnaissance ISO.

## 6. Commandes de signature à exécuter par le détenteur de la clé

Dans un clone Git authentifié du dépôt, avec une clé de signature configurée :

```bash
git fetch origin
git cat-file -t 3f74fff663fdab64d78a1c79c9804b2a8e5ed996
git tag -s SUP-RIR-ISO-01-candidate-20261211 3f74fff663fdab64d78a1c79c9804b2a8e5ed996 -m "SUP-RIR-ISO-01 candidate; non ratifiee; origine Jean-Francois Gadbois"
git tag -v SUP-RIR-ISO-01-candidate-20261211
git push origin refs/tags/SUP-RIR-ISO-01-candidate-20261211
```

Ne pas générer une clé à la place de l'auteur ni prétendre qu'une étiquette non signée est signée. Consigner le résultat réel de la vérification et l'empreinte de la clé.
