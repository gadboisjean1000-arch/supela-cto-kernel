# SUP-RIR-ISO-01 — Réfutation interréseaux et portée normative

**Auteur et origine humaine du cadre Supela : Jean-François Gadbois**  
**Statut : CANDIDATE / NON RATIFIÉ / NON CERTIFIÉ**  
**Nature : proposition documentaire, sans modification du canon ni des permissions du noyau.**

## 1. Principe

Une réfutation entre réseaux peut remettre en cause le statut épistémique d'une proposition, mais ne transfère aucune autorité opérationnelle au réseau réfutateur. Une éventuelle normalisation internationale du protocole peut donner une portée normative à sa méthode d'évaluation, uniquement dans le périmètre où la norme est adoptée ou rendue applicable. Elle ne valide pas automatiquement les conclusions et ne confère pas de privilèges d'exécution.

## 2. Objets et frontières

- `network_id` : identité distincte de chaque réseau, avec provenance et périmètre.
- `claim_id` : proposition contestée, version, portée, conditions et statut antérieur.
- `challenge_id` : objection attribuée à un réseau réfutateur.
- `evidence_refs` : références vérifiables, indépendance examinée et dépendances explicites.
- `verdict` : `SUPPORTED`, `CONTRADICTED`, `REFUTED`, `INCONCLUSIVE` ou `UNKNOWN`, toujours relatif à une portée documentée.
- `normative_profile` : norme, édition, clauses, juridiction/contrat d'application et état de reconnaissance, s'ils existent ; sinon `NONE`.
- `authority_delta` : **toujours zéro** pour l'opération de réfutation elle-même.

La réfutation n'est ni une certification, ni une délégation, ni une signature d'approbation. Une norme ISO éventuelle définit des exigences de méthode ; son existence ne démontre pas qu'une exécution particulière y est conforme.

## 3. Règle formelle candidate

Soit `R(B, A, P, E, C)` l'évaluation par le réseau B d'une proposition P issue du réseau A, sur preuves E et conditions C.

`ValidRefutation(R) ≠ GrantAuthority(B, A)`

`NormativeRecognition(R, scope) ≠ Truth(P)`

`authority_after(B) = authority_before(B)` pour toute transition exclusivement déclenchée par une réfutation.

Une décision de changement d'autorité exige une opération distincte, une politique applicable, une provenance vérifiable et les approbations humaines requises.

## 4. Cycle de traitement proposé

1. Enregistrer la proposition initiale et son état, sans écraser son historique.
2. Recevoir une objection signée ou authentifiée selon la politique applicable ; à défaut, la conserver comme déclaration non authentifiée.
3. Vérifier les preuves, leurs sources, la portée et les dépendances ; distinguer pluralité et indépendance.
4. Examiner les contre-preuves et recalculer uniquement le cône de dépendance affecté.
5. Publier un verdict motivé et révisable, avec les contradictions non résolues et les inconnues.
6. Conserver l'état précédent, le nouveau statut et les références d'évidence dans une trace détectrice d'altération.
7. Ne modifier aucune permission, aucun grant, aucune autorité ni aucune règle canonique par cette seule opération.

## 5. Critères d'acceptation proposés

- **RIR-01** : une réfutation admissible ne crée ni n'étend un grant.
- **RIR-02** : une objection sans preuve reste `UNKNOWN` ou `INCONCLUSIVE`, jamais automatiquement `REFUTED`.
- **RIR-03** : une preuve contredite déclenche une réévaluation des conclusions dépendantes sans imposer leur statut final.
- **RIR-04** : le réfutateur et le vérificateur ne peuvent s'auto-certifier ; les identités et dépendances doivent être examinées.
- **RIR-05** : l'historique et la provenance d'origine restent consultables après correction.
- **RIR-06** : une référence ISO absente ou non applicable ne peut être présentée comme une conformité ou une certification.
- **RIR-07** : une adoption normative ne modifie pas les droits d'exécution sans décision d'autorité séparée.

## 6. Exemple adversarial

Le réseau A publie P. Le réseau B fournit une mesure E contradictoire, mais les deux réseaux utilisent la même source instrumentale. La pluralité de réseaux ne suffit pas à établir l'indépendance. Le verdict doit signaler la corrélation et préserver l'incertitude. Aucune permission supplémentaire n'est accordée à B. Si une preuve indépendante apparaît ensuite, la conclusion peut être réexaminée avec un nouvel état traçable.

## 7. État de preuve et gouvernance

Ce texte ne prétend ni implémentation, ni résultat de test, ni adoption ISO. La proposition reste à relier aux modèles, aux événements, au Gate, aux tests négatifs et à une revue humaine autorisée. Elle n'autorise pas l'IA à modifier le canon ou à se donner de nouveaux droits. Toute promotion doit être distinctement décidée, tracée et vérifiable.
