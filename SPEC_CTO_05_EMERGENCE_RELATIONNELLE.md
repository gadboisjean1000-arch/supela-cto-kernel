# SPEC CTO-05 — Émergence relationnelle sans diminution des parties

## 1. Principe fondateur

Dans Supela, la collaboration ou la mise en relation de deux entités autonomes $A$ et $B$ par une relation $R(A, B)$ repose sur la distinction fondamentale :

> **Émergence relationnelle $\neq$ insuffisance individuelle.**

Coopérer ne démontre l'insuffisance d'aucune des parties, et le « nous » relationnel n'efface, n'absorbe ni ne diminue ni $A$ ni $B$ :

$$R(A, B) \not\Rightarrow A < B \qquad \text{et} \qquad R(A, B) \not\Rightarrow B < A$$

Ce principe donne une structure exécutable à la pierre canonique de Supela :

> *« Le troisième est ce que la relation rend observable sans devenir l'une de ses origines. »*

---

## 2. Formalisation mathématique & rejet des sur-affirmations

Soit deux entités autonomes $A, B$ et leur relation $R(A, B)$, évaluées dans un contexte de conditions $C$.

1. **Rejet de la sur-affirmation cardinale** :
   Supela rejette la formule trop forte $E > A + B$ qui supposerait une métrique scalaire absolue de valeur ou d'insuffisance.
2. **Critère de non-réductibilité** :
   $$E = \Phi(A, B, R) \qquad \text{avec} \qquad E \notin \{A, B\}$$
3. **Critère testable et réfutable sous conditions identiques $C$** :
   En notant $P(X \mid C)$ l'espace des possibilités observables produites par $X$ sous les conditions $C$, l'émergence relationnelle est attestée si et seulement si l'on peut exhiber au moins un témoin reproductible dans la différence ensembliste :
   $$P(A, B, R \mid C) \setminus \bigl(P(A \mid C) \cup P(B \mid C)\bigr) \neq \emptyset$$
   - Si cette différence est **non vide**, le statut passe à `WITNESSED` avec la liste explicite des témoins émergents.
   - Si cette différence est **vide**, le statut passe à `NOT_ESTABLISHED` (*l'émergence n'est pas établie*).

---

## 3. Définition exécutable des « mêmes conditions $C$ »

Une comparaison entre $A$ seul, $B$ seul et $R(A, B)$ n'est valide que si les trois exécutions sont menées sous des conditions $C$ strictement identiques :

- $C_A$, $C_B$ et $C_R$ doivent être des dictionnaires structurés ;
- leur sérialisation canonique (`canonical_json`) et leur empreinte `SHA-256` doivent être **strictement identiques** :
  $$\text{canonical\_json}(C_A) = \text{canonical\_json}(C_B) = \text{canonical\_json}(C_R)$$
- Tout écart lève immédiatement `CONDITIONS_MISMATCH`, empêchant de confondre un changement de contexte avec une émergence relationnelle.

---

## 4. Invariants exécutables CTO-05

1. **`Relation ≠ identité`** : $A \neq B$ est exigé à l'enregistrement (`REGISTER_RELATION`), au test (`TEST_RELATIONAL_EMERGENCE`) et au `Gate`.
2. **`Pluralité ≠ indépendance ≠ preuve`** : Toute collision d'empreinte cryptographique (`key_fingerprint`) entre $A$ et $B$ est rejetée comme collusion Sybil (`Pluralite != independance`). De plus, être témoin d'une émergence ne constitue pas à lui seul une preuve établie.
3. **Autonomie et non-diminution** : Enregistrer ou tester $R(A, B)$ ne modifie, ne suspend et ne désactive jamais $A$ ni $B$ (leurs `PrincipalRecord`, `SourceRecord`, `AuthorityRecord`, `PermissionRecord` restent intacts).
4. **Zéro héritage silencieux** : $R(A, B)$ n'hérite d'aucune autorité, permission ou preuve de $A$ ou $B$, et $A$ n'hérite d'aucun droit de $B$ par le seul fait d'être en relation avec $B$.
5. **Frontière épistémique (`Emergent ≠ Établi`)** : Un témoin relationnel produit au plus une `PropositionRecord` de statut `EpistemicStatus.EMERGENT` (jamais `ESTABLISHED`). Son passage à `ESTABLISHED` (`PROMOTE_PROPOSITION`) et toute autorisation `Gate` référençant `relation_id` exigent une preuve vérifiée dont `verifier_id` est indépendant de $A$ et $B$ (y compris contre les collisions Sybil).
6. **Réfutabilité et réouverture** : Une contre-épreuve produisant une différence vide (`NOT_ESTABLISHED`) ou une contestation explicite (`CONTEST_RELATION` → `REFUTED`) rouvre toute proposition liée `ESTABLISHED` vers `HYPOTHETICAL` tout en conservant intégralement l'historique.
7. **Ouverture sous $\Pi_0$ et réflexivité** : $\Pi_0$ suspend le pouvoir opérationnel (`{"Autorite", "Permission", "Action", "Suspension"}`) sans fermer ni altérer les relations et tout en permettant `REGISTER_RELATION` et `TEST_RELATIONAL_EMERGENCE`. La règle normative `rule:relational_emergence` appartient à `REQUIRED_RULES` et échoue fermé si elle est suspendue.

---

## 5. Deux cas concrets réfutables implémentés dans Supela

1. **Divergence inter-capteurs dans `SupelaEngine` (`supela_windows_boot`) + pont vers `HardenedSupelaKernel`** :
   - Deux capteurs calibrés indépendants $A = \text{s\_clock}$ et $B = \text{s\_mem}$ produisent chacun des observations brutes valides ($O = O$) sous les mêmes conditions $C = \{\text{window\_ms}, \text{host\_mode}\}$.
   - Pris isolément, $P(A \mid C) = \{\text{clock:monotonic\_ok}\}$ et $P(B \mid C) = \{\text{mem:allocation\_ok}\}$ ne révèlent aucune dérive ; seule la mise en relation $R(A, B \mid C)$ révèle le témoin reproductible `delta:cross_channel_drift` $\in P(A,B,R \mid C) \setminus (P(A \mid C) \cup P(B \mid C))$.
   - Si un capteur passe `DISCREDITED` dans `SupelaEngine`, $O = O$ demeure intact, mais le pont `sync_epistemic_engine_to_kernel` conteste automatiquement la relation (`CONTEST_RELATION` → `REFUTED`) et `Gate` bascule en `DENY`.
2. **Gouvernance et promotion dans `HardenedSupelaKernel` (`supela_cto_kernel`)** :
   - L'émergence est enregistrée (`REGISTER_RELATION`), testée sous conditions canoniques (`TEST_RELATIONAL_EMERGENCE`), reliée à une proposition `EMERGENT`, puis soumise à vérification tierce indépendante (`PROMOTE_PROPOSITION` + `evaluate_gate`), sans jamais transférer d'autorité ni diminuer les entités constituantes.
