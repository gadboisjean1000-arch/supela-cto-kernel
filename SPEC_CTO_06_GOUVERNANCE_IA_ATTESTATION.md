# SPEC CTO-06 — Frontière de gouvernance IA, attestation anti-usurpation et signaux de collusion `P-3`

## 1. Problème adressé (`BREAK avant BUILD`)

L'introduction de rôles déclaratifs (`role == "ai"`, `provider_id`, `model_family`) révèle deux vulnérabilités classiques si l'on s'arrête à une vérification naïve :

1. **Contournement par omission** : si `role` est purement auto-déclaré, un acteur malveillant ou mal configuré peut simplement omettre `"ai"` (ou réenregistrer sa clé sous un autre nom) pour émettre des autorités (`GRANT_AUTHORITY`), vérifier des preuves (`SUBMIT_PROOF` / `PROMOTE_PROPOSITION`) ou lever $\Pi_0$ (`LIFT_PI0`).
2. **Illusion d'indépendance inter-IA** : deux IA ayant des `key_fingerprint` distincts ou même des `provider_id` / `model_family` différents ne sont **jamais** prouvées indépendantes par des métadonnées auto-déclarées.

CTO-06 (`v1.3.0`) répond à ces deux limites **sans promettre de fausses garanties**.

---

## 2. Verrou dur de gouvernance IA (toujours actif)

Tout principal identifié comme IA (`role.lower() == "ai"`, `principal_id` marqué IA ou `key_fingerprint` marqué IA) est **strictement interdit** dans tous les rôles décisionnels suivants :

- `issuer_id` dans `GRANT_AUTHORITY`, `DELEGATE_AUTHORITY` et `evaluate_gate` (`AI_FORBIDDEN_AS_AUTHORITY_ISSUER`) ;
- `verifier_id` dans `SUBMIT_PROOF`, `PROMOTE_PROPOSITION` et `evaluate_gate` (`AI_FORBIDDEN_AS_PROOF_VERIFIER`) ;
- tout rôle `(actor_id, issuer_id, verifier_id)` dans `LIFT_PI0` (`AI_FORBIDDEN_AS_PI0_LIFTER`, `AI_FORBIDDEN_AS_AUTHORITY_ISSUER`, `AI_FORBIDDEN_AS_PROOF_VERIFIER`) ;
- `attested_by` dans `REGISTER_PRINCIPAL` (`AI_ATTESTATION_FORBIDDEN`).

### Anti-blanchiment de rôle et de clé (`AI_ROLE_LAUNDERING_FORBIDDEN`)
Une fois qu'un `principal_id` **ou** une `key_fingerprint` a été enregistré avec `role == "ai"`, il demeure marqué à vie dans l'état du noyau (`ai_tainted_principals`, `ai_tainted_fingerprints`) : toute tentative ultérieure de le réenregistrer sous un rôle non-IA est rejetée. Si une autorité ou une preuve existait avant la révélation du rôle IA, `evaluate_gate` la bloque par défense en profondeur.

---

## 3. Mode strict d'attestation externe (`require_attested_governance=True`)

Pour fermer l'attaque par omission (« ne pas déclarer `role="ai"` »), `HardenedSupelaKernel(..., require_attested_governance=True)` inverse la charge de la preuve :

- Omettre `role="ai"` **n'accorde aucun droit de gouvernance**.
- Tout `issuer_id`, `verifier_id` ou participant à `LIFT_PI0` doit être :
  1. enregistré et actif (`GOVERNANCE_PRINCIPAL_UNREGISTERED`, `GOVERNANCE_PRINCIPAL_INACTIVE`) ;
  2. non marqué IA ;
  3. porteur d'une attestation externe explicite `attested_by` (`UNATTESTED_GOVERNANCE_PRINCIPAL`) :
     - non auto-attestée (`attested_by != principal_id`, `SELF_ATTESTED_GOVERNANCE_PRINCIPAL`),
     - non issue d'une IA (`AI_ATTESTATION_FORBIDDEN`),
     - sans collision de clé Sybil avec l'attestateur (`SYBIL_ATTESTATION_COLLUSION` / `INVALID_OR_SYBIL_ATTESTER`).

---

## 4. Détection honnête de collusion inter-IA (`CollusionSignal` → `P-3`)

Les champs `provider_id` et `model_family` restent explicitement classés comme **métadonnées déclaratives** : deux fournisseurs différents ne constituent **jamais** une preuve d'indépendance.

1. **`RelationRecord.independence_attested`** :
   - vaut `False` par défaut, et reste **toujours `False`** pour toute paire incluant une IA ou un membre non attesté ;
   - ne vaut `True` que si les deux membres sont des principaux actifs, non-IA, à empreintes distinctes et attestés par un tiers non-IA.
2. **Signaux observables `CollusionSignal` (note : `SIGNAL_ONLY_NOT_INDEPENDENCE_PROOF`)** :
   - `SAME_PROVIDER_DECLARED` (`HIGH`) : deux IA ou membres d'une relation déclarent le même `provider_id`.
   - `SAME_MODEL_FAMILY_DECLARED` (`HIGH`) : deux IA ou membres d'une relation déclarent le même `model_family`.
   - `IDENTICAL_POSSIBILITY_SPACE` (`WARNING`) : dans `TEST_RELATIONAL_EMERGENCE`, $P(A \mid C) = P(B \mid C) \neq \emptyset$ (reflété aussi côté `SupelaEngine` par le signal `P-3` `identical_possibility_space_correlation`).
   - `SYNCHRONIZED_AI_OPINION_BURST` (`WARNING`) : plusieurs avis IA distincts de même `stance` sur la même `source_id` arrivent dans une fenêtre de `<= 5.0` secondes.
3. **Pont vers `SupelaEngine` (`sync_collusion_signals_to_engine`)** :
   - Transfère de façon idempotente chaque `CollusionSignal` du noyau vers `engine.blind_spot_signals` (`P-3`) sans modifier les observations brutes $O = O$.

---

## 5. Réflexivité & persistance anti-tamper

- La règle normative `rule:ai_governance_boundary` fait partie de `REQUIRED_RULES` : sa suspension via `SUSPEND_RULE` fait échouer `Gate` en mode fermé (`REQUIRED_RULE_SUSPENDED:rule:ai_governance_boundary`).
- `ai_tainted_principals`, `ai_tainted_fingerprints`, `collusion_signals` et `independence_attested` font partie intégrante de l'état canonique scellé par `SHA-256` dans `SQLiteKernelStore`.
