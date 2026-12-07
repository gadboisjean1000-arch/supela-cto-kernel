# SPEC CTO-10 — Bus adversarial inter-IA & anti-collusion vérifiable (`v1.7.0`)

## 1. Principe

`ACCORD RHÉTORIQUE ≠ PREUVE` · `RÉ-EXÉCUTION > LECTURE` · `CONVERGENCE SANS HASHES IDENTIQUES = SIGNAL DE COLLUSION (P-3)` · `ARBITRAGE HUMAIN OBLIGATOIRE (ZÉRO AUTO-VALIDATION IA)`

CTO-10 sépare strictement la **confrontation entre IA** (qui produit des traces brutes hashées, des défis adversariaux et des signaux de collusion) de la **qualification épistémique** (`SUBMIT_PROOF` / `PROMOTE_PROPOSITION`, réservées à des vérificateurs humains/non-IA conformément à CTO-06).

---

## 2. Invariants CTO-10 (`AdversarialEvidenceBus`)

1. **Mandat adversarial pré-enregistré (`register_mandate`)** :
   - Aucun `CLAIM` n'est accepté sans un `AdversarialMandate` préalablement enregistré par un principal humain/non-IA attesté.
2. **Zéro prose seule & preuve brute liée (`CommandEvidence`)** :
   - Tout `CLAIM` et tout `CHALLENGE` doivent lier au moins une `CommandEvidence` (commande, `exit_code`, `stdout_sha256`, `stderr_sha256`, `ts`, `raw_output_ref`).
3. **Quarantaine anti-injection (`sanitize_claim_for_challenger`)** :
   - La sortie textuelle de IA-A est traitée comme donnée non fiable : le relecteur IA-B ne reçoit que le `scope`, les instructions du mandat et la liste des commandes à ré-exécuter — jamais la prose ni les condensats attendus.
4. **Ré-exécution obligatoire & blocage des claims non contestés** :
   - `publish_challenge` exige `reexecuted=True` ; `finalize_for_output` refuse tout `CLAIM` resté `PENDING_CHALLENGE` (`UNCONTESTED_CLAIM_BLOCKED`).
5. **Anti-Sybil & anti-collusion `P-3`** :
   - `claimant` et `challenger` doivent avoir des identités et empreintes de clé distinctes (`SYBIL_ADVERSARIAL_PAIR` sinon).
   - La comparaison porte exclusivement sur les `(exit_code, stdout_sha256, stderr_sha256)` par commande.
   - Signaux émis vers `HardenedSupelaKernel` (`CollusionSignal` `P-3`) :
     - `UNEXPLAINED_RHETORICAL_CONVERGENCE` (`HIGH`) : accord rhétorique malgré divergence des hashes ou des commandes ;
     - `IDENTICAL_SUMMARY_PHRASING` (`WARNING`) : formulation calquée ;
     - `CORRELATED_MODEL_PAIR` (`WARNING`) : même `provider_id` ou `model_family` déclaré.
   - `independence_attested` reste toujours `False`.
6. **Escalade & arbitrage humain exclusif (`arbitrate_by_human`)** :
   - Même lorsque les hashes concordent (`CONVERGENT_EVIDENCE_UNVERIFIED_BY_HUMAN`), aucune auto-validation IA n'est possible (`human_arbitration_required=True`).
   - En cas de divergence (`DIVERGENT_ESCALATED`), les deux verdicts bruts remontent intacts.
   - Seul un arbitre non-IA indépendant des deux agents (et non Sybil) peut clore par `HUMAN_ESTABLISHED` / `HUMAN_REJECTED` et déclencher `SUBMIT_PROOF` dans le noyau.
7. **Journal SQLite WAL append-only, $\Pi_0$ et réflexivité** :
   - Chaîne `prev_hash` / `msg_hash` vérifiée au chargement (`PersistenceTamperError` sur altération).
   - Échec fermé sous $\Pi_0$ et si `rule:ai_governance_boundary` ou `rule:independent_proof` est suspendue.
