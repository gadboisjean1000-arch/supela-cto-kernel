# SPEC CTO-13 — Unification SGF-01 (Sections 7 & 8), Swarm 4/4 Fail-Closed, PKI 3 Niveaux, WORM Merkle & Sur-Conformité (`v1.10.0`)

## 1. Objet de l'unification (`BREAK avant BUILD`)

La spécification historique SGF-01 (Section 7 — Hyper-Éveil réflexe + script `ci/swarm-eval.ps1`) présentait 7 failles critiques incompatibles avec le noyau durci Supela (`v1.9.1`) :

1. **Fallbacks *fail-open* silencieux** (`else { PASS }`, registre WORM absent toléré).
2. **Clés éphémères jetées sans vérification possible** (`ECDsa::Create` sans export de clé publique).
3. **Signatures cryptographiques invalides/rejouables** (`SignHash` sur chaîne brute `"A12:PASS"` sans nonce, horodatage ni `run_id`).
4. **Collusion / Sybil par exécution mono-processus** sans isolation, anti-Sybil ni `CommandEvidence`.
5. **Auto-validation IA** (`Quorum 4/4` décrétant seul le scellement souverain, en violation de CTO-06 et CTO-10).
6. **WORM non vérifié sur le contenu** (`previousActHash` vérifié sans recalculer `actHash` ni racine Merkle).
7. **Contradictions normatives internes** (retombée `≤ 100 ms` vs `≤ 50 ms`, verdict `ECHEC` vs « aucun verdict émis », déclencheur circulaire `EV-IA`, métriques codées en dur).

CTO-13 (`v1.10.0`) ferme l'ensemble de ces failles en ancrant SGF-01 sur `HardenedSupelaKernel`, `ecdsa_p256.py`, `sgf01_swarm.py` et le vérificateur externe sans import `verify_sovereign_bundle.py`.

---

## 2. Section 7 (SGF-01 Consolidée) — Hyper-Éveil Réflexe

### 7.1 — Principe de Fulgurance Déterministe (mesure honnête)
L'état d'Hyper-Éveil quitte le Silence Souverain (`H.1`) lorsqu'un événement qualifié intervient.
- **Borne d'acquisition réflexe** : l'isolation du contexte et l'engagement du quorum 4/4 sont mesurés par `time.perf_counter_ns()` (`acquisition_ms ≤ 150.0 ms`).
- **Séparation honnête des temps** : le budget d'acquisition (`≤ 150 ms`) est distinct du *timeout* d'exécution des sondes externes (tests unitaires, vérification manifeste). Les métriques non mesurées en processus (charge CPU globale OS ou empreinte mémoire résiduelle exacte) sont déclarées explicitement `null` (`telemetry_mode = "IN_PROCESS_CLOCK_ONLY"`) plutôt qu'affirmées sans sonde.
- **Non-idempotence** : chaque run porte un `run_id` unique et lie les empreintes SHA-256 exactes de l'instant.

### 7.2 — Déclencheurs événementiels (suppression de la circularité `EV-IA`)
Seuls 4 déclencheurs sont recevables (`VALID_SGF01_TRIGGERS`) :
- **`EV-FS`** : modification/création d'artefact dans le périmètre surveillé.
- **`EV-GIT`** : commit, push ou pull request audité.
- **`EV-CI`** : signal d'un exécuteur CI (GitHub Actions, GitLab CI, Azure Pipelines).
- **`EV-AUDIT`** : mandat adversarial ou signal `P-3` pré-enregistré (remplace `EV-IA`, qui était circulaire).

Tout déclencheur hors de cet ensemble (y compris `EV-IA`) provoque un rejet immédiat **`ECHEC`**.

### 7.3 — Mobilisation Concomitante & Fail-Closed du Quorum (4/4)
Les quatre agents opèrent avec **4 clés ECDSA P-256 éphémères distinctes** (anti-Sybil) sous certificats PKI vérifiés :
1. **Agent-Corpus (`A12`)** (`probe_corpus_manifest`) : recalcule les SHA-256 réels de chaque fichier + `bundle_sha256` et rejette fichiers manquants, orphelins ou corpus vide (`min_files >= 1`).
2. **Agent-Delta (`T5`)** (`probe_delta_command`) : exécute le contrôle réel via `GuardedExecutionChainRunner` (CTO-12), produit une `CommandEvidence` hashée et exige un plancher non nul de tests réussis (`min_tests_passed >= 1`).
3. **Agent-Asymmetry (`T6`)** (`probe_asymmetry_guards`) : vérifie toute la chaîne d'exécution CTO-12 (binaire, interpréteur, dépendances, ACL, reparse points), l'activation de toutes les `REQUIRED_RULES` de `HardenedSupelaKernel`, l'absence de $\Pi_0$, l'anti-Sybil 4/4 et les 4 chaînes PKI + CRL.
4. **Agent-Integrity (`WORM_CHAIN`)** (`probe_integrity_worm`) : vérifie `registry/supela-registry.jsonl` sur toute sa profondeur (zéro trou de séquence, `previous_act_hash`, recalcul `act_hash`, racine Merkle RFC 6962, horodatage monotone et signatures P-256).

**Aucun fallback `PASS` n'existe** : fichier absent, manifeste manquant, registre vide ou sonde en erreur = **`FAIL`**.

### 7.4 — Unanimité Synaptique ≠ Scellement Souverain (CTO-06 / CTO-10)
- `Consensus = (A12 = PASS) ∧ (T5 = PASS) ∧ (T6 = PASS) ∧ (WORM_CHAIN = PASS)`.
- Si un seul agent échoue (ou si une clé/PKI/acquisition échoue) :
  - Verdict binaire strict **`ECHEC`** (`CONSENSUS_REJECTED`) — aucun état intermédiaire ;
  - Aucun `supela-gold.json` n'est produit ;
  - Un acte **`FAILURE_AUDIT`** (`SGF-FAIL-YYYYMMDD-XXXX`) signé par `Runtime` est consigné en append-only dans le registre WORM (anti-omission).
- Si les 4 agents convergent :
  - Le Swarm produit `supela-multiai-attestation.json` (`schema = "SGF-01:MultiAIAttestation:v2"`, `consensus = "QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL"`, **`sovereign_truth_established = false`**, **`human_arbitration_required = true`**).
  - La promotion en **Gold Signature souveraine** (`supela-gold.json`, `.sha256`, `.sig.b64`, acte `SGA-YYYYMMDD-XXXX`) exige l'intervention de `seal_sovereign_gold()` par un **arbitre humain/non-IA détenteur du certificat `ROOT`** (CTO-06) et avec **`kernel.suspended == False`** ($\Pi_0$ inactif).

### 7.5 — Retombée post-WORM unifiée (`≤ 50 ms`) & Matrice d'opposition
| Règle | Métrique | Seuil unifié | Sanction en Audit |
|---|---|---|---|
| `7.1.A` | Latence d'acquisition & engagement | `≤ 150 ms` | `ECHEC` (`ACQUISITION_LATENCY_EXCEEDED`) |
| `7.2.A` | Quorum complet & anti-Sybil | `4/4` clés distinctes | `ECHEC` (`QUORUM_INCOMPLETE` / `SYBIL`) |
| `7.3.A` | Signature par agent | ECDSA P-256 RFC 6979 low-S + PKI | `ECHEC` (`AGENT_SIGNATURE_INVALID` / `PKI`) |
| `7.4.A` | Retombée post-`fsync` WORM | `≤ 50 ms` (seuil unique) | Violation homéostasie (`H.3`) |
| `7.5.A` | Séparation IA / Souveraineté | Arbitre `ROOT` non-IA + `Π₀ = False` | `PermissionError` (`AI_FORBIDDEN_*` / `PI0_SUSPENSION_ACTIVE`) |

---

## 3. Section 8 (SGF-01) — Chaîne de Confiance Souveraine (PKI 3 Niveaux & Merkle WORM)

### 8.1 — Cryptographie pure stdlib (`ecdsa_p256.py`)
- Courbe **NIST P-256 (`secp256r1`)** en arithmétique projective jacobienne (zéro dépendance tiers, compatible `python -I` Session 0).
- **RFC 6979** (nonce déterministe HMAC-SHA256) + **canonicalisation low-S (BIP-62)** (`1 <= s <= N // 2`, rejet strict de toute malléabilité high-S).
- Export clé publique standard **SubjectPublicKeyInfo PEM** (`supela-public.pem`, préfixe DER 26 octets P-256 + 65 octets SEC1 non compressés `04 || X || Y`) et empreinte `SHA-256`.

### 8.2 — PKI hiérarchique à 3 niveaux & CRL signée
1. **`ROOT`** (humain/souverain non-IA, auto-signé) : signe `RUNTIME`, `SignedRevocationList` (CRL), `GENESIS` WORM et les scellements souverains `supela-gold.json`.
2. **`RUNTIME`** (hôte/Session 0 non-IA) : signe les certificats `EPHEMERAL` et les actes `FAILURE_AUDIT`.
3. **`EPHEMERAL`** (TTL borné `≤ 3600 s`, scopes restreints à `A12 | T5 | T6 | WORM_CHAIN`) : signe les attestations individuelles des agents.

Toute réutilisation de clé entre niveaux (`SYBIL_TIER_KEY_REUSE`), rôle `"ai"` sur `ROOT`/`RUNTIME`, expiration ou révocation sur CRL signée (avec contrôle anti-rollback `crl_version >= min_crl_version`) échoue en mode fermé.

### 8.3 — Double scellement WORM : Chaîne linéaire + Arbre de Merkle (RFC 6962)
Chaque ligne de `registry/supela-registry.jsonl` scelle :
- `sequence_index` continu (`0, 1, 2, ...`) ;
- `previous_act_hash` (`"0"*64` à l'index `0`) ;
- `act_hash = SHA256(previous_act_hash || "|" || canonical_json(payload))` ;
- `merkle_root` calculé sur les feuilles `SHA256(0x00 || act_hash_bytes)` et nœuds internes `SHA256(0x01 || left || right)` ;
- `timestamp_utc` monotone (`ts_N >= ts_{N-1}`) ;
- `signature_b64` ECDSA P-256.

Le fichier `supela-gold.json` inclut la **preuve d'inclusion Merkle** (`merkle_inclusion_proof`) et `verify_append_only_consistency` détecte toute troncature ou bifurcation (*split-view*).

---

## 4. Section 9 — Sur-Conformité (Au-delà des Lois & Normes) & Les 6 Non-Dits Complémentaires

### 4.1 — Matrice de traçabilité au-delà des référentiels

| Référentiel / Loi | Exigence standard | Garantie technique Supela (`v1.10.0`) | Test falsifiable |
|---|---|---|---|
| **EU AI Act / ISO 42001** | Supervision humaine procédurale | Exclusion cryptographique et structurelle des IA (`ROOT`/`RUNTIME`/arbitre), anti-blanchiment à vie, `sovereign_truth_established=false` sur le quorum IA | `test_10_ai_forbidden_from_sovereign_gold_seal_and_pi0_blocks_seal` |
| **ISO 27001 / SOC 2** | Revue périodique sur échantillons | Audit continu hors-ligne *zero-trust* via `verify_sovereign_bundle.py` sans aucun import interne | `test_11_...` & `test_12_standalone_verifier_zero_supela_kernel_imports_ast` |
| **SLSA L3+ / NIST SSDF** | Intégrité source/build | Chaîne d'exécution complète (`verify_execution_chain` + ACL Session 0 + anti-reparse + détection Confused Deputy CTO-12) | `TestCTO12MaterialEffectAndExecChain` |
| **eIDAS / SEC 17a-4 (WORM)** | Journal immuable & horodatage | Chaîne linéaire SHA-256 + arbre Merkle RFC 6962 + preuve d'inclusion + anti-rollback CRL + `fsync` + témoin externe indépendant ou `LOCAL_UNANCHORED` explicite | `test_04_...`, `test_06_...`, `test_07_...` |

### 4.2 — Les 6 Non-Dits Complémentaires verrouillés par CTO-13
1. **Anti-omission des échecs** : un échec de quorum consigne un acte `FAILURE_AUDIT` dans le registre WORM ; supprimer une ligne intermédiaire crée un trou détecté (`SEQUENCE_GAP_DETECTED`).
2. **Vérificateur externe sans import interne (`verify_sovereign_bundle.py`)** : zéro import de `supela_kernel` (vérifié par inspection AST) ; un tiers externe audite le paquet avec la seule stdlib Python.
3. **Révocation monotone & kill-switch $\Pi_0$** : `SignedRevocationList` anti-rollback (`CRL_ROLLBACK_DETECTED`) et blocage immédiat de tout scellement Gold si `kernel.suspended` (`Π₀`) ou une `REQUIRED_RULE` est suspendue.
4. **Honnêteté temporelle & ancre externe** : progression locale monotone (`WORM_TIMESTAMP_REGRESSION` si antidate), statut explicite `LOCAL_UNANCHORED` (`opposable_time_proven=false`) par défaut, et `EXTERNAL_WITNESS_VERIFIED` uniquement si cosigné par une clé témoin indépendante (jamais par `ROOT`, `RUNTIME` ou un agent).
5. **Rejet des « PASS » vides (*vacuous passes*)** : 0 fichier dans un manifeste, 0 test exécuté, ou registre vide échouent systématiquement (`VACUOUS_PASS_FORBIDDEN`).
6. **Clause d'honnêteté résiduelle (`unproven_assumptions`)** : chaque `supela-gold.json` et `supela_proof_envelope.json` porte obligatoirement les hypothèses hors-logiciel non prouvées (couche matérielle/BIOS/TPM, coercition physique du détenteur `ROOT`, absence d'exécution temps-constant du Python big-int contre les canaux auxiliaires locaux — nécessitant un HSM/TPM ou un hôte air-gapped pour une clé `ROOT` critique — et dépendance à l'horloge locale sous `LOCAL_UNANCHORED`).
