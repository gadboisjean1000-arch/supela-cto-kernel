# Supela CTO Kernel (`v1.15.0`)

Noyau minimal exécutable vérifiant le système de référence transversal de Supela :

- `Source ≠ Vérité ≠ Preuve ≠ Autorité ≠ Action`
- `Passé conservé ≠ Passé aux commandes`
- `Séparer sans préjuger du résultat`
- `Ouverture maximale des possibles + Frontière stricte sur l'établi`
- `L'origine conserve sa provenance, mais elle ne possède pas le devenir`
- `Π₀ préserve l'ouverture sans décider la vérité`
- `Émergence relationnelle ≠ insuffisance individuelle` (`R(A,B) ⊬ A < B`, `R(A,B) ⊬ B < A`)
- `Le troisième est ce que la relation rend observable sans devenir l'une de ses origines`
- Critère réfutable sous conditions identiques $C$ : $P(A,B,R \mid C) \setminus (P(A \mid C) \cup P(B \mid C)) \neq \emptyset$
- `Droits fondamentaux > Règles EaaS > Permissions opérationnelles` ; `Reset(x) = RetraitDuDroitDePreuve(x) ≠ Effacement(x)` ; `Reset épistémique ≠ Reset structurel`

## Pipeline exécutable

```text
Événement → État → Δ → Γ → Π₀ → Gate → Décision → Trace
```

## Périmètre vérifié

1. **CTO-01 (Témoin de base — 10/10)** :
   - Autorisation nominale, révocation de permission, réfutation de source, conflit entre 3 IA, blocage $\Pi_0$, conservation stricte de l'historique ($\text{Historique}(S) = \text{Historique}(S_\perp)$), retrait d'autorité/permission, idempotence de $\Pi_0$, et $\Delta(S, S_\perp) = \{\text{Autorité}, \text{Permission}, \text{Action}, \text{Suspension}\}$.
2. **CTO-02 (`BREAK avant BUILD` — 8 vecteurs + Réflexivité)** :
   - `NaiveSupelaKernel` (`v0.1`) passe CTO-01 (10/10) tout en cédant sur les 8 attaques `GHOST-01..GHOST-08`.
   - `HardenedSupelaKernel` (`v1.0`) bloque les 8 attaques (`Gate = DENY` ou `ExecutionRejectedError`), ainsi que la suspension/révision réflexive de ses propres règles (`Supela contre Supela`).
3. **CTO-03 (Durcissement production & intégration réelle)** :
   - **Concurrence (`RLock`)** : exécution unique garantie sous course critique de 10 threads et course $\Pi_0$ vs exécution.
   - **TTL & Horloge** : expiration bornée des `ProofRecord` et `GateDecision`, rejet d'anomalie de retour arrière d'horloge.
   - **Anti-Sybil** : empreinte de clé `PrincipalRecord` empêchant la collusion de rôles distincts sous une même clé, plus mode registre strict (`require_registered_principals=True`) et révocation.
   - **Persistance SQLite WAL anti-tamper** (`SQLiteKernelStore`) : état, décisions consommées, suspension $\Pi_0$ et chaîne de hachage `Trace` vérifiés au redémarrage (`PersistenceTamperError` en cas d'altération).
   - **Pont `SupelaEngine`** (`sync_epistemic_engine_to_kernel`) : synchronise les observations et conclusions de `supela_windows_boot/supela/engine.py` ; lorsqu'un capteur passe `DISCREDITED`, la preuve est invalidée et `Gate` bascule en `DENY` tout en conservant $O = O$.
4. **CTO-04 (Frontière épistémique & Provenance d'émergence — `v1.1.0`)** :
   - **Séparation en 5 statuts** (`EpistemicStatus`) : `POSITED`, `FORMULATED`, `EMERGENT`, `HYPOTHETICAL`, `ESTABLISHED` ; interdiction d'enregistrer ou dériver directement en `ESTABLISHED` (*pas de magie rétroactive*).
   - **Franchissement de frontière (`PROMOTE_PROPOSITION`)** : exige une preuve vérifiée, non expirée, issue d'une source `ACTIVE`, avec vérificateur indépendant de l'origine (`verifier_id not in origin_ids`) et contrôle anti-Sybil.
   - **Émergence multi-provenance & non-propriété du devenir** : une proposition émergente accepte plusieurs provenances et `origin_ids` sans `SourceRecord` unique ; `DERIVE_PROPOSITION` hérite la provenance des parents de façon immuable sans consentement de l'origine ni octroi d'autorité.
   - **Ouverture sous $\Pi_0$ & Réouverture** : $\Pi_0$ suspend le pouvoir opérationnel sans altérer ni fermer l'espace des propositions ; `REFUTE_SOURCE` et `CONTEST_PROPOSITION` rouvrent une proposition `ESTABLISHED` vers `HYPOTHETICAL` tout en conservant provenance et historique. `rule:epistemic_boundary` échoue fermé si suspendue.
5. **CTO-05 (Émergence relationnelle sans diminution des parties — `v1.2.0`)** :
   - **Critère réfutable sous conditions identiques $C$** (`SPEC_CTO_05_EMERGENCE_RELATIONNELLE.md`, `relational_emergence.py`) : rejette `E > A + B` et vérifie $P(A,B,R \mid C) \setminus (P(A \mid C) \cup P(B \mid C)) \neq \emptyset$ sous empreinte canonique identique (`CONDITIONS_MISMATCH` sinon).
   - **Autonomie, non-diminution & zéro héritage silencieux** : `Relation ≠ identité`, contrôle anti-Sybil entre membres, aucun retrait ni copie d'autorité/permission/preuve entre $A$, $B$ et $R(A,B)$.
   - **Frontière épistémique & pont `SupelaEngine`** : un témoin produit au plus une proposition `EMERGENT`, exige un vérificateur indépendant des membres au `Gate`, se rouvre en cas de contre-épreuve ou `CONTEST_RELATION`, préserve l'ouverture sous $\Pi_0$, et vérifie `rule:relational_emergence` en réflexivité.
6. **CTO-06 (Frontière de gouvernance IA, attestation & signaux `P-3` — `v1.3.0`)** :
   - **Exclusion dure des IA (`SPEC_CTO_06_GOUVERNANCE_IA_ATTESTATION.md`)** : une IA ne peut jamais être `issuer_id`, `verifier_id`, participant à `LIFT_PI0` ni attestateur (`AI_FORBIDDEN_AS_*`), avec verrou anti-blanchiment de `principal_id` et `key_fingerprint` (`AI_ROLE_LAUNDERING_FORBIDDEN`).
   - **Mode strict d'attestation (`require_attested_governance=True`)** : ferme le contournement par omission de `role="ai"` en exigeant une attestation tierce non-IA, non-Sybil et non auto-attestée.
   - **Détection honnête de collusion (`CollusionSignal` → `P-3`)** : `provider_id` et `model_family` restent déclaratifs (jamais une preuve d'indépendance) ; `independence_attested` vaut `False` pour les paires IA ; les signaux `SAME_PROVIDER_DECLARED`, `SAME_MODEL_FAMILY_DECLARED`, `IDENTICAL_POSSIBILITY_SPACE` et `SYNCHRONIZED_AI_OPINION_BURST` sont journalisés et transférables vers `SupelaEngine` (`sync_collusion_signals_to_engine`), avec règle réflexive `rule:ai_governance_boundary`.
7. **CTO-07 (`CAPACITÉ D'EXÉCUTER ≠ PERMISSION D'EXÉCUTER` & Grants vérifiables — `v1.4.0`)** :
   - **Registre de grants signés (`SPEC_CTO_07_CAPACITE_PERMISSION_GRANTS.md`, `ISSUE_GRANT`, `REVOKE_GRANT`)** : zéro grant inventé ; chaque `GrantRecord` exige une chaîne `parent_authority_id` active détenue par l'émetteur sur l'exact `(action, scheme://host:port)`, un émetteur non-IA, une signature HMAC-SHA256, et échoue sous $\Pi_0$ ou révocation.
   - **Frontière réseau fail-closed (`authorize_network_call` & `supela_paquet`)** : portée exacte `(actor, method, scheme, host, port)`, redirections HTTP coupées par défaut (`suivre_redirections=False`), `rule:capability_not_permission` dans `REQUIRED_RULES`, et pont direct `KernelGrantPolicy` pour `SupelaNetProbe` (`self.ouvrir()` jamais appelé sur refus).
8. **CTO-08 (Frontière générale d'exécution `fs`, `cmd`, `git`, `policy` — `v1.5.0`)** :
   - **Garde générale (`SPEC_CTO_08_FRONTIERE_GENERALE_EXECUTION.md`, `execution_boundary.py`)** : `ISSUE_CAPABILITY_GRANT`, `REVOKE_CAPABILITY_GRANT`, `authorize_capability_call`, `GuardedFileSystem` (`fs:write`, `fs:delete` avec normalisation anti-traversée `is_relative_to`) et `GuardedCommandRunner` (`cmd:exec` avec rejet des métacaractères shell).
   - **Audit unifié (`verify_all_supela.py`)** : exécute en une commande les manifestes, `run_cto_audit.py`, `supela_paquet` + contrôle `<= 100` lignes/module, et `supela_windows_boot`.
9. **CTO-09 (Auto-attaque BREAK-01 & Durcissement Session 0 — `v1.6.0`)** :
   - **Commandes & exécutables (`execution_boundary.py`)** : blocage insensible à la casse des flags d'exécution dynamique (`-EncodedCommand`/`-enc`/`-Command` PowerShell, `-c` Python, `/c`/`/k` CMD, `-c`/`--output`/`--ext-diff`/`--exec-path` Git) sans faux positifs sur `-C` ou `--check-*`, plus `verify_executable_pin` (chemin absolu + `SHA-256`).
   - **Jonctions NTFS & reparse points (`GuardedFileSystem`)** : `assert_no_reparse_or_symlink` (`islink()` + `FILE_ATTRIBUTE_REPARSE_POINT` `0x0400`) vérifié avant le Gate et juste avant mutation.
   - **DPAPI strict (`persistence.py`)** : chiffrement Windows DPAPI réel (`_DATA_BLOB`, `CryptProtectData`/`CryptUnprotectData` + `LocalFree`), **zéro fallback silencieux HMAC en clair** (`PersistenceTamperError` immédiat en mode `require_dpapi=True`), et mode `hmac_secret` externe non persisté.
   - **Gouvernance `git` & `policy` (`GuardedGitRunner`, `GuardedPolicyGate`)** : exigence stricte `ALLOW` + `verified_origin=True`, blocage des flags git dangereux, `shell=False`.
   - **Session 0 (`supela_windows_boot`)** : manifeste boot `MANIFEST_BOOT_v0.9.sha256.json`, garde ACL fail-closed sous `NT AUTHORITY\SYSTEM`, exécution `python -I`, et déploiement immuable `C:\ProgramData\Supela`.
10. **CTO-10 (Bus adversarial inter-IA & anti-collusion vérifiable — `v1.7.0`)** :
   - **Séparation confrontation / validation (`SPEC_CTO_10_BUS_ADVERSARIAL_INTER_IA.md`, `adversarial_bus.py`)** : `AdversarialEvidenceBus` exige un mandat pré-enregistré par un non-IA, des `CommandEvidence` hashées en `SHA-256`, une quarantaine anti-injection (`sanitize_claim_for_challenger`), une ré-exécution indépendante (`reexecuted=True`) et bloque tout `CLAIM` non contesté.
   - **Signaux de collusion `P-3` & arbitrage humain exclusif** : comparaison stricte des hashes par commande (`CONVERGENT_EVIDENCE_UNVERIFIED_BY_HUMAN` vs `DIVERGENT_ESCALATED`), signaux `UNEXPLAINED_RHETORICAL_CONVERGENCE`, `IDENTICAL_SUMMARY_PHRASING`, `CORRELATED_MODEL_PAIR`, chaînage SQLite WAL append-only vérifié, et arbitrage exclusif non-IA (`arbitrate_by_human` → `SUBMIT_PROOF`).
11. **CTO-11 (Apport informationnel mathématique & enveloppe de preuves — `v1.8.0`)** :
   - **Calcul exact en bits (`SPEC_CTO_11_APPORT_INFORMATIONNEL_MATH.md`, `information_gain.py`)** : entropie de Shannon, divergence KL, Jensen-Shannon (`JSD`), information mutuelle conditionnelle $I(B; Y \mid A, C)$, synergie/redondance sous conditions $C$ identiques (`CONDITIONS_MISMATCH` sinon), mise à jour bayésienne exacte, facteur de Bayes et poids d'évidence (`WoE`), avec `Information (bits) != Verite != Preuve != Autorite` et alerte `ZERO_MARGINAL_INFORMATION_GAIN` (`P-3`).
   - **Enveloppe unifiée en une commande (`pack_envelope.py`, `envelope_schema_v1.json`)** : exécute l'audit complet, scelle les condensats bruts (`CommandEvidence`), publie les observables mathématiques CTO-11 et explicite les dimensions non perceptibles aux mathématiques standard mais accessibles à Supela (`python pack_envelope.py --output supela_proof_envelope.json`).
12. **CTO-12 (Révision d'`AUTHORITY_ORIGIN_BREACH` : Effet matériel & chaîne d'exécution attestée — `v1.9.0`)** :
   - **Portée sur l'effet matériel (`SPEC_CTO_12_EFFET_MATERIEL_CHAINE_EXECUTION.md`, `effect_chain_guard.py`)** : `detect_implicit_material_effects` expose les effets cachés de *Confused Deputy* CLI (`tar --checkpoint-action`, `--to-command`, `find -exec`/`-delete`, `curl -L`/`-o`, `git --output=...`, `sed -i`, `awk system(...)`) et exige un grant spécifique sur chaque `MaterialEffect`.
   - **Intégrité complète de la chaîne (`verify_execution_chain`, `GuardedExecutionChainRunner`)** : chaque nœud (`interpreter`, `binary`, `dependency`, `script`) doit être sans reparse point/symlink, épinglé en chemin + `SHA-256`, et exempt de droit d'écriture non-admin (`check_path_untrusted_write_acl`), avec évaluation atomique tout-ou-rien avant invocation.
13. **CTO-13 (Unification SGF-01 Sections 7 & 8, Swarm 4/4 fail-closed, PKI 3 niveaux & 6 Non-Dits — `v1.10.0`)** :
   - **Cryptographie & PKI pure stdlib (`SPEC_CTO_13_SGF01_SWARM_CHAINE_CONFIANCE.md`, `ecdsa_p256.py`)** : ECDSA NIST P-256 RFC 6979 + BIP-62 low-S, SPKI PEM (`supela-public.pem`), PKI 3 niveaux (`ROOT -> RUNTIME -> EPHEMERAL`), et `SignedRevocationList` anti-rollback.
   - **Swarm 4/4 fail-closed & Merkle WORM (`sgf01_swarm.py`, `verify_sovereign_bundle.py`)** : zéro fallback `PASS`, rejet des passes vides (`VACUOUS_PASS_FORBIDDEN`), déclencheur non-circulaire `EV-AUDIT`, consignation `FAILURE_AUDIT` anti-omission + RFC 6962 Merkle proofs, séparation IA/non-IA au scellement Gold (`kernel.suspended == False`), clause honnête `unproven_assumptions`, et vérificateur externe autonome sans import interne (`verify_sovereign_bundle.py`).
14. **CTO-14 (Section X Exponentielle réelle — `v1.11.0`)** :
   - **Merkle-DAG, STARK/FRI Goldilocks, $O(\log n)$ & $O(1)$ Mesh (`SPEC_CTO_14_SECTION_X_EXPONENTIELLE.md`, `section_x_exponential.py`)** : `MerkleDAG` anti-cycle, preuves de consistance RFC 6962 en $O(\log n)$, preuve transparente STARK/FRI sur Goldilocks $2^{64}-2^{32}+1$ (zéro *trusted setup*, solidité explicite), témoins `t-of-m` anti-équivocation (`EquivocationFraudProof`, `LOCAL_MULTI_NODE_VERIFIED`), checkpoint $O(1)$ sans auto-certification (`self_certification_forbidden=True`), et parseur ASN.1 DER RFC 3161.
15. **CTO-15 (Extension $\mathbb{F}_{p^2}$ $\ge 100$ bits STARK/FRI & Client TSA RFC 3161 CTO-07 — `v1.12.0`)** :
   - **Option A ($\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 - 7)$)** (`SPEC_CTO_15_FP2_STARK_AND_RFC3161_TSA.md`, `generate_stark_fri_fp2_proof`, `_sx_verify_stark_fp2`) : défis Fiat-Shamir 128 bits, `num_queries=52`, PoW `12` bits (`116` bits conjecturés $\ge 100$, borne Johnson prouvée publiée).
   - **Option B (Client TSA RFC 3161 fail-closed)** (`rfc3161_client.py`) : génération/validation `TimeStampReq`/`TimeStampResp` DER (`CMS SignedData` / `TSTInfo` + `nonce`), verrou CTO-07 obligatoire, coupure SSRF 302 (`_NoRedirectHandler`), et déclaration explicite `cms_signature_verified=False`.
16. **CTO-16 (Moteur Formel EaaS : 4 Relations, Clauses ET/OU, Tarjan SCC, Ancrages Vérifiés & Double Reset — `v1.13.0`)** :
   - **Séparation structurelle vs épistémique (`SPEC_CTO_16_EAAS_CYCLES_ANCHORS_RESET.md`, `eaas_engine.py`)** : `DEPENDENCY` vs `JUSTIFICATION` vs `ALTERNATIVE_PATH` vs `INVALIDATION`, clauses pondérées ET/OU (`threshold`, `require_all`), et séparation stricte `epistemic_reset` vs `structural_reset` avec historique 4D chaîné en SHA-256 (`verify_history_chain`).
   - **Cycles Tarjan & Verrou d'ancrage externe** : zéro auto-validation cyclique ; en mode noyau raccordé, un ancrage externe exige source `ACTIVE`, preuve vérifiée non expirée, autorité active non-IA, absence de $\Pi_0$, et indépendance généalogique vis-à-vis du cycle.
   - **Indépendance des voies, droits fondamentaux & juridictions plurielles** : `check_path_independence` détecte les lignées partagées, `FundamentalRightInviolableError` protège les droits fondamentaux, et l'export d'audit JSON/Markdown publie les limites honnêtes.
17. **CTO-17 (Frontière Unicode Déterministe, Squelette UTS #39, DLQ SHA-256 & Pont Opérationnel — `v1.14.0`)** :
   - **Six verrous déterministes (`SPEC_CTO_17_UNICODE_GUARD_DLQ.md`, `unicode_guard.py`)** : décodage UTF-8 strict + plafond `Mn <= 2`, rejet `Cf/Cc/Cs/Co/Cn/No`, 4 profils fermés (`TECHNICAL_ASCII`, `MULTILINGUAL_ID`, `MATH_EXPRESSION` sans `NFKC`, `FREE_TEXT_SAFE`), idempotence $C(C(x))=C(x)$, assainissement au point fixe (`sanitize_fixed_point`).
   - **DLQ chaînée SHA-256 & Ponts Noyau/Bus** : `CanonicalEntityStore` (`UNIQUE(canonical_skeleton)` + `quarantine_dlq`), `UnicodeGuardedSupelaKernel` (invariance de `kernel.state_hash()` sous attaques Unicode/homoglyphes) et `UnicodeGuardedAdversarialBus` (CTO-10).
18. **CTO-18 (BARRAGE-0 — verrou d'incidence de reconnaissance du zéro — `v1.15.0`)** :
   - **Contrat (`supela_kernel/barrage_zero.py`)** : `Incidence(A, X, D, t) = 0 ⇒ Propagation = Recalcul = Charge = 0` — une incidence nulle prouvée n'autorise aucune propagation, aucun recalcul, aucune charge. Trois états disjoints : `ZERO` (incidence nulle **prouvée dans la base et la portée courantes** — le politique autorise d'y rester, le zéro n'affirme jamais l'absence de toute justification réelle), `UNKNOWN` (justification non trouvée — fail-closed, jamais converti en `ZERO`), `PROVEN` (justification démontrée). Le zéro est indexé sur une portée `(attaque, cible, domaine, state_version)` : il n'est jamais intrinsèque ; tout changement d'état force une réévaluation.
   - **18 tests (`tests/test_cto_18_barrage_zero.py`) & vérification tierce (`verify_cto18.py`)** : un auditeur sans dépendance externe vérifie les hachages scellés (`MANIFEST_CTO18.sha256.json`, `SUPELA-CTO18-BARRAGE-0-v0.4`) puis rejoue la suite ; `--full` exerce les 205 tests du noyau.

## Commandes de vérification

```powershell
python -m unittest discover -s tests -v
python run_cto_audit.py
python seal_manifest.py --verify
python -s -E -m supela_kernel.sgf01_swarm --self-demo --output-dir .\tmp_bundle
python -I verify_sovereign_bundle.py --bundle-dir .\tmp_bundle
python -s -E -m supela_kernel.section_x_exponential --self-demo --output-dir .\tmp_secx
python -I verify_sovereign_bundle.py --section-x-bundle .\tmp_secx\section_x_bundle.json
python -s -E -m supela_kernel.rfc3161_client --loopback-demo
python -s -E -m supela_kernel.eaas_engine --self-demo --output-dir .\tmp_eaas
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\Supela\supela_windows_boot\windows\supela_prod_status.ps1"
```

## Audit tiers et dépôts siblings

Vérification complète en une commande (manifeste scellé CTO-18 + rejeu des tests) :

```bash
python verify_cto18.py          # manifeste CTO-18 + rejeu CTO-18 (18 tests)
python verify_cto18.py --full   # manifeste CTO-18 + suite complète (205 tests)
```

Cinq tests de pont sont sautés par défaut car ils dépendent de dépôts siblings non
vendus dans ce checkout (`supela_windows_boot`, `supela_paquet` — dépôts privés du
propriétaire). Si vous y avez accès, clonez-les côte à côte avec ce dépôt :

```bash
# depuis le dossier parent de supela-cto-kernel
git clone <URL_PRIVEE>/supela_windows_boot.git
git clone <URL_PRIVEE>/supela_paquet.git
```

Les tests cherchent `../supela_windows_boot` et `../supela_paquet/supela/supela.py`
relativement à la racine du dépôt. Un auditeur tiers sans accès à ces dépôts privés
obtient 200 tests exécutés + 5 skips annotés (chaque `self.skipTest(...)` porte sa
raison dans `tests/`) ; `verify_cto18.py --full` reste vert.

## Signature des tags

Les tags de version sont signés GPG. Empreinte de la clé de signature :

```
3864 1AF4 280A A1CA 2E0C  1A49 1B3C 85CA BF94 A84A
Wheeppp <256003290+gadboisjean1000-arch@users.noreply.github.com>
```

Vérification par un tiers : `git verify-tag v0.2`, puis comparer l'empreinte
ci-dessus à une source indépendante (keyserver ou canal séparé).

Ancres indépendantes de la clé de signature :

- `https://keys.openpgp.org` — recherche par adresse :
  `gadboisjean1000@gmail.com` (UID vérifié par courriel)
- `https://github.com/gadboisjean1000-arch.gpg` — clés GPG publiées
  par GitHub, liées au compte vérifié
