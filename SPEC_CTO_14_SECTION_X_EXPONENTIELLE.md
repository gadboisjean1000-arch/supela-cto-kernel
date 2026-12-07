# SPEC CTO-14 — Section X Exponentielle Réelle (`v1.11.0`) : Merkle-DAG, STARK/FRI Goldilocks, Consistance $O(\log n)$, Témoins Anti-Équivocation & Vérificateur RFC 3161

## 1. Principe directeur (`Rendre vrai, sans aucune exagération`)

Avant CTO-14, la « Section X Exponentielle » n'existait que sur le papier avec des affirmations non implémentées ou fausses (ZK-STARK absent, Merkle-DAG absent, coût `O(1)` général faux, « réseau maillé mondial » non construit, « auto-certification » contraire à CTO-06/CTO-10).

CTO-14 (`v1.11.0`) **implémente réellement** les briques mathématiques et distribuées de Section X en Python stdlib pur (`section_x_exponential.py`) et publie **exactement** leurs complexités et leurs limites :

| Capacité | Implémentation réelle CTO-14 | Complexité / Scope exact |
|---|---|---|
| **Merkle-DAG adressé par contenu** | `MerkleDAG`, `DagNode` (`MERKLE_DAG_V1`), vérification DFS 3 couleurs anti-cycles | Acyclicité + intégrité stricte des parents |
| **Consistance WORM RFC 6962** | `build_merkle_consistency_proof` / `verify_merkle_consistency_proof` (Section 2.1.2 `SUBPROOF`) | **$O(\log n)$** hashes entre $m$ et $n$ ; vérification complète du registre en **$O(n)$** |
| **Preuve transparente STARK / FRI** | AIR cubique sur corps **Goldilocks** $\mathbb{F}_p$ ($p = 2^{64} - 2^{32} + 1$), NTT/INTT radix-2, coset blowup `8`, $\deg(Q) < 2N$, pliage FRI jusqu'au degré `0`, Fiat-Shamir SHA-256 | Zéro *trusted setup*, post-quantique basé sur hachage ; solidité explicite `2 * num_queries` bits (et note honnête $\mathbb{F}_{p^2}$ / $\ge 50$ requêtes pour $\ge 100$ bits) |
| **Réseau maillé anti-équivocation** | `MeshWitnessNode` + `MeshWitnessNetwork` (`t-of-m`), détection *split-view* (`EquivocationFraudProof`) | Scope déclaré honnêtement : **`LOCAL_MULTI_NODE_VERIFIED`** par défaut (`MULTI_HOST_DISTRIBUTED` uniquement avec $\ge 2$ hôtes distants distincts) |
| **Checkpoint de taille constante** | `ConstantSizeCheckpoint` (`verify_constant_size_checkpoint`) | **$O(1)$** en taille et temps de vérification par rapport à la taille $n$ de l'historique WORM |
| **Horodatage externe RFC 3161** | `verify_rfc3161_tstinfo_der` (parseur ASN.1 DER `TSTInfo` pur stdlib, OID SHA-256 `2.16.840.1.101.3.4.2.1`) | Vérification réelle du `messageImprint` DER |
| **Indépendance vs Auto-certification** | `zero_vendor_dependency = True` et **`self_certification_forbidden = True`** | Zéro dépendance éditeur tiers, tout en interdisant à la clé `Root` de se témoigner elle-même (CTO-06 / CTO-10) |

---

## 2. Spécification mathématique détaillée

### 2.1 — Merkle-DAG (`DagNode`, `MerkleDAG`)
Chaque nœud est identifié par :
$$\text{cid} = \text{SHA256}(\text{"MERKLE\_DAG\_V1|"} \parallel \text{canonical\_json}(\{\text{node\_type}, \text{parents}, \text{payload}\}))$$
- Tout parent manquant à l'insertion est rejeté (`DAG_DANGLING_PARENT`).
- `MerkleDAG.verify()` recalcule tous les `cid` et exécute un parcours en profondeur à 3 couleurs (`0/1/2`) pour rejeter tout cycle (`DAG_CYCLE_DETECTED`).

### 2.2 — Preuves de consistance RFC 6962 en $O(\log n)$
Entre deux instantanés de tailles $1 \le m \le n$ et racines $R_m, R_n$ :
- La preuve `SUBPROOF(m, D[0:n], true)` comporte au plus $\lceil \log_2 n \rceil + 1$ condensats SHA-256.
- Un nœud témoin (`MeshWitnessNode`) n'ayant que $(m, R_m)$ vérifie la continuité append-only vers $(n, R_n)$ sans télécharger les $n$ actes passés, en **$O(\log n)$** hachages.

### 2.3 — Preuve STARK / FRI transparente sur Goldilocks ($p = 2^{64} - 2^{32} + 1$)
- **Corps premier** : $p = 2^{64} - 2^{32} + 1$, générateur multiplicatif $g = 7$, sous-groupe d'évaluation $H$ d'ordre $N$ ($N$ puissance de 2 $\ge 8$).
- **Contrainte AIR cubique** ancrée à `anchor_digest_hex` (racine Merkle WORM) :
  - $s_0 = \text{SHA256}(\text{anchor})[:8] \bmod p$
  - $s_{t+1} = s_t^3 + c_t \pmod p$ pour $t = 0 \dots N-2$.
- **Polynôme de composition sur coset** $D = \{7 \cdot \omega_M^j\}$ ($M = 8N$, disjoint de $H$) :
  $$Q(x) = \alpha_0 \frac{T(x) - s_0}{x - 1} + \alpha_1 \frac{T(x) - s_{N-1}}{x - \omega_N^{N-1}} + \alpha_2 \frac{T(\omega_N x) - T(x)^3 - C(x)}{(x^N - 1) / (x - \omega_N^{N-1})}$$
  Puisque $\deg(T) \le N - 1$ et $\deg(Z_{\text{trans}}) = N - 1$, on a exactement **$\deg(Q) < 2N$** lorsque toutes les contraintes sont satisfaites.
- **Pliage FRI** : $\log_2(2N)$ tours de pliage quadratique $f_{\text{next}}(x^2) = f_{\text{even}}(x^2) + \beta_r f_{\text{odd}}(x^2)$ réduisent $Q(x)$ à une constante exacte `final_constant` sur le domaine final de taille `blowup`, vérifiée sur `num_queries` ouvertures Fiat-Shamir avec preuves d'inclusion Merkle RFC 6962.

#### 2.3.1 — Budget exact des degrés & Optimisation Montgomery `batch_inv`
| Polynôme / Contrainte | Degré maximal | Remarque exacte |
|---|---|---|
| Trace $T(x)$ & Constantes $C(x)$ | $\le N - 1$ | Interpolés via INTT sur $H$ d'ordre $N$ |
| Termes frontières $b_0(x), b_1(x)$ | $\le N - 2$ | Division exacte par $(x - 1)$ et $(x - \omega_N^{N-1})$ |
| Numérateur cubique $T(\omega_N x) - T(x)^3 - C(x)$ | $\le 3N - 3 < 3N$ | S'annule sur $N - 1$ points de $H$ |
| Dénominateur de transition $Z_{\text{trans}}(x)$ | $N - 1$ | $(x^N - 1) / (x - \omega_N^{N-1})$ |
| Quotient $q_{\text{trans}}(x)$ et composition $Q(x)$ | $\le 2N - 2 < 2N$ | Taux Reed-Solomon FRI : $\rho = 2 / \text{blowup} = 1/4$ |

**Optimisation `batch_inv`** : au lieu de $4M$ inversions modulaires par preuve AIR et $M/2$ par tour FRI, `batch_inv` applique l'astuce de Montgomery (1 inversion modulaire + $3(k - 1)$ multiplications par vecteur), réduisant le coût d'inversion à $3$ inversions pour tout le domaine AIR et $1$ inversion par tour de pliage FRI.

### 2.4 — Témoins Anti-Équivocation, Checkpoint $O(1)$ et RFC 3161 DER
- **Anti-équivocation** : si un producteur tente de présenter deux racines distinctes à la même taille $n$ ou une transition violant `verify_merkle_consistency_proof`, `MeshWitnessNode` émet une **`EquivocationFraudProof`** signée ECDSA P-256 (`SPLIT_VIEW_EQUIVOCATION_DETECTED`).
- **Anti-Sybil & Anti-auto-certification** : `MeshWitnessNetwork` rejette toute clé dupliquée (`SYBIL_WITNESS_KEY_REUSE`) et interdit à la clé `Root` de faire partie des témoins (`SELF_CERTIFICATION_FORBIDDEN`).
- **Checkpoint $O(1)$** : `ConstantSizeCheckpoint` ne contient que la racine courante, `dag_head_cid`, `stark_proof_sha256`, la signature `Root` et les cosignatures des témoins — sa taille et son temps de vérification restent invariants que l'historique contienne $8$ ou $256$ actes.
- **Parseur RFC 3161 ASN.1 DER** : `verify_rfc3161_tstinfo_der` valide directement la structure TLV ASN.1 `TSTInfo` (version `1`, OID `policy`, `AlgorithmIdentifier` SHA-256 `2.16.840.1.101.3.4.2.1`, `hashedMessage` 32 octets, `serialNumber`, `GeneralizedTime`).

---

## 3. Architecture Unifiée SGF-01 (Sections H → 7 → 8 → X)

| Section | Rôle dans le cycle Supela | Module exécutable | Vérification automatisée |
|---|---|---|---|
| **Section H** | Silence Souverain, homéostasie, coupure $\Pi_0$, garde d'exécution & Session 0 | `kernel_v2_hardened.py`, `execution_boundary.py`, `effect_chain_guard.py`, `persistence.py` | `CTO-01..CTO-12` (`run_cto_audit.py`) |
| **Section 7** | Hyper-Éveil réflexe ($\le 150\,\text{ms}$ acq., $\le 50\,\text{ms}$ retombée), Swarm 4/4 fail-closed, anti-omission `FAILURE_AUDIT` | `sgf01_swarm.py` (`SGF01SwarmCoordinator`), `windows/sgf01_swarm_eval.ps1` | `CTO-13` (`test_cto_13_sgf01_swarm_and_pki.py`) |
| **Section 8** | PKI 3 niveaux (`ROOT → RUNTIME → EPHEMERAL`), ECDSA P-256 RFC 6979 low-S, CRL monotone, WORM Merkle, vérificateur externe sans import | `ecdsa_p256.py`, `verify_sovereign_bundle.py` | `CTO-13` + Étape 8 `verify_all_supela.py` |
| **Section X** | `MerkleDAG` anti-cycle, consistance $O(\log n)$, STARK/FRI Goldilocks (`batch_inv`), témoins Mesh anti-split-view, checkpoint $O(1)$, RFC 3161 DER | `section_x_exponential.py`, `verify_sovereign_bundle.py --section-x-bundle` | `CTO-14` (`test_cto_14_section_x_exponential.py`) + Étape 9 `verify_all_supela.py` |
