# SPEC CTO-15 — Extension $\mathbb{F}_{p^2}$ ($\ge 100$ bits STARK/FRI) & Client TSA RFC 3161 Fail-Closed (`v1.12.0`)

## 1. Objet de CTO-15 (`Option A + Option B`)

CTO-14 (`v1.11.0`) avait explicitement publié deux limites honnêtes :
1. Les défis Fiat-Shamir dans le corps de base Goldilocks-64 ($\mathbb{F}_p$, $p = 2^{64} - 2^{32} + 1$) et 24 requêtes plafonnaient la solidité à 48 bits conjecturés.
2. Le parseur RFC 3161 était limité à l'inspection locale de `TSTInfo`, sans client réseau `TimeStampReq`/`TimeStampResp` soumis à la frontière CTO-07.

CTO-15 (`v1.12.0`) lève ces deux limites en Python stdlib pur, tout en conservant la transparence sur les bornes prouvées vs conjecturées et sur le périmètre CMS.

---

## 2. Option A — Extension Quadratique $\mathbb{F}_{p^2}$ & STARK/FRI $\ge 100$ bits

### 2.1 — Corps d'extension $\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 - 7)$
- Puisque $7$ est générateur de $\mathbb{F}_p^*$ ($7^{(p-1)/2} \equiv -1 \pmod p$), $u^2 - 7$ est irréductible sur $\mathbb{F}_p$.
- Chaque défi Fiat-Shamir $(\alpha_0, \alpha_1, \alpha_2, \beta_r) \in \mathbb{F}_{p^2}$ porte **128 bits** d'entropie algebrique.
- Les inversions de domaine restent effectuées dans $\mathbb{F}_p$ via `batch_inv` (Montgomery), et `fp2_batch_inv` fournit l'inversion vectorisée dans $\mathbb{F}_{p^2}$ via la norme $N(a_0 + a_1 u) = a_0^2 - 7 a_1^2$.

### 2.2 — Paramètres de solidité publiés (`SUPELA:STARK_FRI_FP2:v2`)
Avec les valeurs par défaut (`trace_len=16`, `blowup=8`, $\rho = 1/4$, `num_queries=52`, `pow_bits=12`) :
- **Solidité requêtes conjecturée** : $52 \times \log_2(1/\rho) = 104\text{ bits}$.
- **Grinding Proof-of-Work (`_mine_pow_nonce`)** : $+12\text{ bits}$ $\implies$ **`conjectured_total_soundness_bits = 116 bits`** ($\ge 100$ bits).
- **Borne prouvée (Johnson)** : explicitement publiée en parallèle (`proven_johnson_bound_bits = num_queries + pow_bits = 64`), sans jamais confondre borne prouvée et borne conjecturée.
- **Vérification hors-ligne sans import** : `_sx_verify_stark_fp2` dans `verify_sovereign_bundle.py` vérifie l'intégralité de la preuve $\mathbb{F}_{p^2}$ (PoW, Merkle $\mathbb{F}_{p^2}$ sur 16 octets, quotient AIR, pliages FRI et constante finale) sans aucun import `supela_kernel`.

---

## 3. Option B — Client TSA RFC 3161 Réseau Fail-Closed (CTO-07)

Dans `supela_kernel/rfc3161_client.py` :
1. **Verrou CTO-07 obligatoire** : `request_rfc3161_timestamp()` appelle d'abord `kernel.authorize_network_call(actor_id=..., method="POST", url=tsa_url, grant_id=...)`. Sans grant valide, sous $\Pi_0$ ou après révocation, `AuthorityOriginBreach` est levée **avant toute ouverture de socket**.
2. **Défense SSRF `302` (`_NoRedirectHandler`)** : toute redirection HTTP 3xx lève `AuthorityOriginBreach("RFC3161_REDIRECT_FORBIDDEN")`.
3. **Encodage & Validation ASN.1 DER RFC 3161 / CMS** :
   - Émet un `TimeStampReq` DER (`version=1`, `MessageImprint` SHA-256 `2.16.840.1.101.3.4.2.1`, `nonce` aléatoire 62 bits anti-rejeu, `certReq=TRUE`).
   - Parse `TimeStampResp` DER (`PKIStatusInfo.status ∈ {0, 1}`, CMS `ContentInfo` `1.2.840.113549.1.7.2`, `SignedData`, `encapContentInfo` `1.2.840.113549.1.9.16.1.4` `id-ct-TSTInfo`).
   - Vérifie `messageImprint` **et** `nonce` via `verify_rfc3161_tstinfo_der(..., expected_nonce=...)`.
4. **Honnêteté résiduelle CMS** : `RFC3161AnchorReceipt` publie explicitement `cms_signature_verified=False` et `verification_scope="RFC3161_IMPRINT_AND_NONCE_VERIFIED_CMS_CHAIN_OFFLINE_UNCHECKED"` tant qu'un magasin de certificats X.509/PKIX complet n'est pas raccordé pour valider la chaîne CMS du TSA tiers.
