# SPEC CTO-17 : Frontière Unicode Déterministe, Squelette UTS #39 & DLQ SHA-256 (`v1.14.0`)

**Statut :** Extension opérationnelle CTO-17 (`supela_kernel/unicode_guard.py`) — Fond intact.  
**Auteur / mandant :** Jean-François Gadbois  

## 1. Six verrous déterministes à la frontière d'entrée

1. **Décodage UTF-8 strict et bornes anti-DoS** : rejet immédiat de tout octet invalide (`INVALID_UTF8_STRICT`), plafonds de caractères et d'octets, et plafond de marques combinantes consécutives (`Mn` $\le 2$, anti-Zalgo).
2. **Porte de catégories Unicode *fail-closed*** : rejet de `Cf` (`U+200B`, `U+202E` *Trojan Source*), `Cc` (hors `\n\r\t` en texte libre), `Cs`, `Co`, `Cn`, et rejet ciblé de `No` (`¼`, `⁵`, `³`).
3. **Quatre profils fermés** (`Profile`) :
   - `TECHNICAL_ASCII` : `^[A-Za-z0-9._/-]+$` et interdiction de `..`.
   - `MULTILINGUAL_ID` : `NFC`, rejet des décompositions de compatibilité (`<font>`, `<super>`, `<fraction>`), règle *Single-Script* (`Éléphant`, `café`, `Москва`, `þorn` autorisés ; `Gоogle` et `Mоscow` rejetés).
   - `MATH_EXPRESSION` : **n'applique jamais `NFKC`** (évite la distorsion `¼⁵` $\rightarrow$ `1⁄45`, facteur `22,7556`) et rejette `No`.
   - `FREE_TEXT_SAFE` : `NFC`, filtrage `Cf`/`Cc` dangereux et plafond `Mn`.
4. **Squelette canonique & idempotence** : `compute_skeleton` (`NFD -> CONFUSABLES_MAP -> NFKC -> casefold -> NFD`) avec contrôle systématique $C(C(x)) = C(x)$ avant toute décision `ALLOW`.
5. **DLQ chaînée en SHA-256 (`CanonicalEntityStore`)** : `UNIQUE(canonical_skeleton)` contre les doublons silencieux et table `quarantine_dlq` chaînée sans stockage de texte brut non fiable (`verify_quarantine_chain`).
6. **Assainissement au point fixe** : `sanitize_fixed_point` (`while prev != current`, borne `max_iter`, `FixedPointLimitError`) contre les balises imbriquées (`<scr<script>ipt>`).

## 2. Pont noyau et bus adversarial

- `UnicodeGuardedSupelaKernel` protège `HardenedSupelaKernel` (`apply_event`, `evaluate_gate`, `execute_action`, `authorize_capability_call`) et garantit l'invariance exacte de `kernel.state_hash()` sur toute attaque rejetée.
- `UnicodeGuardedAdversarialBus` protège `AdversarialEvidenceBus.publish_claim` (CTO-10) avant toute insertion sur le bus.

## 3. Limites honnêtes

La table `CONFUSABLES_MAP` embarquée reste volontairement bornée aux homoglyphes courants multi-alphabets (cyrillique, grec, arménien, cherokee, phonétique, romain) afin d'éviter toute dépendance externe ; les contrôles de *Single-Script* et les décompositions `<...>` complètent cette couverture de façon déterministe sur la version Unicode embarquée par l'interpréteur Python.
