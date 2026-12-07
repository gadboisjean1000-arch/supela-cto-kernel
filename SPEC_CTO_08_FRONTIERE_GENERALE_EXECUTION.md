# SPEC CTO-08 — Frontière générale d'exécution fail-closed (`fs`, `cmd`, `git`, `policy`)

## 1. Principe

La règle `CAPACITÉ D'EXÉCUTER ≠ PERMISSION D'EXÉCUTER` s'étend au-delà des appels réseau à l'ensemble des frontières critiques de Supela :

- **`fs`** (`fs:write`, `fs:delete`) via `GuardedFileSystem` ;
- **`cmd`** (`cmd:exec`) via `GuardedCommandRunner` ;
- **`git`** (`git:push`, `git:commit`, …) via `authorize_capability_call` ;
- **`policy`** (`policy:update`, …) via `authorize_capability_call`.

---

## 2. Invariants CTO-08

1. **Zéro grant inventé et origine parentale obligatoire** : tout `CapabilityGrantRecord` émis via `ISSUE_CAPABILITY_GRANT` requiert une `AuthorityRecord` parentale active (`parent_authority_id`) détenue par `issuer_id` sur l'exact couple `(action, f"{domain}:{target}")`, un émetteur non-IA (attesté en mode strict), une séparation émetteur/bénéficiaire (anti-Sybil) et une signature `HMAC-SHA256`.
2. **Normalisation anti-traversée de chemin (`fs`)** :
   - `normalize_fs_target` résout canoniquement le chemin et rejette les octets NUL / chaînes vides.
   - `fs_target_within_scope` utilise `Path.is_relative_to(...)` lorsque `allow_subpaths=True`, empêchant toute traversée `..` ou confusion de préfixe (`/safe/dir` vs `/safe/dir_evil`).
   - Une permission `fs:write` ne permet pas `fs:delete`.
3. **Normalisation anti-injection (`cmd`)** :
   - `normalize_cmd_target(argv)` rejette toute chaîne brute ou métacaractère shell (`;`, `|`, `&`, `` ` ``, `$(`, `>`, `<`, `\n`, `\r`) et lie la permission aux arguments exacts.
4. **Aucune exécution avant autorisation positive** : `GuardedFileSystem` et `GuardedCommandRunner` lèvent `AuthorityOriginBreach` avant d'appeler `writer`, `deleter` ou `runner` dès que la décision n'est pas `ALLOW` avec `verified_origin=True`.
5. **Révocation, TTL, $\Pi_0$, réflexivité & persistance SQLite WAL** : `REVOKE_CAPABILITY_GRANT`, expiration, retour arrière d'horloge, $\Pi_0$ et suspension de `rule:capability_not_permission` font échouer la frontière en mode fermé.
