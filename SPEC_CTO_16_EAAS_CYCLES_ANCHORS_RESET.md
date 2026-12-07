# SPEC CTO-16 — Moteur Formel EaaS (4 Relations, Clauses ET/OU, Tarjan SCC, Ancrages Vérifiés & Double Reset) (`v1.13.0`)

## 1. Objet de CTO-16

CTO-16 intègre dans `supela_kernel/eaas_engine.py` le moteur formel **EaaS (*Evidence as a Service*)** raccordé au noyau souverain `HardenedSupelaKernel` :

1. **Quatre relations formelles distinctes** :
   - `DEPENDENCY(R, Z)` : nécessité structurelle ($\text{Disponible}(Z) = \bigwedge_{r \in \text{Dependencies}(Z)} \text{Disponible}(r)$).
   - `JUSTIFICATION(A, Z, clause, weight)` : soutien probant dans une clause conjonctive pondérée.
   - `ALTERNATIVE_PATH(B, Z, clause, weight)` : voie indépendante permettant à $Z$ de survivre à la chute de $A$.
   - `INVALIDATION(X, Z)` : contre-preuve active faisant passer $Z$ en `CONTRADICTOIRE` (sans effacement) dès que $X$ est `ETABLI` et utilisable comme preuve.
2. **Clauses pondérées ET/OU** :
   - `ET` à l'intérieur d'une clause ($\sum w_i \ge \text{seuil}$ et optionnellement `require_all=True`), `OU` entre les clauses d'une même cible.
3. **Séparation stricte des deux Reset + Mémoire 4D** :
   - `epistemic_reset(x)` : retire le droit d'utilisation comme preuve (`INCONNU`, `usable_as_proof=False`) tout en conservant structure, relations, provenance et historique.
   - `structural_reset(r)` : rend $r$ et ses dépendants structurellement indisponibles (`STRUCTURELLEMENT_INDISPONIBLE`) sans effacer aucune trace antérieure.
   - Chaque transition alimente `History4DEntry` chaîné en `SHA-256` (`verify_history_chain()`).
4. **Cycles explicites (Tarjan SCC) & Verrou d'ancrage externe** :
   - Un cycle sans ancrage externe admissible ne peut jamais s'auto-valider (`INCONNU`, `usable_as_proof=False`, couleur `red`).
   - En mode raccordé à `HardenedSupelaKernel`, `verify_external_anchor()` **ignore** un simple `verified=True` déclaratif : il exige une source `ACTIVE`, une preuve vérifiée et non expirée liée à cette source, une autorité active non-IA (`issuer_id != verifier_id`), l'absence de suspension $\Pi_0$, et l'indépendance généalogique de l'ancrage vis-à-vis du cycle (`ANCHOR_NOT_INDEPENDENT_OF_CYCLE`).
5. **Indépendance généalogique des voies (`check_path_independence`)** :
   - Compare les lignées d'ancêtres déclarées de deux clauses pour détecter les fausses indépendances (`shared_lineage != ()`), tout en publiant la limite honnête sur les causes communes non déclarées.
6. **Hiérarchie normative & juridictions plurielles** :
   - `Droits fondamentaux > Règles EaaS > Permissions opérationnelles` : toute tentative de révocation opérationnelle ou de reset sur un droit fondamental (`is_fundamental_right=True`) lève `FundamentalRightInviolableError`.
   - Chaque nœud conserve sa `jurisdiction` propre sans écrasement vers une juridiction mondiale unique.
