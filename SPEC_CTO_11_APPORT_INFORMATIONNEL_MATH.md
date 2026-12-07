# SPEC CTO-11 — Apport informationnel mathématique & enveloppe de preuves (`v1.8.0`)

## 1. Principe

`INFORMATION (bits) ≠ VÉRITÉ ≠ PREUVE ≠ AUTORITÉ`

CTO-11 ajoute l'ensemble des mesures mathématiques valides de ce qu'une source ou une information apporte en plus au résultat, tout en conservant la séparation épistémique stricte de Supela :

1. **Théorie de l'information exacte (`information_gain.py`)** :
   -Validation stricte `validate_distribution` ($\ge 0$, somme $= 1$, rejet des `NaN`/`Inf` et clés vides).
   - Entropie de Shannon $H(X)$ en bits, divergence de Kullback-Leibler $D_{\text{KL}}(P \| Q)$ (fail closed sur support nul), divergence de Jensen-Shannon $\mathrm{JSD}(P \| Q) \in [0, 1]$ bit.
   - Information mutuelle conditionnelle $I(B; Y \mid A, C)$, redondance entre sources $I(A; B \mid C)$, excédent relationnel $\Delta I_{\text{surplus}} = I(A,B;Y \mid C) - \max(I(A;Y \mid C), I(B;Y \mid C))$ et synergie nette $\Delta I_{\text{synergie}} = I(A,B;Y \mid C) - (I(A;Y \mid C) + I(B;Y \mid C))$ sous **empreinte canonique identique** des conditions $C$ (`CONDITIONS_MISMATCH` sinon).
2. **Mise à jour bayésienne exacte (`bayesian_information_update`)** :
   - Postérieur exact, vraisemblance marginale (rejet de $P(e) = 0$), gain informationnel $D_{\text{KL}}(\text{postérieur} \| \text{prior}) \ge 0$, variation d'entropie $\Delta H = H_{\text{prior}} - H_{\text{post}}$ (pouvant être négative lors d'une réouverture), $\mathrm{JSD}$, facteur de Bayes $\mathrm{BF}(h; e)$ et poids d'évidence en bits $\log_2 \mathrm{BF}$.
3. **Pont noyau & signaux anti-collusion (`EVALUATE_INFORMATION_GAIN`)** :
   - `establishes_truth` vaut toujours `False`. Au mieux, le noyau enregistre une proposition `EMERGENT` (mode `relational`) ou `HYPOTHETICAL` (mode `bayesian`), jamais `ESTABLISHED` sans `SUBMIT_PROOF` non-IA.
   - Si deux sources/entités ont un gain marginal nul avec forte redondance ($I(B;Y \mid A, C) \approx 0$ et $I(A;B \mid C) > 0$), émission d'un signal `ZERO_MARGINAL_INFORMATION_GAIN` (`P-3`).
   - Les sources `REFUTED` sont exclues (`REFUTED_SOURCE_EXCLUDED_FROM_INFORMATION_GAIN`), tout en préservant leur trace dans l'historique ; $\Pi_0$ conserve l'ouverture épistémique sans ouvrir le `Gate`.
4. **Enveloppe de preuves & observables non mathématiques (`pack_envelope.py`, `envelope_schema_v1.json`)** :
   - Exécute en une commande la chaîne de vérification complète, lie chaque sortie par condensat `SHA-256`, calcule les observables mathématiques CTO-11 et expose explicitement les 6 dimensions non perceptibles aux mathématiques standard mais observables dans Supela (séparation épistémique, silences/angles morts capteurs, émergence sans diminution, exclusion IA & collusion `P-3`, capacité $\neq$ permission / Session 0, ouverture & réouverture sous $\Pi_0$).
