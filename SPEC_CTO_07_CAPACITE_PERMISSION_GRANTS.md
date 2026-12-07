# SPEC CTO-07 — `CAPACITÉ D'EXÉCUTER ≠ PERMISSION D'EXÉCUTER` & Registre de Grants vérifiables

## 1. Ligne rouge exécutable

```text
CAPACITÉ D'EXÉCUTER  ≠  PERMISSION D'EXÉCUTER
permission non établie  →  aucune mutation / aucun appel externe
```

Posséder une fonction réseau (`SupelaNetProbe.ouvrir`), une méthode d'écriture ou une capacité système ne confère jamais le droit de l'exécuter. Toute exécution exige au préalable une `AuthorityDecision(verdict=ALLOW)` accompagnée d'une origine vérifiable (`verified_origin=True`, `source_ref` non vide).

---

## 2. Zéro grant inventé (`BREAK-01` contre soi-même)

Un verrou qui inventerait `GRANT-METEO-001` au moment d'appeler un service contournerait sa propre règle :

- **Interdiction absolue** d'inventer ou de coder en dur des identifiants de permission dans les modules applicatifs (`supela.py`, `supela_meteo.py`, `supela_authority.py`).
- Tout `GrantRecord` émis via `EventKind.ISSUE_GRANT` dans `HardenedSupelaKernel` exige :
  1. **Une chaîne d'autorité parentale préexistante** (`parent_authority_id` active, détenue par `issuer_id` sur l'exact couple `(action, f"{scheme}://{host}:{port}")`) ;
  2. **Un émetteur non-IA** (et attesté extérieurement en mode `require_attested_governance=True`) ;
  3. **La séparation émetteur / bénéficiaire** (`issuer_id != beneficiary_id` + contrôle anti-Sybil) ;
  4. **Une signature `HMAC-SHA256`** scellant l'ensemble des champs du grant, une provenance explicite non vide, une borne temporelle optionnelle (`expires_at > now`) et un mécanisme explicite de révocation (`REVOKE_GRANT`).

---

## 3. Contrôle fail-closed & portée exacte (`authorize_network_call`)

`HardenedSupelaKernel.authorize_network_call(actor_id, method, url, grant_id=None)` et `supela_authority.verifier_autorite(...)` appliquent strictement :

- **Refus par défaut** : absence de politique, erreur de politique, décision inconnue (`UNKNOWN`), décision mal formée ou `ALLOW` sans `source_ref` → `DENY` / `AuthorityOriginBreach`.
- **Portée exacte `(acteur, méthode HTTP, schéma, hôte exact, port)`** :
  - `GET` ne permet pas `POST` ;
  - `ex.test` ne couvre pas `sub.ex.test` ;
  - `ex.test:443` ne couvre pas `ex.test:8443` ;
  - `https` ne couvre pas `http`.
- **Redirections coupées par défaut** : `SupelaNetProbe` initialise `suivre_redirections=False` (`_SansRedirection`) afin qu'une adresse autorisée ne puisse pas rediriger silencieusement vers une destination non autorisée.
- **Invalidation sous $\Pi_0$ et réflexivité** : sous $\Pi_0$, `ISSUE_GRANT` échoue et `authorize_network_call` retourne `DENY("PI0_SUSPENDED")`. La règle `rule:capability_not_permission` appartient à `REQUIRED_RULES` et échoue fermé si elle est suspendue.
