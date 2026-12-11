# SUP-RIR-ISO-01 — État probatoire et verrous

Auteur du cadre : Jean-François Gadbois.
Statut : DOSSIER DOCUMENTAIRE ; NON RATIFIÉ ; NON CERTIFIÉ.

## Éléments observés via GitHub

- Commit de la proposition : `3f74fff663fdab64d78a1c79c9804b2a8e5ed996`.
- Diff examiné : création de `docs/SUP-RIR-ISO-01.md`, 42 lignes ajoutées, aucune suppression.
- Commit de la procédure : `ccab6a67cd02275b868b93a88725dc004a30db2e`.
- Commit de trace : `be9e97c8facea9c9d1f8920b0a814b66bd45935f`.
- Trace de constat dans `docs/SUP-RIR-ISO-01-TRACE-20261211.md` : `2026-12-11T21:18:57Z`.

## Éléments non établis

- Tag signé avec la clé personnelle de l'auteur : NON ÉTABLI.
- Vérification cryptographique d'une signature de tag : NON ÉTABLIE.
- Exécution indépendante des huit épreuves RIR-01 à RIR-08 : NON ÉTABLIE.
- Attestation indépendante de l'identité et de la séparation des rôles : NON ÉTABLIE.
- Ratification humaine : NON ÉTABLIE.
- Normalisation ou certification ISO : NON ÉTABLIE.

## Verrous

1. Aucune signature ne doit être simulée ou attribuée à l'auteur sans sa clé.
2. Aucun résultat d'épreuve ne doit être marqué PASS sans exécution, sortie brute et provenance.
3. Une contradiction doit rester visible et ne donne aucun droit supplémentaire au réseau contestant.
4. Aucun changement de statut canonique avant évaluation indépendante et autorisation humaine authentifiable.

## Suite de validation

Le détenteur de la clé signe le commit source avec un tag annoté signé et publie le tag. Un évaluateur distinct vérifie `git tag -v`, reproduit RIR-01 à RIR-08 et signe son rapport. L'autorité humaine habilitée décide ensuite, avec portée et réserves explicites. Ce texte ne prétend pas que ces étapes ont eu lieu.
