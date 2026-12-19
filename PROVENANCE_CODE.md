# Provenance du code Supela-K3-Ω

**Auteur et bâtisseur d'origine du projet : Jean-François Gadbois.**

Cette attribution au projet ne signifie pas que chaque ligne de code a été écrite par la même personne. L'auteur de chaque changement reste celui documenté dans l'historique Git, avec ses limites d'authentification.

## Règle opérationnelle
- Conserver les auteurs, dates, commits, fichiers et licences d'origine.
- Ne jamais réécrire l'historique pour remplacer l'auteur d'une contribution.
- Rattacher les contributions nouvelles à leurs propres auteurs et références.
- Traiter les modifications normatives comme propositions distinctes tant que l'autorité d'origine n'est pas authentifiée.
- En cas de décès établi ou d'absence durable d'autorité authentifiable, préserver et transmettre le canon historique sans promotion autonome.
- Vérifier les métadonnées déclaratives par `python -m unittest tests.test_origin_provenance`; ce test n'est ni une certification d'identité ni un scellement WORM.

## Fichiers
- `CITATION.cff` : attribution bibliographique déjà présente dans le dépôt.
- `supela_kernel/origin_provenance.py` : déclaration lisible par machine.
- `PACTE_ORIGINE_TRANSMISSION.md` : clause et règle de transmission.
- `tests/test_origin_provenance.py` : contrôle de non-régression documentaire.

**Statut : candidat technique, sans promotion canonique.**
