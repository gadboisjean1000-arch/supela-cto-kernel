# Sauvegarde du dépôt

Ce document n'est pas une certification. Une formulation « en convergence vers » ISO/IEC 27001:2022 A.8.13 ou ITSG-33 / NIST SP 800-53 CP-9 est un objectif seulement.

## Ce qui doit être fait

Le workflow `.github/workflows/backup.yml` doit produire un `git bundle` de toutes les références présentes dans le clone, en calculer le SHA-256, puis, dans le même job, vérifier ce bundle, le cloner et comparer le SHA de `HEAD` à celui du clone d'origine. Le bundle et son condensat doivent être déposés comme artefact GitHub, conservé 90 jours. Le workflow doit pouvoir être lancé à la main et doit aussi partir une fois par semaine.

## Ce qui ne doit pas être affirmé

Cette copie ne doit pas être présentée comme une sauvegarde hors site. Elle ne doit pas être présentée comme une sauvegarde chiffrée. L'artefact reste sur l'infrastructure GitHub, chez le même fournisseur que le dépôt d'origine.

Une copie hors site, chiffrée, sous la maîtrise du propriétaire, n'existe pas dans ce dépôt. Cet écart reste à la charge du propriétaire (`gadboisjean1000-arch`). Aucune approbation de mise en œuvre hors site n'est enregistrée ici.
