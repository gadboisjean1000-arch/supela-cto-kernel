# Politique de sécurité

Ce dépôt ne porte **aucune certification**. Il ne déclare pas la conformité à ISO/IEC 27001, à ITSG-33, ni à un autre référentiel. Une mention « en convergence vers » un cadre, si elle apparaît ailleurs, est un objectif seulement : ce n'est pas une attestation.

## Signaler une vulnérabilité

Ne pas ouvrir d'issue publique pour une faille.

Le canal prévu est le signalement privé GitHub de **ce** dépôt (Private Vulnerability Reporting / Security Advisories) :

<https://github.com/gadboisjean1000-arch/supela-cto-kernel/security/advisories/new>

Si ce formulaire n'accepte pas le rapport, le signalement privé n'est pas activé sur le dépôt. Aucune autre adresse privée n'est publiée ici. N'ouvrez pas d'issue publique pour contourner cela : le mainteneur doit activer lui-même Private Vulnerability Reporting.

Un mainteneur unique accuse réception sous **7 jours**. Il n'y a pas de délai garanti de correction : le suivi dépend de la gravité et de la disponibilité de cette personne.

## Versions prises en charge

| Version | Correctifs de sécurité |
| --- | --- |
| 1.15.0 (`main`) | envisagés |
| 1.14.0 | non prises en charge |
| versions antérieures | non prises en charge |

La CI exerce CPython 3.10, 3.11, 3.12, 3.13, 3.14 et 3.15 sur Windows, bibliothèque standard uniquement. Ce n'est pas une matrice de certification.

## Périmètre

Noyau local. Ce dépôt ne publie pas de service hébergé ; cette politique ne couvre pas un serveur.
