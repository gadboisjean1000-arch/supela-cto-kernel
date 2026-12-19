# Politique de sécurité

Ce dépôt ne doit pas être présenté comme certifié. Il ne doit pas être déclaré conforme à ISO/IEC 27001, à ITSG-33, à FIPS, ni à un autre référentiel. Une mention « en convergence vers » un cadre, si elle apparaît ailleurs, doit être lue comme un objectif seulement : ce n'est pas une attestation.

## Signaler une vulnérabilité

Une faille ne doit pas être ouverte dans une issue publique.

Le signalement doit passer par le canal privé GitHub de **ce** dépôt (Private Vulnerability Reporting / Security Advisories) :

<https://github.com/gadboisjean1000-arch/supela-cto-kernel/security/advisories/new>

Si ce formulaire n'accepte pas le rapport, le signalement privé n'est pas activé sur le dépôt. Aucune autre adresse privée ne doit être inventée à partir de ce fichier. Une issue publique ne doit pas servir de contournement : le mainteneur doit activer lui-même Private Vulnerability Reporting.

Un mainteneur unique doit accuser réception sous **7 jours**. Il ne doit pas être inféré de ce délai qu'un correctif est garanti : le suivi dépend de la gravité et de la disponibilité de cette personne.

## Versions prises en charge

| Version | Correctifs de sécurité |
| --- | --- |
| 1.15.0 (`main`) | envisagés |
| 1.14.0 | ne doit pas être présentée comme prise en charge |
| versions antérieures | ne doivent pas être présentées comme prises en charge |

La CI doit exercer CPython 3.10, 3.11, 3.12, 3.13, 3.14 et 3.15 sur Windows. Cette matrice ne doit pas être lue comme une certification. La signature P-256 de production dépend de `cryptography`, épinglé dans `requirements.lock`.

## Périmètre

Noyau local. Ce dépôt ne publie pas de service hébergé ; cette politique ne couvre pas un serveur.
