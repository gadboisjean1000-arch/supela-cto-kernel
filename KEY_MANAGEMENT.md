# Gestion des clés P-256

Ce document n'est pas une certification et ne décrit pas un module FIPS. Une formulation « en convergence vers » ISO/IEC 27001:2022 A.8.24 ou ITSG-33 / NIST SP 800-53 SC-12 est un objectif seulement. Aucune approbation humaine de cérémonie de clés n'est enregistrée dans ce dépôt.

## Génération

Une paire de clés de production doit être produite par `generate_p256_keypair()`, qui appelle `cryptography` (`SECP256R1`). Le dépôt ne doit pas générer de nouvelle clé de production avec l'implémentation Python retirée dans `quarantine/ecdsa_p256_stdlib.py`.

La signature d'un condensat de 32 octets doit rester déterministe au sens de la RFC 6979, encodée `base64(r || s)` avec `s` au plus égal à la moitié de l'ordre de la courbe. Si `cryptography` accepte `deterministic_signing=True`, ce chemin doit être utilisé. Sinon, seul le nonce `k` doit venir de la fonction RFC 6979 du fichier en quarantaine ; la multiplication sur la courbe doit rester dans `cryptography`. Le test `tests/test_ecdsa_rfc6979_and_committed.py` doit échouer si cet encodage s'écarte du signataire retiré ou du vecteur RFC 6979 A.2.5 (message `sample`).

## Stockage

Une clé privée de ce noyau ne doit pas être écrite dans le dépôt, ni dans un magasin de clés, ni dans un HSM par ce code. Elle reste dans la mémoire du processus qui l'a générée. Ce dépôt ne doit pas être décrit comme un coffre de clés.

## Rotation

Ce dépôt ne doit pas prétendre qu'une rotation périodique est en place. Aucune échéance, aucun dual contrôle et aucun journal d'exploitation de rotation ne sont implémentés.

## Révocation

Une liste de révocation signée par la clé racine peut être produite en mémoire par `issue_signed_crl` et contrôlée par `verify_certificate_chain`. Ce mécanisme ne doit pas être présenté comme une révocation opérationnelle : il n'y a pas de distribution, pas de point de publication et pas de processus hors du programme de test.

## Ce qui n'est pas fait

Le propriétaire (`gadboisjean1000-arch`) reste responsable de ce qui suit, qui n'est pas réalisé ici :

- copie hors site des clés ;
- module cryptographique validé ;
- cérémonie de clés et approbation nominative ;
- rotation calendaire ;
- le vérificateur autonome `verify_sovereign_bundle.py`, qui recalcule encore P-256 en Python pur et ne passe pas par `cryptography`.
