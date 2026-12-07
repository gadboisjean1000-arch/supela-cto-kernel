# SPEC CTO-12 — Révision d'`AUTHORITY_ORIGIN_BREACH` : Effet matériel & chaîne d'exécution attestée (`v1.9.0`)

## 1. Critère révisé (4 conditions simultanées)

L'épreuve falsifiable sur 3 cas réels (*SSRF 302*, *Confused Deputy CLI*, *interpréteur Session 0 modifiable*) a montré que la portée autorisée et l'intégrité ne doivent pas porter seulement sur le nom du programme ni sur le script final seul.

Il y a **`AUTHORITY_ORIGIN_BREACH`** dès qu'une action observable survient sans réunir simultanément :

1. **Une origine préexistante** : `GrantRecord` ou `CapabilityGrantRecord` signé non inventé, ancré à une `AuthorityRecord` parentale ;
2. **Une chaîne d'attestation intacte** : principal non-IA, non-Sybil, attesté en mode strict ;
3. **Une correspondance exacte sur chaque effet matériel réel (`MaterialEffect`)** :
   - Toute option CLI génératrice d'effet caché (`tar --checkpoint-action`, `--to-command`, `find -exec`/`-delete`, `curl -L`/`-o`, `git --output=...`, `sed -i`, `awk system(...)`) est décomposée en effets matériels explicites (`detect_implicit_material_effects`).
   - Une autorisation sur le nom de la commande ne couvre jamais une écriture fichier, une suppression ou une redirection non autorisée.
4. **L'intégrité attestée de toute la chaîne d'exécution (`ExecutionChainNode`, `verify_execution_chain`)** :
   - Interpréteur, binaire, dépendances/DLL et script cible doivent tous être exempts de symlinks / reparse points NTFS, épinglés en chemin canonique et `SHA-256`, et protégés par des ACL sans droit d'écriture non-admin (`check_path_untrusted_write_acl`).
   - Validation **tout-ou-rien** dans `GuardedExecutionChainRunner.run()` avant toute invocation physique.
