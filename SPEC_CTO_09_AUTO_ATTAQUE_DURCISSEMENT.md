# SPEC CTO-09 — Auto-attaque BREAK-01 & Durcissement Session 0 (`v1.6.0`)

## 1. Contexte et méthodologie (`BREAK avant BUILD`)

CTO-09 corrige six angles morts concrets révélés par l'auto-attaque **BREAK-01** et l'inspection NTFS/Win32 de `supela_cto_kernel v1.5.0` et `supela_windows_boot` :

1. **Vecteur 1 — Contournement de `normalize_cmd_target` sans métacaractères shell** :
   - Blocage insensible à la casse des flags d'exécution dynamique par binaire :
     - PowerShell (`-EncodedCommand`, `-enc`, `-ec`, `-Command`, `-c`, `-e` et préfixes abrégés `-enc*`, `-encoded*`, `-comm*`),
     - Python (`-c`, `-c=...`),
     - CMD (`/c`, `/k`, `/c:...`, `/k:...`),
     - Git (`-c`, `-c=...`, `--exec-path`, `--upload-pack`, `--receive-pack`, `--output`, `--ext-diff`, `--git-dir`, `--work-tree`), tout en préservant `-C` majuscule pour le répertoire de travail,
     - Flags globaux (`--output`, `--ext-diff`, `--exec-path`, `--upload-pack`, `--receive-pack`).
   - Vérification optionnelle de l'exécutable (`verify_executable_pin`) par chemin absolu canonique et condensat `SHA-256`, sans reparse point.
   - `authorize_capability_call` applique également `check_dynamic_exec_flags` lorsque `domain == "cmd"` est appelé avec une cible textuelle sans `argv`.

2. **Vecteur 2 — Symlinks / Jonctions NTFS et mitigation TOCTOU (`GuardedFileSystem`)** :
   - `assert_no_reparse_or_symlink` inspecte chaque composant parent existant avec `os.path.islink()` et l'attribut Win32 `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400` via `GetFileAttributesW`).
   - `GuardedFileSystem.write_text` et `GuardedFileSystem.delete_file` vérifient la cible **avant** l'appel au Gate et **juste avant** la mutation physique.
   - **Limite épistémique honnête** : en Python stdlib sous Windows, ce double contrôle ferme les jonctions et liens symboliques existants et réduit la fenêtre de course, mais ne constitue pas une ouverture noyau `O_NOFOLLOW` atomique sur l'ensemble des répertoires parents.

3. **Vecteur 3 & 6 — Escalade locale en Session 0 (`NT AUTHORITY\SYSTEM`) et runtime Python utilisateur** :
   - Déploiement immuable optionnel sous `C:\ProgramData\Supela` (code noyau, code boot et runtime Python dédié hors `AppData\Local`), avec ACL NTFS verrouillées sur `*S-1-5-18` (`SYSTEM`) et `*S-1-5-32-544` (`Administrators`) en écriture, et `logs\` isolé sans accès utilisateur standard.
   - Garde ACL fail-closed dans `supela_boot_entry.ps1` : lorsqu'il s'exécute sous `S-1-5-18` (`SYSTEM`), le wrapper refuse de lancer Python si le code boot, le noyau ou `python.exe` est modifiable par un compte non-administrateur (sauf bascule explicite `-AllowDevUnsafeAcl`), lance Python en mode isolé (`-I`), et vérifie le manifeste boot `MANIFEST_BOOT_v0.6.sha256.json` en plus de `MANIFEST_v1.6.sha256.json`.

4. **Vecteur 4 — Protection stricte de la clé `HMAC-SHA256` (zéro fallback silencieux)** :
   - `SQLiteKernelStore` protège par défaut le secret HMAC via Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` avec `_DATA_BLOB`, entropie `SUPELA-CTO-KERNEL-HMAC-V1`, `CRYPTPROTECT_UI_FORBIDDEN`, et libération `LocalFree`), stocké sous `dpapi_hmac_secret_b64` (`hmac_storage_mode="dpapi"`).
   - Mode `hmac_secret` externe optionnel (`hmac_storage_mode="external"`), où aucun secret n'est écrit dans SQLite.
   - **Zéro fallback silencieux** : lorsque `require_dpapi=True` (défaut sur Windows et obligatoire au boot), tout échec DPAPI, toute corruption du blob ou toute présence de `hmac_secret_hex` en clair lève immédiatement `PersistenceTamperError`.
   - **Limite épistémique honnête** : DPAPI protège le secret au repos vis-à-vis des autres comptes Windows (et lie `C:\ProgramData\Supela\logs` au contexte `SYSTEM`), mais un processus exécuté avec les mêmes privilèges (`SYSTEM` / même utilisateur) conserve la capacité de déchiffrer DPAPI.

5. **Vecteur 5 — `GuardedGitRunner` et `GuardedPolicyGate`** :
   - Les deux wrappers exigent `AuthorityVerdict.ALLOW` **et** `verified_origin == True`, lèvent `AuthorityOriginBreach` sur tout refus ou flag interdit, utilisent une cible sans double préfixe alignée sur `HardenedSupelaKernel`, et imposent `shell=False`.
