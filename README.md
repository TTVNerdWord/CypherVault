# Cypher Vault

Offline encrypted text vault and cipher workbench for NewTerm 3 on jailbroken iOS and Windows CMD.

**iOS download:** [Cypher Vault 1.0.0 for NewTerm 3](https://github.com/TTVNerdWord/CypherVault/releases/tag/v1.0.0)  
**Windows download:** [Cypher Vault for Windows](https://github.com/TTVNerdWord/CypherVault/releases/tag/v1.0.0-windows)  
**Releases:** <https://github.com/TTVNerdWord/CypherVault/releases>  
**Package ID:** `com.nerdword.cyphervault`

## Install

### NewTerm 3

1. On a rootless arm64 jailbreak (`/var/jb`), use NewTerm 3. Python 3 is the only package dependency; Sileo, Zebra, and APT install it automatically.
2. Download `com.nerdword.cyphervault_2.2.0_iphoneos-arm64.deb` from the iOS release and copy it to your device.
3. Install it from a root NewTerm with `dpkg -i /path/to/com.nerdword.cyphervault_2.2.0_iphoneos-arm64.deb`, or open the `.deb` in Filza.
4. Run `cyphervault` as the `mobile` user. Do not run it as root or with `sudo`.

### Windows CMD

1. Install Python 3.8 or newer from [python.org](https://www.python.org/downloads/) and enable **Add python.exe to PATH**.
2. Download `CypherVault-2.2.0-windows.zip` from the Windows release and extract it.
3. Run `cyphervault.cmd` in the extracted folder.

## Use

The first launch asks you to create a master password. Later launches unlock the existing vault with that password. There is no password recovery, and neither master nor individual passwords are stored.

| Platform | Default vault | Default export folder |
| --- | --- | --- |
| NewTerm 3 | `/var/mobile/.cyphervault/vault.cv` | `/var/mobile/Documents/CypherVault Exports` |
| Windows CMD | `%LOCALAPPDATA%\CypherVault\vault.cv` | `Documents\CypherVault Exports` in your user profile |

Set `CYPHER_EXPORT_DIR` to use another export folder. Use the numbered main menu to encrypt and save entries, decrypt text manually, unlock the vault, manage its password, read the audit log, or import and export `.cvshare` files. Vault contents are hidden until the master password is entered again. Use `cyphervault --help` on NewTerm or `cyphervault.cmd --help` on Windows for command-line options.

The vault is one authenticated encrypted file. Record passwords add a separate layer, and classical ciphers or encodings are workbench features rather than a substitute for vault encryption. Emergency wipe deletes an unlocked vault after one `y/N` confirmation.

## Why?
I had originally built the framework when making a project in early January, I simply decided to finish it should it bring any use to anyone, also just fun to make!

## License

MIT. See [LICENSE](LICENSE).
