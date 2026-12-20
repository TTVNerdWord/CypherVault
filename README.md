# Cypher Vault

Offline encrypted text vault and cipher workbench for NewTerm 3 on jailbroken iOS.

**Download:** [Latest .deb release](https://github.com/TTVNerdWord/CypherVault/releases/latest)  
**Releases:** <https://github.com/TTVNerdWord/CypherVault/releases>  
**Package ID:** `com.nerdword.cyphervault`

## Install

1. On a rootless arm64 jailbreak (`/var/jb`), use NewTerm 3. Python 3 is the only package dependency; Sileo, Zebra, and APT install it automatically.
2. Download `com.nerdword.cyphervault_2.2.0_iphoneos-arm64.deb` from the latest release and copy it to your device.
3. Install it from a root NewTerm with `dpkg -i /path/to/com.nerdword.cyphervault_2.2.0_iphoneos-arm64.deb`, or open the `.deb` in Filza.
4. Run `cyphervault` as the `mobile` user. Do not run it as root or with `sudo`.

## Use

The first launch asks you to create a master password. Later launches unlock the existing vault with that password. There is no password recovery, and neither master nor individual passwords are stored.

The vault is saved at `/var/mobile/.cyphervault/vault.cv` by default. Exported cipher files go to `/var/mobile/Documents/CypherVault Exports`; set `CYPHER_EXPORT_DIR` to use another folder.

Use the numbered main menu to encrypt and save entries, decrypt text manually, unlock the vault, manage its password, read the audit log, or import and export `.cvshare` files. Vault contents are hidden until the master password is entered again. Use `cyphervault --help` for command-line options.

The vault is one authenticated encrypted file. Record passwords add a separate layer, and classical ciphers or encodings are workbench features rather than a substitute for vault encryption. Emergency wipe deletes an unlocked vault after one `y/N` confirmation.

## License

MIT. See [LICENSE](LICENSE).
