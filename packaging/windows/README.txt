Cypher Vault 2.2.0 for Windows CMD
==================================

Requirements
------------
Python 3.8 or newer from https://www.python.org/downloads/.
During installation, enable "Add python.exe to PATH".

Start
-----
Double-click cyphervault.cmd, or open Command Prompt in this folder and run:

    cyphervault.cmd

The first run asks you to create a master password. Later runs ask for that
same password to unlock the vault.

Your vault
----------
By default the encrypted vault is stored at:

    %LOCALAPPDATA%\CypherVault\vault.cv

The vault is one authenticated encrypted file. Record text, cipher keys,
names, folders, audit history, and individual passwords are not written to
disk in plaintext. The master and individual passwords are never saved.

There is no password recovery or backdoor. If you forget the master password,
the vault cannot be decrypted.

Useful options
--------------
    cyphervault.cmd --help
    cyphervault.cmd --version
    cyphervault.cmd --vault-dir "D:\Private\CypherVault"

Portable cipher files
---------------------
Import / Export can export chosen entries or the whole vault to a `.cvshare`
file in Documents\CypherVault Exports by default. Export lets you choose the
cipher or stack that encrypts the file itself; the key(s) are not stored in
the file. Use "Read cipher file" to see an entry without saving it, or "Import
into vault" to add its entries. Send the file key(s) separately.

To start with a fresh vault, exit the app and move or delete vault.cv from
the vault folder. Do not edit the file by hand.

Security notes
--------------
- Vault encryption uses PBKDF2-HMAC-SHA256 with 600,000 iterations, an
  HMAC-SHA256-based keystream, and encrypt-then-MAC authentication.
- Record-level individual passwords add a separate authenticated layer.
  Viewing, changing, removing, renaming, moving, flag changes, and deletion of
  a protected entry require the current individual password.
- Entering Vault, Audit Log, or Import / Export asks for the master password
  again. The main menu does not list record names.
- Single-use entries are deleted after a successful view. Immune entries
  cannot be deleted until their immune flag is cleared.
- The classical cipher and encoding options are a workbench feature, not a
  replacement for the vault encryption. XOR, Morse, Camouflage, and the
  classical ciphers should not be treated as secure encryption by themselves.
- Five failed unlock attempts close the app. This is a local UI limit, not a
  defense for an offline copy of the vault; use a strong unique password and
  secure the device.
- A stale unlocked session will not overwrite a vault file changed by another
  session. Reopen the vault if that happens.
- Emergency wipe is for an unlocked vault: main-menu `4` then one `y/N` confirmation
  deletes it immediately and overrides record immune flags, with no second
  password prompt. Its overwrite is best-effort; flash storage or filesystem
  snapshots may retain old blocks. There are no built-in backups or rollback
  protection.
- The old v16 vault folder is not read by this version. Its format was not
  authenticated and could expose metadata, so it is intentionally separate.
