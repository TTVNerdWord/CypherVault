#!/usr/bin/env python3
"""Cypher Vault 2: a local encrypted text vault and cipher workbench.

Windows CMD and NewTerm 3 run this exact Python file. The platform-specific
files are only small launchers.

Security notes:
- The vault is one authenticated, encrypted file. No record data, names,
  folders, cipher keys, audit entries, or password hashes are stored outside it.
- Vault encryption uses PBKDF2-HMAC-SHA256 and an HMAC-SHA256-based keystream
  with encrypt-then-MAC authentication. This construction uses only Python's
  standard library so the same file runs on Windows and iOS.
- Optional individual record passwords wrap that record's key material inside
  the vault with a separate authenticated password envelope. Changing or
  removing one requires the current individual password.
- The classical ciphers are a separate workbench feature. They are not what
  protects the vault on disk.
"""

from __future__ import annotations

import base64
import binascii
import copy
import datetime as dt
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import string
import struct
import sys
import tempfile
import textwrap
import time
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


APP_NAME = "Cypher Vault"
VERSION = "2.2.0"
SCHEMA = 2

OUTER_MAGIC = b"CVLT"
RECORD_MAGIC = b"CVR2"
PSK_MAGIC = b"CVPS"
OUTER_AAD = b"CVLT:vault-binding:v1"
RECORD_AAD_PREFIX = b"CVR2:record-binding:v1:"
PSK_AAD = b"CVPS:seal-binding:v1"
SHARE_ARMOR = "CYPHERVAULT-SHARE 2"
SHARE_FORMAT = 2
SHARE_EXTENSION = ".cvshare"
MAX_SHARE_BYTES = 32 * 1024 * 1024
ENVELOPE_VERSION = 1
KDF_ITERATIONS = 600_000
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 5_000_000
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32
KEY_LEN = 32
PAD_BLOCK = 4096
MAX_VAULT_BYTES = 128 * 1024 * 1024
MIN_PASSWORD_LENGTH = 8
MAX_AUDIT_ENTRIES = 1000
DEFAULT_IDLE_TIMEOUT = 900


class VaultError(Exception):
    """Base class for errors that should be shown to the user."""


class FormatError(VaultError):
    """The vault or an envelope is malformed."""


class AuthenticationError(VaultError):
    """Password authentication or integrity verification failed."""


class CipherError(VaultError):
    """A cipher input or key is invalid."""


class IndividualPasswordError(VaultError):
    """A record's individual password is missing or incorrect."""


class ShareFileError(VaultError):
    """A portable cipher file is invalid or could not be unlocked."""


class _ExportCancelled(Exception):
    """Internal signal: the user backed out of cipher-file encryption."""


class VaultConflict(Exception):
    """The vault changed on disk after this session opened it."""


@dataclass
class SessionStats:
    encrypted: int = 0
    decrypted: int = 0

    def summary(self) -> str:
        return f"This session: {self.encrypted} encrypted, {self.decrypted} decrypted"


# ---------------------------------------------------------------------------
# Terminal helpers
# ---------------------------------------------------------------------------


class Term:
    def __init__(self) -> None:
        self.color = (
            sys.stdout.isatty()
            and not os.environ.get("NO_COLOR")
            and os.environ.get("TERM", "") != "dumb"
        )
        if os.name == "nt" and self.color:
            # Enables virtual-terminal processing in modern Windows consoles.
            os.system("")
        self.clear_enabled = bool(sys.stdout.isatty()) and not os.environ.get(
            "CYPHER_NO_CLEAR"
        )

    def paint(self, text: str, code: str) -> str:
        if not self.color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def cyan(self, text: str) -> str:
        return self.paint(text, "96")

    def green(self, text: str) -> str:
        return self.paint(text, "92")

    def red(self, text: str) -> str:
        return self.paint(text, "91")

    def yellow(self, text: str) -> str:
        return self.paint(text, "93")

    def bold(self, text: str) -> str:
        return self.paint(text, "1")

    def clear(self) -> None:
        if self.clear_enabled:
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()


# ---------------------------------------------------------------------------
# Authenticated password envelopes
# ---------------------------------------------------------------------------


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _pad_payload(raw: bytes) -> bytes:
    if len(raw) > 0xFFFFFFFF:
        raise VaultError("Payload is too large.")
    total = 4 + len(raw)
    target = max(PAD_BLOCK, ((total + PAD_BLOCK - 1) // PAD_BLOCK) * PAD_BLOCK)
    return len(raw).to_bytes(4, "big") + raw + b"\x00" * (target - total)


def _unpad_payload(padded: bytes) -> bytes:
    if len(padded) < PAD_BLOCK or len(padded) % PAD_BLOCK != 0:
        raise FormatError("Invalid padded payload length.")
    length = int.from_bytes(padded[:4], "big")
    if length > len(padded) - 4:
        raise FormatError("Invalid padded payload size.")
    raw = padded[4 : 4 + length]
    if any(padded[4 + length :]):
        raise FormatError("Invalid padding.")
    return raw


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=KEY_LEN
    )


def _derive_subkeys(master_key: bytes) -> Tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"CV/2/enc", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"CV/2/mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    for counter in range((length + 31) // 32):
        blocks.append(
            hmac.new(
                enc_key,
                b"CV/2/stream" + nonce + counter.to_bytes(8, "big"),
                hashlib.sha256,
            ).digest()
        )
    return b"".join(blocks)[:length]


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _make_header(magic: bytes, salt: bytes, iterations: int) -> bytes:
    return magic + bytes([ENVELOPE_VERSION]) + struct.pack(">I", iterations) + salt


def _encode_envelope(
    master_key: bytes,
    salt: bytes,
    iterations: int,
    body: bytes,
    magic: bytes,
    aad: bytes = b"",
) -> bytes:
    header = _make_header(magic, salt, iterations)
    nonce = secrets.token_bytes(NONCE_LEN)
    enc_key, mac_key = _derive_subkeys(master_key)
    ciphertext = _xor_bytes(body, _keystream(enc_key, nonce, len(body)))
    tag = hmac.new(mac_key, header + nonce + ciphertext + aad, hashlib.sha256).digest()
    return header + nonce + ciphertext + tag


def _parse_envelope(blob: bytes, expected_magic: bytes) -> Tuple[bytes, bytes, int, bytes, bytes, bytes]:
    fixed = 4 + 1 + 4 + SALT_LEN
    if len(blob) < fixed + NONCE_LEN + TAG_LEN:
        raise FormatError("Encrypted data is too short.")
    if blob[:4] != expected_magic:
        raise FormatError("Encrypted data has an unsupported format.")
    if blob[4] != ENVELOPE_VERSION:
        raise FormatError("Encrypted data has an unsupported version.")
    iterations = struct.unpack(">I", blob[5:9])[0]
    if not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise FormatError("Encrypted data has invalid key-derivation parameters.")
    header = blob[:fixed]
    salt = blob[9:fixed]
    rest = blob[fixed:]
    nonce = rest[:NONCE_LEN]
    ciphertext = rest[NONCE_LEN:-TAG_LEN]
    tag = rest[-TAG_LEN:]
    return header, salt, iterations, nonce, ciphertext, tag


def _decode_envelope(
    blob: bytes,
    master_key: bytes,
    expected_magic: bytes,
    padded: bool,
    aad: bytes = b"",
) -> bytes:
    header, _salt, _iterations, nonce, ciphertext, tag = _parse_envelope(
        blob, expected_magic
    )
    enc_key, mac_key = _derive_subkeys(master_key)
    expected_tag = hmac.new(
        mac_key, header + nonce + ciphertext + aad, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise AuthenticationError("Incorrect password or damaged data.")
    body = _xor_bytes(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))
    return _unpad_payload(body) if padded else body


def encrypt_blob(
    plaintext: bytes,
    password: str,
    magic: bytes,
    iterations: Optional[int] = None,
    padded: bool = True,
    aad: bytes = b"",
) -> bytes:
    if not password:
        raise VaultError("A non-empty password is required.")
    if iterations is None:
        iterations = KDF_ITERATIONS
    if not (MIN_KDF_ITERATIONS <= iterations <= MAX_KDF_ITERATIONS):
        raise VaultError("Invalid key-derivation parameters.")
    salt = secrets.token_bytes(SALT_LEN)
    master_key = _derive_key(password, salt, iterations)
    body = _pad_payload(plaintext) if padded else plaintext
    return _encode_envelope(master_key, salt, iterations, body, magic, aad)


def decrypt_blob(
    blob: bytes,
    password: str,
    magic: bytes,
    padded: bool = True,
    aad: bytes = b"",
) -> bytes:
    if not password:
        raise AuthenticationError("Incorrect password or damaged data.")
    header, salt, iterations, _nonce, _ciphertext, _tag = _parse_envelope(blob, magic)
    del header
    master_key = _derive_key(password, salt, iterations)
    return _decode_envelope(blob, master_key, magic, padded, aad)


def validate_new_password(password: str, label: str = "Password") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise VaultError(f"{label} must be at least {MIN_PASSWORD_LENGTH} characters.")


def secure_equals(left: str, right: str) -> bool:
    """Constant-time text comparison that also supports non-ASCII passwords."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# ---------------------------------------------------------------------------
# Cipher workbench
# ---------------------------------------------------------------------------


MORSE_CODE_DICT = {
    "A": ".-",
    "B": "-...",
    "C": "-.-.",
    "D": "-..",
    "E": ".",
    "F": "..-.",
    "G": "--.",
    "H": "....",
    "I": "..",
    "J": ".---",
    "K": "-.-",
    "L": ".-..",
    "M": "--",
    "N": "-.",
    "O": "---",
    "P": ".--.",
    "Q": "--.-",
    "R": ".-.",
    "S": "...",
    "T": "-",
    "U": "..-",
    "V": "...-",
    "W": ".--",
    "X": "-..-",
    "Y": "-.--",
    "Z": "--..",
    "0": "-----",
    "1": ".----",
    "2": "..---",
    "3": "...--",
    "4": "....-",
    "5": ".....",
    "6": "-....",
    "7": "--...",
    "8": "---..",
    "9": "----.",
}
REV_MORSE = {value: key for key, value in MORSE_CODE_DICT.items()}

ALPHABETS: Dict[str, str] = {
    "2": "01",
    "4": "0123",
    "8": "01234567",
    "16": "0123456789ABCDEF",
    "32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    "64": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "128": (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        "!#$%&'()*,-.:;<=>?@[]^_`{|}~"
        "¡¢£¤¥¦§¨©ª«¬®¯°±²³´µ¶·¸¹º»¼½¾¿"
        '"\\ΔΩ→λ'
    ),
    "256": "0123456789ABCDEF",
}
if len(ALPHABETS["128"]) != 128 or len(set(ALPHABETS["128"])) != 128:
    raise RuntimeError("Internal base-128 alphabet is invalid.")


def _is_ascii_alpha(char: str) -> bool:
    return ("A" <= char <= "Z") or ("a" <= char <= "z")


def atbash(text: str) -> str:
    fwd = string.ascii_letters
    bck = "".join(
        chr(ord("Z") - (ord(c) - ord("A")))
        if c.isupper()
        else chr(ord("z") - (ord(c) - ord("a")))
        for c in fwd
    )
    return text.translate(str.maketrans(fwd, bck))


def caesar(text: str, shift: int, encrypt: bool = True) -> str:
    try:
        amount = int(shift)
    except (TypeError, ValueError) as exc:
        raise CipherError("Caesar shift must be an integer.") from exc
    amount %= 26
    if not encrypt:
        amount = (-amount) % 26
    result = []
    for char in text:
        if "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + amount) % 26 + ord("A")))
        elif "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + amount) % 26 + ord("a")))
        else:
            result.append(char)
    return "".join(result)


def vigenere(text: str, key: str, encrypt: bool = True) -> str:
    if not key or any(not _is_ascii_alpha(char) for char in key):
        raise CipherError("Vigenere key must contain only A-Z letters.")
    upper_key = key.upper()
    result = []
    index = 0
    for char in text:
        if _is_ascii_alpha(char):
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(upper_key[index % len(upper_key)]) - ord("A")
            if not encrypt:
                shift = -shift
            result.append(chr((ord(char) - base + shift) % 26 + base))
            index += 1
        else:
            result.append(char)
    return "".join(result)


def xor_encrypt(text: str, key: str) -> str:
    if not key:
        raise CipherError("XOR key cannot be empty.")
    key_bytes = key.encode("utf-8")
    text_bytes = text.encode("utf-8")
    result = bytes(
        text_bytes[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(text_bytes))
    )
    return result.hex().upper()


def xor_decrypt(ciphertext: str, key: str) -> str:
    if not key:
        raise CipherError("XOR key cannot be empty.")
    try:
        data = bytes.fromhex(ciphertext.strip())
    except ValueError as exc:
        raise CipherError("XOR ciphertext must be valid hexadecimal.") from exc
    key_bytes = key.encode("utf-8")
    result = bytes(data[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data)))
    try:
        return result.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CipherError("Incorrect key or corrupted XOR ciphertext.") from exc


def _rail_count(rails: Any) -> int:
    try:
        value = int(rails)
    except (TypeError, ValueError) as exc:
        raise CipherError("Rail count must be an integer.") from exc
    if value < 2 or value > 10000:
        raise CipherError("Rail count must be between 2 and 10000.")
    return value


def _rail_pattern(length: int, rails: int) -> List[int]:
    pattern = []
    rail = 0
    direction = 1
    for _ in range(length):
        pattern.append(rail)
        rail += direction
        if rail == rails - 1 or rail == 0:
            direction *= -1
    return pattern


def rail_fence_cipher(text: str, rails: Any) -> str:
    count = _rail_count(rails)
    if count * max(1, len(text)) > 5_000_000:
        raise CipherError("Text is too large for that rail count.")
    pattern = _rail_pattern(len(text), count)
    rows = [[] for _ in range(count)]
    for char, rail in zip(text, pattern):
        rows[rail].append(char)
    return "".join("".join(row) for row in rows)


def rail_fence_decipher(text: str, rails: Any) -> str:
    count = _rail_count(rails)
    if count * max(1, len(text)) > 5_000_000:
        raise CipherError("Text is too large for that rail count.")
    pattern = _rail_pattern(len(text), count)
    lengths = [0] * count
    for rail in pattern:
        lengths[rail] += 1
    rows = []
    offset = 0
    for length in lengths:
        rows.append(list(text[offset : offset + length]))
        offset += length
    positions = [0] * count
    result = []
    for rail in pattern:
        result.append(rows[rail][positions[rail]])
        positions[rail] += 1
    return "".join(result)


def parse_affine_key(key: Any) -> Tuple[int, int]:
    parts = str(key).replace(" ", "").split(",")
    if len(parts) != 2:
        raise CipherError("Affine key must have the form a,b (for example 5,8).")
    try:
        a = int(parts[0]) % 26
        b = int(parts[1]) % 26
    except ValueError as exc:
        raise CipherError("Affine values must be integers.") from exc
    if math.gcd(a, 26) != 1:
        raise CipherError("Affine 'a' must be coprime with 26 (1,3,5,7,9,11,15,17,19,21,23,25).")
    return a, b


def affine_cipher(text: str, a: int, b: int) -> str:
    a, b = parse_affine_key(f"{a},{b}")
    result = []
    for char in text:
        if "A" <= char <= "Z":
            start = ord("A")
        elif "a" <= char <= "z":
            start = ord("a")
        else:
            result.append(char)
            continue
        result.append(chr((a * (ord(char) - start) + b) % 26 + start))
    return "".join(result)


def affine_decipher(text: str, a: int, b: int) -> str:
    a, b = parse_affine_key(f"{a},{b}")
    a_inv = pow(a, -1, 26)
    result = []
    for char in text:
        if "A" <= char <= "Z":
            start = ord("A")
        elif "a" <= char <= "z":
            start = ord("a")
        else:
            result.append(char)
            continue
        result.append(chr((a_inv * (ord(char) - start - b)) % 26 + start))
    return "".join(result)


def morse_encrypt(text: str) -> str:
    tokens = []
    for char in text:
        if char == " ":
            tokens.append("/")
        elif _is_ascii_alpha(char):
            code = MORSE_CODE_DICT[char.upper()]
            tokens.append(code + ("~" if char.islower() else ""))
        elif char in MORSE_CODE_DICT:
            tokens.append(MORSE_CODE_DICT[char])
        else:
            raise CipherError(
                f"Morse supports only A-Z, 0-9, and spaces; unsupported character: {char!r}."
            )
    return " ".join(tokens)


def morse_decrypt(morse_text: str) -> str:
    result = []
    for token in morse_text.split():
        if token == "/":
            result.append(" ")
            continue
        lowercase = token.endswith("~")
        code = token[:-1] if lowercase else token
        if code in REV_MORSE:
            char = REV_MORSE[code]
            result.append(char.lower() if lowercase and char.isalpha() else char)
        else:
            raise CipherError(f"Unknown Morse token: {token!r}.")
    return "".join(result)


def camouflage_encrypt(text: str) -> str:
    words = []
    for char in text:
        if char == " ":
            words.append("_")
        elif _is_ascii_alpha(char):
            suffix = "".join(
                secrets.choice(string.ascii_lowercase)
                for _ in range(secrets.randbelow(5) + 2)
            )
            words.append(char + suffix)
        else:
            raise CipherError(
                "Camouflage supports only A-Z, a-z, and spaces."
            )
    return " ".join(words)


def camouflage_decrypt(text: str) -> str:
    result = []
    for word in text.split():
        if word == "_":
            result.append(" ")
        elif _is_ascii_alpha(word[0]):
            result.append(word[0])
        else:
            raise CipherError("Invalid camouflage token.")
    return "".join(result)


PLAYFAIR_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def _playfair_square(key: str) -> List[List[str]]:
    cleaned = key.strip().upper().replace("J", "I")
    if not cleaned or any(not _is_ascii_alpha(char) for char in cleaned):
        raise CipherError("Playfair key must contain A-Z letters (J is treated as I).")
    letters = []
    for char in cleaned + PLAYFAIR_ALPHABET:
        if char not in letters:
            letters.append(char)
    return [letters[row * 5 : (row + 1) * 5] for row in range(5)]


def _playfair_transform(text: str, key: str, encrypt: bool) -> str:
    square = _playfair_square(key)
    positions = {
        square[row][column]: (row, column)
        for row in range(5)
        for column in range(5)
    }
    output: List[str] = []
    pending: List[Tuple[str, bool]] = []

    def flush() -> None:
        if len(pending) % 2:
            raise CipherError("Playfair needs an even number of letters in each word/run.")
        for index in range(0, len(pending), 2):
            first, first_lower = pending[index]
            second, second_lower = pending[index + 1]
            row1, col1 = positions[first]
            row2, col2 = positions[second]
            if row1 == row2:
                step = 1 if encrypt else -1
                col1 = (col1 + step) % 5
                col2 = (col2 + step) % 5
            elif col1 == col2:
                step = 1 if encrypt else -1
                row1 = (row1 + step) % 5
                row2 = (row2 + step) % 5
            else:
                col1, col2 = col2, col1
            out1 = square[row1][col1]
            out2 = square[row2][col2]
            output.append(out1.lower() if first_lower else out1)
            output.append(out2.lower() if second_lower else out2)
        pending.clear()

    for char in text:
        if _is_ascii_alpha(char):
            if char.upper() == "J":
                raise CipherError("Playfair does not support J; use I instead.")
            pending.append((char.upper(), char.islower()))
        else:
            flush()
            output.append(char)
    flush()
    return "".join(output)


def playfair_encrypt(text: str, key: str) -> str:
    return _playfair_transform(text, key, encrypt=True)


def playfair_decrypt(text: str, key: str) -> str:
    return _playfair_transform(text, key, encrypt=False)


def beaufort(text: str, key: str) -> str:
    if not key or any(not _is_ascii_alpha(char) for char in key):
        raise CipherError("Beaufort key must contain only A-Z letters.")
    upper_key = key.upper()
    result = []
    index = 0
    for char in text:
        if _is_ascii_alpha(char):
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(upper_key[index % len(upper_key)]) - ord("A")
            value = ord(char) - base
            result.append(chr((shift - value) % 26 + base))
            index += 1
        else:
            result.append(char)
    return "".join(result)


def autokey_encrypt(text: str, key: str) -> str:
    if not key or any(not _is_ascii_alpha(char) for char in key):
        raise CipherError("Autokey primer must contain only A-Z letters.")
    stream = [ord(char) - ord("A") for char in key.upper()]
    result = []
    index = 0
    for char in text:
        if _is_ascii_alpha(char):
            base = ord("A") if char.isupper() else ord("a")
            value = ord(char.upper()) - ord("A")
            shift = stream[index]
            result.append(chr((value + shift) % 26 + base))
            stream.append(value)
            index += 1
        else:
            result.append(char)
    return "".join(result)


def autokey_decrypt(text: str, key: str) -> str:
    if not key or any(not _is_ascii_alpha(char) for char in key):
        raise CipherError("Autokey primer must contain only A-Z letters.")
    stream = [ord(char) - ord("A") for char in key.upper()]
    result = []
    index = 0
    for char in text:
        if _is_ascii_alpha(char):
            base = ord("A") if char.isupper() else ord("a")
            shift = stream[index]
            value = (ord(char.upper()) - ord("A") - shift) % 26
            result.append(chr(value + base))
            stream.append(value)
            index += 1
        else:
            result.append(char)
    return "".join(result)


def _columnar_order(key: str) -> List[int]:
    if not key or any(not _is_ascii_alpha(char) for char in key):
        raise CipherError("Columnar key must contain only A-Z letters.")
    letters = key.upper()
    return sorted(range(len(letters)), key=lambda index: (letters[index], index))


def columnar_encrypt(text: str, key: str) -> str:
    order = _columnar_order(key)
    columns = len(order)
    rows = (len(text) + columns - 1) // columns
    return "".join(
        "".join(
            text[row * columns + column]
            for row in range(rows)
            if row * columns + column < len(text)
        )
        for column in order
    )


def columnar_decrypt(text: str, key: str) -> str:
    order = _columnar_order(key)
    columns = len(order)
    rows = (len(text) + columns - 1) // columns
    remainder = len(text) % columns
    lengths = [
        rows if remainder == 0 or column < remainder else rows - 1
        for column in range(columns)
    ]
    chunks = {}
    offset = 0
    for column in order:
        chunks[column] = text[offset : offset + lengths[column]]
        offset += lengths[column]
    return "".join(
        chunks[column][row]
        for row in range(rows)
        for column in range(columns)
        if row < lengths[column]
    )


def rot47(text: str) -> str:
    result = []
    for char in text:
        code = ord(char)
        if 33 <= code <= 126:
            result.append(chr(33 + ((code - 33 + 47) % 94)))
        else:
            result.append(char)
    return "".join(result)


def _bit_pack_encode(data: bytes, bits: int, alphabet: str) -> str:
    mask = (1 << bits) - 1
    accumulator = 0
    available = 0
    output = []
    for byte in data:
        accumulator = (accumulator << 8) | byte
        available += 8
        while available >= bits:
            available -= bits
            output.append(alphabet[(accumulator >> available) & mask])
    if available:
        output.append(alphabet[(accumulator << (bits - available)) & mask])
    return "".join(output)


def _bit_pack_decode(data: str, bits: int, alphabet: str) -> bytes:
    mask = (1 << bits) - 1
    positions = {char: index for index, char in enumerate(alphabet)}
    accumulator = 0
    available = 0
    output = bytearray()
    for char in data:
        index = positions.get(char)
        if index is None:
            raise CipherError("Ciphertext contains a character outside this base alphabet.")
        accumulator = (accumulator << bits) | index
        available += bits
        while available >= 8:
            available -= 8
            output.append((accumulator >> available) & 0xFF)
            accumulator &= (1 << available) - 1
    decoded = bytes(output)
    if _bit_pack_encode(decoded, bits, alphabet) != data:
        raise CipherError("Invalid padding or length in base-encoded ciphertext.")
    return decoded


def _base_pad(data: str, multiple: int) -> str:
    unpadded = data.rstrip("=")
    if "=" in unpadded:
        raise CipherError("Invalid base padding.")
    return unpadded + "=" * (-len(unpadded) % multiple)


def multi_base_codec(data: Any, base: str, encrypt: bool = True) -> Any:
    base = str(base)
    if base not in ALPHABETS:
        raise CipherError("Base must be one of 2, 4, 8, 16, 32, 64, 128, or 256.")
    if encrypt:
        if isinstance(data, str):
            raw = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        else:
            raise CipherError("Base encoding needs text or bytes.")
        if base in ("16", "256"):
            return raw.hex().upper()
        if base == "32":
            return base64.b32encode(raw).decode("ascii")
        if base == "64":
            return base64.b64encode(raw).decode("ascii")
        return _bit_pack_encode(raw, int(math.log2(int(base))), ALPHABETS[base])

    if not isinstance(data, str):
        raise CipherError("Base input must be text.")
    text = data.strip()
    if any(char.isspace() for char in text):
        raise CipherError("Base input cannot contain embedded whitespace.")
    try:
        if base in ("16", "256"):
            if len(text) % 2:
                raise CipherError("Hex input must have an even number of digits.")
            return bytes.fromhex(text)
        if base == "32":
            return base64.b32decode(_base_pad(text.upper(), 8), casefold=True)
        if base == "64":
            return base64.b64decode(_base_pad(text, 4), validate=True)
        return _bit_pack_decode(text, int(math.log2(int(base))), ALPHABETS[base])
    except (binascii.Error, ValueError) as exc:
        raise CipherError("Invalid base-encoded ciphertext.") from exc


def otp_encrypt(text: str) -> Tuple[str, str]:
    raw = text.encode("utf-8")
    if not raw:
        raise CipherError("OTP plaintext cannot be empty.")
    pad = secrets.token_bytes(len(raw))
    ciphertext = _xor_bytes(raw, pad)
    return ciphertext.hex().upper(), pad.hex().upper()


def otp_decrypt(ciphertext_hex: str, pad_hex: str) -> str:
    try:
        ciphertext = bytes.fromhex(ciphertext_hex.strip())
        pad = bytes.fromhex(pad_hex.strip())
    except ValueError as exc:
        raise CipherError("OTP ciphertext and pad must be valid hexadecimal.") from exc
    if not ciphertext:
        raise CipherError("OTP ciphertext cannot be empty.")
    if len(pad) != len(ciphertext):
        raise CipherError("OTP pad must be exactly as long as the ciphertext.")
    try:
        return _xor_bytes(ciphertext, pad).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CipherError("OTP pad is incorrect or the ciphertext is damaged.") from exc


def psk_encrypt(text: str, passphrase: str) -> str:
    if not text:
        raise CipherError("Plaintext cannot be empty.")
    if not passphrase:
        raise CipherError("Secure Seal passphrase cannot be empty.")
    blob = encrypt_blob(
        text.encode("utf-8"), passphrase, PSK_MAGIC, padded=False, aad=PSK_AAD
    )
    return base64.b64encode(blob).decode("ascii")


def psk_decrypt(ciphertext: str, passphrase: str) -> str:
    if not passphrase:
        raise CipherError("Secure Seal passphrase cannot be empty.")
    try:
        blob = base64.b64decode(ciphertext.strip(), validate=True)
        raw = decrypt_blob(blob, passphrase, PSK_MAGIC, padded=False, aad=PSK_AAD)
        return raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, AuthenticationError, FormatError) as exc:
        raise CipherError("Incorrect Secure Seal passphrase or damaged ciphertext.") from exc


def normalize_stack_op(cipher_type: str, key: str = "") -> Dict[str, str]:
    name = cipher_type.lower()
    if name in ("atbash", "rot13", "morse", "camouflage", "rot47"):
        return {"cipher": name}
    if name == "otp":
        return {"cipher": name, "key": key} if key else {"cipher": name}
    if name == "psk":
        if not key:
            raise CipherError("Secure Seal passphrase cannot be empty.")
        return {"cipher": name, "key": key}
    if name == "base":
        base = str(key).strip()
        if base not in ALPHABETS:
            raise CipherError("Base must be one of 2, 4, 8, 16, 32, 64, 128, or 256.")
        return {"cipher": "base", "key": base}
    if name == "caesar":
        try:
            shift = int(key)
        except (TypeError, ValueError) as exc:
            raise CipherError("Caesar shift must be an integer.") from exc
        return {"cipher": name, "key": str(shift % 26)}
    if name == "vigenere":
        if not key or any(not _is_ascii_alpha(char) for char in key):
            raise CipherError("Vigenere key must contain only A-Z letters.")
        return {"cipher": name, "key": key.upper()}
    if name == "xor":
        if not key:
            raise CipherError("XOR key cannot be empty.")
        return {"cipher": name, "key": key}
    if name == "rail_fence":
        return {"cipher": name, "key": str(_rail_count(key))}
    if name == "affine":
        a, b = parse_affine_key(key)
        return {"cipher": name, "key": f"{a},{b}"}
    if name == "playfair":
        _playfair_square(key)
        return {"cipher": name, "key": key.upper().replace("J", "I")}
    if name in ("beaufort", "autokey"):
        if not key or any(not _is_ascii_alpha(char) for char in key):
            raise CipherError(f"{cipher_display_name(name)} key must contain only A-Z letters.")
        return {"cipher": name, "key": key.upper()}
    if name == "columnar":
        _columnar_order(key)
        return {"cipher": name, "key": key.upper()}
    raise CipherError("Unknown cipher for the encryption stack.")


def _apply_stack_op(op: Dict[str, str], text: str, encrypt: bool) -> str:
    cipher_type = op.get("cipher", "")
    key = op.get("key", "")
    if cipher_type == "psk":
        return psk_encrypt(text, key) if encrypt else psk_decrypt(text, key)
    if cipher_type == "otp":
        if encrypt:
            if key:
                raise CipherError("OTP layers generate a fresh pad during encryption.")
            ciphertext, pad = otp_encrypt(text)
            op["key"] = pad
            return ciphertext
        return otp_decrypt(text, key)
    if cipher_type == "base":
        result = multi_base_codec(text, key, encrypt=encrypt)
        if encrypt:
            return result
        try:
            return result.decode("utf-8")
        except (AttributeError, UnicodeDecodeError) as exc:
            raise CipherError("Base layer did not decode to UTF-8 text.") from exc
    if cipher_type == "atbash":
        return atbash(text)
    if cipher_type == "rot13":
        return caesar(text, 13, encrypt=encrypt)
    if cipher_type == "caesar":
        return caesar(text, int(key), encrypt=encrypt)
    if cipher_type == "vigenere":
        return vigenere(text, key, encrypt=encrypt)
    if cipher_type == "xor":
        return xor_encrypt(text, key) if encrypt else xor_decrypt(text, key)
    if cipher_type == "rail_fence":
        return (
            rail_fence_cipher(text, key) if encrypt else rail_fence_decipher(text, key)
        )
    if cipher_type == "affine":
        a, b = parse_affine_key(key)
        return (
            affine_cipher(text, a, b) if encrypt else affine_decipher(text, a, b)
        )
    if cipher_type == "morse":
        return morse_encrypt(text) if encrypt else morse_decrypt(text)
    if cipher_type == "camouflage":
        return camouflage_encrypt(text) if encrypt else camouflage_decrypt(text)
    if cipher_type == "playfair":
        return playfair_encrypt(text, key) if encrypt else playfair_decrypt(text, key)
    if cipher_type == "beaufort":
        return beaufort(text, key)
    if cipher_type == "autokey":
        return autokey_encrypt(text, key) if encrypt else autokey_decrypt(text, key)
    if cipher_type == "columnar":
        return columnar_encrypt(text, key) if encrypt else columnar_decrypt(text, key)
    if cipher_type == "rot47":
        return rot47(text)
    raise CipherError("Unknown cipher in stack.")


def encrypt_stack(text: str, ops: Sequence[Dict[str, str]]) -> str:
    result = text
    for op in ops:
        result = _apply_stack_op(op, result, encrypt=True)
    return result


def decrypt_stack(text: str, ops: Sequence[Dict[str, str]]) -> str:
    result = text
    for op in reversed(ops):
        result = _apply_stack_op(op, result, encrypt=False)
    return result


def decrypt_secret(secret: Dict[str, Any]) -> str:
    """Decrypt a vault record's ciphertext using its stored key parameters."""
    try:
        cipher_type = secret["cipher"]
        ciphertext = secret["ciphertext"]
        if cipher_type == "stacked":
            return decrypt_stack(ciphertext, secret["ops"])
        key = secret.get("key", "")
        if cipher_type == "psk":
            return psk_decrypt(ciphertext, key)
        if cipher_type == "otp":
            return otp_decrypt(ciphertext, key)
        if cipher_type == "vigenere":
            return vigenere(ciphertext, key, encrypt=False)
        if cipher_type == "caesar":
            return caesar(ciphertext, int(key), encrypt=False)
        if cipher_type == "atbash":
            return atbash(ciphertext)
        if cipher_type == "rot13":
            return caesar(ciphertext, 13, encrypt=False)
        if cipher_type == "xor":
            return xor_decrypt(ciphertext, key)
        if cipher_type == "rail_fence":
            return rail_fence_decipher(ciphertext, key)
        if cipher_type == "affine":
            a, b = parse_affine_key(key)
            return affine_decipher(ciphertext, a, b)
        if cipher_type == "morse":
            return morse_decrypt(ciphertext)
        if cipher_type == "camouflage":
            return camouflage_decrypt(ciphertext)
        if cipher_type == "playfair":
            return playfair_decrypt(ciphertext, key)
        if cipher_type == "beaufort":
            return beaufort(ciphertext, key)
        if cipher_type == "autokey":
            return autokey_decrypt(ciphertext, key)
        if cipher_type == "columnar":
            return columnar_decrypt(ciphertext, key)
        if cipher_type == "rot47":
            return rot47(ciphertext)
        if cipher_type.startswith("base"):
            raw = multi_base_codec(ciphertext, cipher_type[4:], encrypt=False)
            return raw.decode("utf-8")
    except CipherError:
        raise
    except Exception as exc:
        raise CipherError("The record could not be decrypted.") from exc
    raise CipherError("Unknown cipher type in this record.")


def cipher_display_name(cipher_type: str) -> str:
    names = {
        "psk": "Secure Seal (PSK)",
        "otp": "One-time pad",
        "vigenere": "Vigenere",
        "caesar": "Caesar",
        "atbash": "Atbash",
        "rot13": "ROT13",
        "xor": "XOR",
        "rail_fence": "Rail Fence",
        "affine": "Affine",
        "morse": "Morse",
        "camouflage": "Camouflage",
        "playfair": "Playfair (5x5)",
        "beaufort": "Beaufort",
        "autokey": "Autokey",
        "columnar": "Columnar Transposition",
        "rot47": "ROT47",
        "stacked": "Cipher stack",
    }
    if cipher_type.startswith("base"):
        return f"Base-{cipher_type[4:]}"
    return names.get(cipher_type, cipher_type)


CIPHER_MENU: List[Tuple[str, str, str]] = [
    ("1", "Secure Seal (password-based)", "psk"),
    ("2", "One-time pad (OTP)", "otp"),
    ("3", "Vigenere", "vigenere"),
    ("4", "Caesar", "caesar"),
    ("5", "Base encoding", "base"),
    ("6", "Atbash", "atbash"),
    ("7", "ROT13", "rot13"),
    ("8", "XOR (classical)", "xor"),
    ("9", "Rail Fence", "rail_fence"),
    ("10", "Affine", "affine"),
    ("11", "Morse", "morse"),
    ("12", "Camouflage", "camouflage"),
    ("13", "Playfair (5x5)", "playfair"),
    ("14", "Beaufort", "beaufort"),
    ("15", "Autokey", "autokey"),
    ("16", "Columnar Transposition", "columnar"),
    ("17", "ROT47", "rot47"),
]
MANUAL_CIPHER_MAP = {
    number: cipher_type for number, _label, cipher_type in CIPHER_MENU
}


# ---------------------------------------------------------------------------
# Portable cipher files
# ---------------------------------------------------------------------------


def default_export_dir() -> Path:
    override = os.environ.get("CYPHER_EXPORT_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        documents = Path(os.environ.get("USERPROFILE") or str(Path.home())) / "Documents"
        return documents / "CypherVault Exports"
    if sys.platform == "darwin" and Path("/var/mobile/Documents").exists():
        return Path("/var/mobile/Documents/CypherVault Exports")
    return Path.home() / ".local" / "share" / "cyphervault" / "exports"


def _validated_share_entries(entries: Any) -> List[Dict[str, Any]]:
    if not isinstance(entries, list) or not entries:
        raise ShareFileError("Cipher file contains no entries.")
    cleaned: List[Dict[str, Any]] = []
    for number, item in enumerate(entries, 1):
        if not isinstance(item, dict):
            raise ShareFileError(f"Entry {number} in the cipher file is invalid.")
        name = item.get("name", "")
        secret = item.get("secret")
        if not isinstance(name, str) or not isinstance(secret, dict):
            raise ShareFileError(f"Entry {number} in the cipher file is invalid.")
        cipher_type = secret.get("cipher")
        if not isinstance(cipher_type, str) or not isinstance(
            secret.get("ciphertext"), str
        ):
            raise ShareFileError(f"Entry {number} in the cipher file is invalid.")
        if "key" in secret and not isinstance(secret["key"], str):
            raise ShareFileError(f"Entry {number} in the cipher file is invalid.")
        if cipher_type == "stacked":
            ops = secret.get("ops")
            if not isinstance(ops, list) or any(not isinstance(op, dict) for op in ops):
                raise ShareFileError(f"Entry {number} in the cipher file is invalid.")
        try:
            decrypt_secret(secret)
        except CipherError as exc:
            raise ShareFileError(f"Entry {number} cannot be decrypted: {exc}") from exc
        cleaned.append(
            {
                "name": name.strip()[:100] or cipher_display_name(cipher_type),
                "secret": copy.deepcopy(secret),
            }
        )
    return cleaned


def _share_recipe_from_secret(secret: Dict[str, Any]) -> Dict[str, Any]:
    cipher_type = secret.get("cipher")
    if cipher_type == "stacked":
        ops = secret.get("ops")
        if not isinstance(ops, list) or not ops:
            raise ShareFileError("Cipher file stack recipe is invalid.")
        recipe_ops = []
        for op in ops:
            if not isinstance(op, dict) or not isinstance(op.get("cipher"), str):
                raise ShareFileError("Cipher file stack recipe is invalid.")
            if op["cipher"] == "base":
                recipe_ops.append({"cipher": "base", "key": str(op.get("key", ""))})
            else:
                recipe_ops.append({"cipher": op["cipher"]})
        return {"cipher": "stacked", "ops": recipe_ops}
    if not isinstance(cipher_type, str):
        raise ShareFileError("Cipher file encryption recipe is invalid.")
    return {"cipher": cipher_type}


def _validated_share_recipe(recipe: Any) -> Dict[str, Any]:
    if not isinstance(recipe, dict) or not isinstance(recipe.get("cipher"), str):
        raise ShareFileError("Cipher file encryption recipe is invalid.")
    cipher_type = recipe["cipher"]
    if cipher_type == "stacked":
        ops = recipe.get("ops")
        if not isinstance(ops, list) or not ops:
            raise ShareFileError("Cipher file stack recipe is invalid.")
        cleaned_ops = []
        for op in ops:
            if not isinstance(op, dict) or not isinstance(op.get("cipher"), str):
                raise ShareFileError("Cipher file stack recipe is invalid.")
            op_type = op["cipher"]
            if op_type == "base":
                base = str(op.get("key", ""))
                if base not in ALPHABETS:
                    raise ShareFileError("Cipher file stack recipe has an invalid base.")
                cleaned_ops.append({"cipher": "base", "key": base})
            elif op_type in {
                "psk", "otp", "atbash", "rot13", "caesar", "vigenere", "xor",
                "rail_fence", "affine", "morse", "camouflage", "playfair",
                "beaufort", "autokey", "columnar", "rot47",
            }:
                cleaned_ops.append({"cipher": op_type})
            else:
                raise ShareFileError("Cipher file stack recipe has an unknown cipher.")
        return {"cipher": "stacked", "ops": cleaned_ops}
    valid_single = {
        "psk", "otp", "atbash", "rot13", "caesar", "vigenere", "xor",
        "rail_fence", "affine", "morse", "camouflage", "playfair",
        "beaufort", "autokey", "columnar", "rot47",
    }
    if cipher_type in valid_single:
        return {"cipher": cipher_type}
    if cipher_type.startswith("base") and cipher_type[4:] in ALPHABETS:
        return {"cipher": cipher_type}
    raise ShareFileError("Cipher file encryption recipe is invalid.")


def share_recipe_ciphers(recipe: Dict[str, Any]) -> List[str]:
    """Return the cipher types whose keys must be supplied, in prompt order."""
    clean = _validated_share_recipe(recipe)
    if clean["cipher"] == "stacked":
        return [op["cipher"] for op in clean["ops"] if op["cipher"] != "base"]
    cipher_type = clean["cipher"]
    return [] if cipher_type.startswith("base") else [cipher_type]


def make_share_text(entries: Sequence[Dict[str, Any]], encrypt_file: Any) -> str:
    clean = _validated_share_entries(list(entries))
    payload = {"format": SHARE_FORMAT, "exported": int(time.time()), "entries": clean}
    plaintext = _canonical_json(payload).decode("utf-8")
    secret = encrypt_file(plaintext)
    if not isinstance(secret, dict) or not isinstance(secret.get("ciphertext"), str):
        raise ShareFileError("Cipher file encryption failed.")
    try:
        if decrypt_secret(secret) != plaintext:
            raise ShareFileError("Cipher file encryption did not round-trip.")
    except CipherError as exc:
        raise ShareFileError(f"Cipher file encryption failed: {exc}") from exc
    recipe = _share_recipe_from_secret(secret)
    header = {"format": SHARE_FORMAT, "recipe": _validated_share_recipe(recipe)}
    header_encoded = base64.b64encode(_canonical_json(header)).decode("ascii")
    body_encoded = base64.b64encode(secret["ciphertext"].encode("utf-8")).decode("ascii")
    return "\n".join(
        [SHARE_ARMOR, header_encoded, *textwrap.wrap(body_encoded, 76)]
    ) + "\n"


def parse_share_text(text: Any) -> Tuple[Dict[str, Any], str]:
    if isinstance(text, bytes):
        try:
            document = text.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ShareFileError("Cipher file is not valid UTF-8 text.") from exc
    elif isinstance(text, str):
        document = text.lstrip("\ufeff")
    else:
        raise ShareFileError("Cipher file could not be read.")
    lines = document.strip().splitlines()
    if not lines or lines[0].strip() != SHARE_ARMOR:
        raise ShareFileError("This is not a Cypher Vault cipher file.")
    if len(lines) < 3:
        raise ShareFileError("Cipher file is empty or damaged.")
    try:
        header_raw = base64.b64decode(lines[1].strip(), validate=True)
        header = json.loads(header_raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ShareFileError("Cipher file header is damaged.") from exc
    if not isinstance(header, dict) or header.get("format") != SHARE_FORMAT:
        raise ShareFileError("Unsupported cipher file format.")
    recipe = _validated_share_recipe(header.get("recipe"))
    body_encoded = "".join(line.strip() for line in lines[2:])
    if not body_encoded:
        raise ShareFileError("Cipher file is empty or damaged.")
    try:
        ciphertext = base64.b64decode(body_encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise ShareFileError("Cipher file body is damaged.") from exc
    return recipe, ciphertext


def decrypt_share_entries(
    recipe: Dict[str, Any], ciphertext: str, keys: Sequence[str]
) -> List[Dict[str, Any]]:
    clean = _validated_share_recipe(recipe)
    key_iter = iter(keys)
    try:
        if clean["cipher"] == "stacked":
            ops = []
            for recipe_op in clean["ops"]:
                cipher_type = recipe_op["cipher"]
                if cipher_type == "base":
                    ops.append({"cipher": "base", "key": recipe_op["key"]})
                else:
                    ops.append({"cipher": cipher_type, "key": next(key_iter)})
            secret: Dict[str, Any] = {
                "cipher": "stacked",
                "key": "",
                "ops": ops,
                "ciphertext": ciphertext,
            }
        else:
            cipher_type = clean["cipher"]
            key = "" if cipher_type.startswith("base") else next(key_iter)
            secret = {"cipher": cipher_type, "key": key, "ciphertext": ciphertext}
    except StopIteration as exc:
        raise ShareFileError("Not enough cipher keys were supplied.") from exc
    try:
        plaintext = decrypt_secret(secret)
    except CipherError as exc:
        raise ShareFileError("Incorrect cipher key or damaged cipher file.") from exc
    try:
        payload = json.loads(plaintext)
    except json.JSONDecodeError as exc:
        raise ShareFileError("Cipher file content is damaged.") from exc
    if not isinstance(payload, dict) or payload.get("format") != SHARE_FORMAT:
        raise ShareFileError("Unsupported cipher file payload.")
    return _validated_share_entries(payload.get("entries"))


def read_share_file(path: Path) -> Tuple[Dict[str, Any], str]:
    try:
        if path.stat().st_size > MAX_SHARE_BYTES:
            raise ShareFileError("Cipher file is too large.")
        raw = path.read_bytes()
    except FileNotFoundError as exc:
        raise ShareFileError(f"Cipher file not found: {path}") from exc
    except OSError as exc:
        raise ShareFileError(f"Cipher file could not be read: {path}") from exc
    return parse_share_text(raw)


def write_share_export(text: str, suggested_name: str = "cipher") -> Path:
    folder = default_export_dir()
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", suggested_name).strip("-_") or "cipher"
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = folder / f"cyphervault-{safe[:48]}-{stamp}{SHARE_EXTENSION}"
    counter = 2
    while path.exists():
        path = folder / f"cyphervault-{safe[:48]}-{stamp}-{counter}{SHARE_EXTENSION}"
        counter += 1
    _atomic_write(path, text.encode("utf-8"), tighten_parent=False)
    return path


# ---------------------------------------------------------------------------
# Encrypted vault model
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _display_time(timestamp: Optional[int]) -> str:
    if not timestamp:
        return "never"
    return dt.datetime.fromtimestamp(int(timestamp)).strftime("%Y-%m-%d %H:%M")


def get_current_time() -> str:
    return dt.datetime.now().strftime("%H:%M:%S")


def _atomic_write(path: Path, data: bytes, tighten_parent: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if tighten_parent:
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    temp_path: Optional[Path] = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=".vault-", suffix=".tmp", dir=str(path.parent)
        )
        temp_path = Path(temp_name)
        with os.fdopen(fd, "wb") as handle:
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temp_path), str(path))
        temp_path = None
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if os.name != "nt":
            try:
                dir_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except OSError:
                pass


def _lock_path_for(vault_path: Path) -> Path:
    normalized = os.path.normcase(os.path.abspath(str(vault_path))).encode("utf-8")
    digest = hashlib.sha256(normalized).hexdigest()
    return Path(tempfile.gettempdir()) / "cyphervault-locks" / f"{digest}.lock"


@contextmanager
def _vault_write_lock(vault_path: Path):
    """Serialize check-and-write sections across processes on Windows and POSIX."""
    lock_path = _lock_path_for(vault_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(lock_path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    try:
        if os.name == "nt":
            import msvcrt

            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\x00")
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise VaultError("The vault is busy in another process. Try again.")
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _new_vault_data() -> Dict[str, Any]:
    return {"schema": SCHEMA, "folders": [], "records": [], "audit": []}


def _validate_vault_data(data: Any) -> None:
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise FormatError("Unsupported vault schema.")
    if not isinstance(data.get("folders"), list) or not isinstance(
        data.get("records"), list
    ) or not isinstance(data.get("audit"), list):
        raise FormatError("Vault structure is damaged.")
    folders = data["folders"]
    if any(not isinstance(folder, str) or not folder for folder in folders):
        raise FormatError("Vault folders are damaged.")
    if len(set(folders)) != len(folders):
        raise FormatError("Vault folders are damaged.")
    seen_ids = set()
    for record in data["records"]:
        if not isinstance(record, dict):
            raise FormatError("Vault record is damaged.")
        record_id = record.get("id")
        if not isinstance(record_id, str) or not record_id or record_id in seen_ids:
            raise FormatError("Vault record ID is damaged.")
        seen_ids.add(record_id)
        if not isinstance(record.get("name"), str):
            raise FormatError("Vault record name is damaged.")
        if not isinstance(record.get("created"), int):
            raise FormatError("Vault record timestamp is damaged.")
        if not isinstance(record.get("view_count"), int) or record["view_count"] < 0:
            raise FormatError("Vault view count is damaged.")
        if record.get("last_viewed") is not None and not isinstance(
            record.get("last_viewed"), int
        ):
            raise FormatError("Vault view timestamp is damaged.")
        if not isinstance(record.get("folder"), str):
            raise FormatError("Vault record folder is damaged.")
        if not isinstance(record.get("single_use"), bool) or not isinstance(
            record.get("immune"), bool
        ):
            raise FormatError("Vault record flags are damaged.")
        if ("sealed" in record) == ("secret" in record):
            raise FormatError("Vault record secret is damaged.")
        if "sealed" in record and not isinstance(record["sealed"], str):
            raise FormatError("Vault record secret is damaged.")
        if "secret" in record and not isinstance(record["secret"], dict):
            raise FormatError("Vault record secret is damaged.")


class Vault:
    """All state and keys for an unlocked encrypted vault file."""

    FILENAME = "vault.cv"

    def __init__(
        self,
        vault_dir: Path,
        master_key: bytes,
        salt: bytes,
        iterations: int,
        data: Dict[str, Any],
        file_digest: Optional[bytes] = None,
    ) -> None:
        self.dir = Path(vault_dir)
        self.path = self.dir / self.FILENAME
        self._key = bytes(master_key)
        self._salt = bytes(salt)
        self._iterations = iterations
        self._data = data
        self._file_digest = file_digest

    @staticmethod
    def default_dir() -> Path:
        override = os.environ.get("CYPHER_VAULT_DIR") or os.environ.get(
            "CYPHER_VAULT_HOME"
        )
        if override:
            return Path(override).expanduser()
        if os.name == "nt":
            base = os.environ.get("LOCALAPPDATA") or os.environ.get(
                "APPDATA"
            ) or str(Path.home())
            return Path(base) / "CypherVault"
        if sys.platform == "darwin" and Path("/var/mobile").exists():
            return Path("/var/mobile/.cyphervault")
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            return Path(xdg).expanduser() / "cyphervault"
        return Path.home() / ".local" / "share" / "cyphervault"

    @classmethod
    def create(cls, vault_dir: Path, password: str) -> "Vault":
        validate_new_password(password, "Master password")
        path = Path(vault_dir) / cls.FILENAME
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        try:
            reserved_fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise VaultError("A vault already exists in that folder.") from exc
        except OSError as exc:
            raise VaultError("The vault file could not be created.") from exc
        os.close(reserved_fd)
        salt = secrets.token_bytes(SALT_LEN)
        master_key = _derive_key(password, salt, KDF_ITERATIONS)
        data = _new_vault_data()
        vault = cls(Path(vault_dir), master_key, salt, KDF_ITERATIONS, data)
        vault._log("VAULT_CREATED", "Created encrypted vault", True)
        try:
            vault._save()
        except Exception:
            try:
                if vault._file_digest is None:
                    path.unlink()
            except OSError:
                pass
            raise
        return vault

    @classmethod
    def open(cls, vault_dir: Path, password: str) -> "Vault":
        path = Path(vault_dir) / cls.FILENAME
        try:
            size = path.stat().st_size
            if size > MAX_VAULT_BYTES:
                raise FormatError("Vault file is too large.")
            blob = path.read_bytes()
        except FileNotFoundError as exc:
            raise VaultError("No vault exists in that folder.") from exc
        except OSError as exc:
            raise VaultError("The vault file could not be read.") from exc
        header, salt, iterations, _nonce, _ct, _tag = _parse_envelope(
            blob, OUTER_MAGIC
        )
        del header
        master_key = _derive_key(password, salt, iterations)
        raw = _decode_envelope(blob, master_key, OUTER_MAGIC, padded=True, aad=OUTER_AAD)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FormatError("Vault content is damaged.") from exc
        _validate_vault_data(data)
        return cls(
            Path(vault_dir),
            master_key,
            salt,
            iterations,
            data,
            hashlib.sha256(blob).digest(),
        )

    def _serialize(self, key: Optional[bytes] = None) -> bytes:
        raw = _canonical_json(self._data)
        body = _pad_payload(raw)
        return _encode_envelope(
            self._key if key is None else key,
            self._salt,
            self._iterations,
            body,
            OUTER_MAGIC,
            OUTER_AAD,
        )

    def _check_external_change(self) -> None:
        if self._file_digest is None:
            return
        try:
            current = hashlib.sha256(self.path.read_bytes()).digest()
        except OSError as exc:
            raise VaultConflict(
                "The vault file changed or disappeared on disk. Reopen it before saving."
            ) from exc
        if not hmac.compare_digest(current, self._file_digest):
            raise VaultConflict(
                "The vault file changed on disk. Reopen it before saving to avoid overwriting another session."
            )

    def _save(self) -> None:
        with _vault_write_lock(self.path):
            self._check_external_change()
            _validate_vault_data(self._data)
            blob = self._serialize()
            _atomic_write(self.path, blob)
            self._file_digest = hashlib.sha256(blob).digest()

    def verify_master(self, password: str) -> bool:
        if not password:
            return False
        candidate = _derive_key(password, self._salt, self._iterations)
        return hmac.compare_digest(candidate, self._key)

    def _log(self, action: str, details: str = "", success: bool = True) -> None:
        self._data["audit"].append(
            {
                "timestamp": _now_iso(),
                "action": str(action),
                "details": str(details),
                "success": bool(success),
            }
        )
        if len(self._data["audit"]) > MAX_AUDIT_ENTRIES:
            del self._data["audit"][:-MAX_AUDIT_ENTRIES]

    def record_audit(self, action: str, details: str = "", success: bool = True) -> None:
        self._log(action, details, success)
        self._save()

    def records(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(self._data["records"])

    def audit_entries(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(self._data["audit"])

    def folders(self) -> List[str]:
        return list(self._data["folders"])

    def _record(self, record_id: str) -> Dict[str, Any]:
        for record in self._data["records"]:
            if record.get("id") == record_id:
                return record
        raise VaultError("Vault entry no longer exists.")

    @staticmethod
    def is_protected(record: Dict[str, Any]) -> bool:
        return "sealed" in record

    def _seal_record_secret(
        self, secret: Dict[str, Any], password: str, record_id: str
    ) -> str:
        aad = RECORD_AAD_PREFIX + record_id.encode("ascii")
        blob = encrypt_blob(
            _canonical_json(secret), password, RECORD_MAGIC, padded=True, aad=aad
        )
        return base64.b64encode(blob).decode("ascii")

    def _parse_record_secret(self, raw: bytes) -> Dict[str, Any]:
        try:
            secret = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FormatError("Record secret is damaged.") from exc
        if not isinstance(secret, dict):
            raise FormatError("Record secret is damaged.")
        return secret

    def create_record(
        self,
        name: str,
        secret: Dict[str, Any],
        individual_password: Optional[str] = None,
        single_use: bool = False,
    ) -> Dict[str, Any]:
        if not isinstance(secret, dict) or "cipher" not in secret:
            raise VaultError("Record secret is invalid.")
        if individual_password is not None:
            validate_new_password(individual_password, "Individual password")
        display_name = (name or "").strip()[:100] or cipher_display_name(
            str(secret.get("cipher", "entry"))
        )
        record_id = secrets.token_hex(12)
        record: Dict[str, Any] = {
            "id": record_id,
            "name": display_name,
            "created": int(time.time()),
            "view_count": 0,
            "last_viewed": None,
            "folder": "",
            "single_use": bool(single_use),
            "immune": False,
        }
        if individual_password:
            record["sealed"] = self._seal_record_secret(
                secret, individual_password, record_id
            )
        else:
            record["secret"] = secret
        self._data["records"].append(record)
        self._log("RECORD_CREATED", f"{record['id'][:8]} ({secret.get('cipher')})")
        self._save()
        return copy.deepcopy(record)

    def import_records(self, entries: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not isinstance(entries, (list, tuple)) or not entries:
            raise VaultError("No entries to import.")
        prepared: List[Dict[str, Any]] = []
        for number, item in enumerate(entries, 1):
            if not isinstance(item, dict) or not isinstance(item.get("secret"), dict):
                raise VaultError(f"Imported entry {number} is invalid.")
            secret = copy.deepcopy(item["secret"])
            try:
                decrypt_secret(secret)
            except CipherError as exc:
                raise VaultError(f"Imported entry {number} cannot be decrypted: {exc}") from exc
            name = item.get("name", "")
            if not isinstance(name, str):
                raise VaultError(f"Imported entry {number} has an invalid name.")
            prepared.append(
                {
                    "id": secrets.token_hex(12),
                    "name": name.strip()[:100] or cipher_display_name(str(secret.get("cipher", "entry"))),
                    "created": int(time.time()),
                    "view_count": 0,
                    "last_viewed": None,
                    "folder": "",
                    "single_use": False,
                    "immune": False,
                    "secret": secret,
                }
            )
        self._data["records"].extend(prepared)
        self._log("SHARE_ENTRIES_IMPORTED", f"Imported {len(prepared)} entry(s) from a cipher file")
        self._save()
        return copy.deepcopy(prepared)

    def _require_individual(
        self, record: Dict[str, Any], individual_password: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        if not self.is_protected(record):
            return None
        return self.decrypt_record_secret(record["id"], individual_password)

    def decrypt_record_secret(
        self, record_id: str, individual_password: Optional[str] = None
    ) -> Dict[str, Any]:
        record = self._record(record_id)
        if not self.is_protected(record):
            return dict(record["secret"])
        if not individual_password:
            raise IndividualPasswordError("An individual password is required for this entry.")
        try:
            blob = base64.b64decode(record["sealed"], validate=True)
            raw = decrypt_blob(
                blob,
                individual_password,
                RECORD_MAGIC,
                padded=True,
                aad=RECORD_AAD_PREFIX + record["id"].encode("ascii"),
            )
        except (binascii.Error, AuthenticationError, FormatError) as exc:
            raise IndividualPasswordError("Incorrect individual password.") from exc
        return self._parse_record_secret(raw)

    def complete_view(
        self, record_id: str, individual_password: Optional[str] = None
    ) -> bool:
        """Update view metadata after successful decryption. Returns True if deleted."""
        record = self._record(record_id)
        self._require_individual(record, individual_password)
        if record["single_use"]:
            self._data["records"].remove(record)
            self._log("SINGLE_USE_DELETED", f"Deleted {record['id'][:8]} after viewing")
            self._save()
            return True
        record["view_count"] = int(record.get("view_count", 0)) + 1
        record["last_viewed"] = int(time.time())
        self._log("RECORD_VIEWED", f"Viewed {record['id'][:8]}")
        self._save()
        return False

    def set_individual_password(
        self,
        record_id: str,
        new_password: str,
        current_password: Optional[str] = None,
    ) -> None:
        record = self._record(record_id)
        if self.is_protected(record):
            if not current_password:
                raise IndividualPasswordError("Enter the current individual password first.")
            secret = self.decrypt_record_secret(record_id, current_password)
            if new_password:
                validate_new_password(new_password, "Individual password")
                record["sealed"] = self._seal_record_secret(secret, new_password, record_id)
                action = "INDIVIDUAL_PASSWORD_CHANGED"
            else:
                record.pop("sealed", None)
                record["secret"] = secret
                action = "INDIVIDUAL_PASSWORD_REMOVED"
        else:
            if current_password:
                raise VaultError("This entry does not have an individual password.")
            if not new_password:
                raise VaultError("New individual password cannot be empty.")
            validate_new_password(new_password, "Individual password")
            secret = dict(record["secret"])
            record["sealed"] = self._seal_record_secret(secret, new_password, record_id)
            record.pop("secret", None)
            action = "INDIVIDUAL_PASSWORD_SET"
        self._log(action, f"Entry {record['id'][:8]}")
        self._save()

    def rename_record(
        self, record_id: str, new_name: str, individual_password: Optional[str] = None
    ) -> None:
        name = new_name.strip()[:100]
        if not name:
            raise VaultError("Name cannot be empty.")
        record = self._record(record_id)
        self._require_individual(record, individual_password)
        record["name"] = name
        self._log("RECORD_RENAMED", f"Renamed {record['id'][:8]}")
        self._save()

    def create_folder(self, name: str) -> None:
        folder = name.strip()
        if not folder:
            raise VaultError("Folder name cannot be empty.")
        if len(folder) > 60:
            raise VaultError("Folder name is too long.")
        if folder in self._data["folders"]:
            raise VaultError("That folder already exists.")
        self._data["folders"].append(folder)
        self._log("FOLDER_CREATED", f"Created folder {folder!r}")
        self._save()

    def delete_folder(self, name: str) -> None:
        if name not in self._data["folders"]:
            raise VaultError("Folder not found.")
        if any(record.get("folder") == name for record in self._data["records"]):
            raise VaultError("Move or delete the records in this folder first.")
        self._data["folders"].remove(name)
        self._log("FOLDER_DELETED", f"Deleted folder {name!r}")
        self._save()

    def move_to_folder(
        self, record_id: str, folder: str, individual_password: Optional[str] = None
    ) -> None:
        if folder and folder not in self._data["folders"]:
            raise VaultError("Folder not found.")
        record = self._record(record_id)
        self._require_individual(record, individual_password)
        record["folder"] = folder
        self._log(
            "RECORD_MOVED",
            f"Moved {record['id'][:8]} to {folder!r}" if folder else f"Moved {record['id'][:8]} to root",
        )
        self._save()

    def set_immune(
        self,
        record_id: str,
        enabled: bool,
        master_password: Optional[str] = None,
        individual_password: Optional[str] = None,
    ) -> None:
        if master_password is not None and not self.verify_master(master_password):
            raise AuthenticationError("Master password is incorrect.")
        record = self._record(record_id)
        self._require_individual(record, individual_password)
        if enabled and record["single_use"]:
            raise VaultError("A single-use entry cannot also be marked immune.")
        record["immune"] = bool(enabled)
        self._log(
            "IMMUNE_CHANGED", f"Entry {record['id'][:8]} immune={bool(enabled)}"
        )
        self._save()

    def enable_single_use(
        self,
        record_id: str,
        master_password: Optional[str] = None,
        individual_password: Optional[str] = None,
    ) -> None:
        if master_password is not None and not self.verify_master(master_password):
            raise AuthenticationError("Master password is incorrect.")
        record = self._record(record_id)
        self._require_individual(record, individual_password)
        if record["single_use"]:
            raise VaultError("This entry is already single-use.")
        if record["immune"]:
            raise VaultError("Remove the immune flag before enabling single-use.")
        record["single_use"] = True
        self._log("SINGLE_USE_ENABLED", f"Entry {record['id'][:8]}")
        self._save()

    def delete_records(
        self,
        record_ids: Sequence[str],
        master_password: str,
        individual_passwords: Optional[Dict[str, str]] = None,
    ) -> int:
        if not self.verify_master(master_password):
            raise AuthenticationError("Master password is incorrect.")
        passwords = individual_passwords or {}
        records = []
        seen = set()
        for record_id in record_ids:
            if record_id in seen:
                continue
            seen.add(record_id)
            record = self._record(record_id)
            if record["immune"]:
                raise VaultError(
                    f"Entry {record['name']!r} is immune. Clear that flag first."
                )
            if self.is_protected(record):
                self.decrypt_record_secret(record_id, passwords.get(record_id))
            records.append(record)
        for record in records:
            self._data["records"].remove(record)
        self._log("RECORDS_DELETED", f"Deleted {len(records)} record(s)")
        self._save()
        return len(records)

    def delete_record(
        self,
        record_id: str,
        master_password: str,
        individual_password: Optional[str] = None,
    ) -> None:
        passwords = {record_id: individual_password} if individual_password else {}
        self.delete_records([record_id], master_password, passwords)

    def change_master_password(self, current_password: str, new_password: str) -> None:
        if not self.verify_master(current_password):
            raise AuthenticationError("Current master password is incorrect.")
        validate_new_password(new_password, "New master password")
        with _vault_write_lock(self.path):
            self._check_external_change()
            new_salt = secrets.token_bytes(SALT_LEN)
            new_key = _derive_key(new_password, new_salt, KDF_ITERATIONS)
            self._log("MASTER_PASSWORD_CHANGED", "Vault re-encrypted with a new master password")
            try:
                body = _pad_payload(_canonical_json(self._data))
                blob = _encode_envelope(
                    new_key, new_salt, KDF_ITERATIONS, body, OUTER_MAGIC, OUTER_AAD
                )
                _atomic_write(self.path, blob)
            except Exception:
                self._data["audit"].pop()
                raise
            self._key = new_key
            self._salt = new_salt
            self._iterations = KDF_ITERATIONS
            self._file_digest = hashlib.sha256(blob).digest()

    def wipe(self, master_password: Optional[str] = None) -> None:
        if master_password is not None and not self.verify_master(master_password):
            raise AuthenticationError("Master password is incorrect.")
        with _vault_write_lock(self.path):
            self._check_external_change()
            try:
                size = self.path.stat().st_size
                with self.path.open("r+b") as handle:
                    remaining = size
                    while remaining > 0:
                        chunk = secrets.token_bytes(min(65536, remaining))
                        handle.write(chunk)
                        remaining -= len(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
                self.path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise VaultError("The vault file could not be deleted.") from exc
            self._data = _new_vault_data()
            self._file_digest = None


# ---------------------------------------------------------------------------
# Interactive application
# ---------------------------------------------------------------------------


class LockedOut(Exception):
    pass


class CypherVaultApp:
    def __init__(self, vault_dir: Optional[Path] = None, term: Optional[Term] = None) -> None:
        self.vault_dir = Path(vault_dir) if vault_dir is not None else Vault.default_dir()
        self.term = term or Term()
        self.vault: Optional[Vault] = None
        self.stats = SessionStats()
        self.last_activity = time.time()
        try:
            self.idle_timeout = int(
                os.environ.get("CYPHER_IDLE_TIMEOUT", str(DEFAULT_IDLE_TIMEOUT))
            )
        except ValueError:
            self.idle_timeout = DEFAULT_IDLE_TIMEOUT

    # -- input helpers -----------------------------------------------------

    def _touch(self) -> None:
        self.last_activity = time.time()

    def read(self, prompt: str = "") -> str:
        value = input(prompt)
        self._touch()
        return value

    def read_secret(self, prompt: str) -> str:
        if not sys.stdin.isatty():
            # Piped input (tests, scripts) has no console for getpass to use.
            return self.read(prompt)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", getpass.GetPassWarning)
            value = getpass.getpass(prompt, stream=sys.stdout)
        self._touch()
        return value

    def pause(self, message: str = "Press Enter to continue...") -> None:
        self.read(message)

    def yes_no(self, prompt: str, default: bool = False) -> bool:
        suffix = "(Y/n): " if default else "(y/N): "
        answer = self.read(f"{self.term.yellow(prompt + ' ' + suffix)}").strip().lower()
        if not answer:
            return default
        return answer in ("y", "yes")

    def _check_idle(self) -> bool:
        if self.vault is None:
            return False
        if self.idle_timeout <= 0:
            return False
        if time.time() - self.last_activity > self.idle_timeout:
            self.vault = None
            self.term.clear()
            print(self.term.yellow("Session timed out and the vault was locked."))
            return True
        return False

    # -- authentication ----------------------------------------------------

    def authenticate(self) -> None:
        vault_path = self.vault_dir / Vault.FILENAME
        if not vault_path.exists():
            print(self.term.cyan("=== CREATE CYPHER VAULT ==="))
            print(f"Vault location: {self.vault_dir}")
            print(f"A new vault will be protected with a master password of at least {MIN_PASSWORD_LENGTH} characters.")
            print("There is no recovery key. Keep the master password somewhere safe.")
            while True:
                first = self.read_secret("Create Master Password: ")
                try:
                    validate_new_password(first, "Master password")
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                    continue
                second = self.read_secret("Confirm Master Password: ")
                if not secure_equals(first, second):
                    print(self.term.red("Passwords do not match. Try again."))
                    continue
                try:
                    self.vault = Vault.create(self.vault_dir, first)
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                    return
                print(self.term.green("Encrypted vault created."))
                self.pause()
                return

        print(self.term.cyan("=== UNLOCK CYPHER VAULT ==="))
        print(f"Vault: {vault_path}")
        for attempt in range(1, 6):
            password = self.read_secret("Master Password: ")
            try:
                self.vault = Vault.open(self.vault_dir, password)
                print(self.term.green("Vault unlocked."))
                return
            except AuthenticationError:
                remaining = 5 - attempt
                if remaining:
                    print(self.term.red(f"Incorrect password. {remaining} attempt(s) left."))
                continue
            except FormatError:
                raise VaultError("The vault could not be opened: it is damaged or not a Cypher Vault file.")
            except VaultError:
                raise
        raise LockedOut("Too many failed attempts. Closing Cypher Vault.")

    def require_master(self, purpose: str = "This menu") -> bool:
        if self.vault is None:
            return False
        password = self.read_secret("Master Password: ")
        if self.vault.verify_master(password):
            return True
        print(self.term.red(f"Incorrect master password. {purpose} remains locked."))
        self.pause()
        return False

    # -- main loop ---------------------------------------------------------

    def run(self) -> int:
        try:
            self.authenticate()
            while True:
                if self._check_idle():
                    self.authenticate()
                    continue
                assert self.vault is not None
                self.term.clear()
                print(self.term.cyan("=== CYPHER VAULT 2 ==="))
                print(self.term.bold(f"Time: {get_current_time()}"))
                print(f"Vault: {self.vault_dir}")
                print("1. Encrypt & Save")
                print("2. Manual Decrypt")
                print("3. Enter Vault")
                print("4. Wipe Entire Vault")
                print("5. Session Stats")
                print("6. Audit Log")
                print("7. Password Manager")
                print("8. Import / Export")
                print("0. Lock & Exit")
                choice = self.read("> ").strip()
                if choice == "0":
                    print("Vault locked. Goodbye.")
                    return 0
                if choice == "1":
                    self.encrypt_wizard()
                elif choice == "2":
                    self.manual_decrypt()
                elif choice == "3":
                    if self.require_master("Vault"):
                        self.vault_menu()
                elif choice == "4":
                    if self.wipe_vault_flow():
                        return 0
                elif choice == "5":
                    self.show_stats()
                elif choice == "6":
                    if self.require_master("Audit log"):
                        self.show_audit_log()
                elif choice == "7":
                    self.password_manager()
                elif choice == "8":
                    if self.require_master("Import / Export"):
                        self.share_menu()
                elif choice.upper() == "W":
                    if self.wipe_vault_flow():
                        return 0
        except LockedOut as exc:
            print(self.term.red(str(exc)))
            return 1
        except (VaultError, VaultConflict) as exc:
            print(self.term.red(f"Error: {exc}"))
            return 1
        except (EOFError, KeyboardInterrupt):
            print("\nVault locked.")
            return 130

    def show_stats(self) -> None:
        self.term.clear()
        print(self.term.bold(self.stats.summary()))
        print(f"Vault entries: {len(self.vault.records()) if self.vault else 0}")
        self.pause()

    def password_manager(self) -> None:
        while True:
            self.term.clear()
            print(self.term.cyan("=== PASSWORD MANAGER ==="))
            print("1. Change Master Password")
            print("2. Password and Lockout Notes")
            print("0. Back")
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                self.change_master_password_flow()
            elif choice == "2":
                self.term.clear()
                print(self.term.cyan("=== PASSWORD NOTES ==="))
                print("- Master passwords are verified against the encrypted vault; there is no backdoor.")
                print("- Five bad unlock attempts close the app; an offline copy can still be attacked,")
                print("  so use a strong, unique master password.")
                print("- Protected records require their individual password to view, edit, change/remove that")
                print("  password, or delete the record; mass operations enforce the same checks.")
                print("- The on-disk vault contains only its KDF header and authenticated ciphertext.")
                self.pause()

    def change_master_password_flow(self) -> None:
        current = self.read_secret("Current Master Password: ")
        new = self.read_secret("New Master Password: ")
        try:
            validate_new_password(new, "New master password")
        except VaultError as exc:
            print(self.term.red(str(exc)))
            self.pause()
            return
        confirm = self.read_secret("Confirm New Master Password: ")
        if not secure_equals(new, confirm):
            print(self.term.red("New passwords do not match."))
            self.pause()
            return
        try:
            self.vault.change_master_password(current, new)
            print(self.term.green("Master password changed. The vault was re-encrypted."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        self.pause()

    # -- encryption wizard -------------------------------------------------

    def _select_base(self) -> Optional[str]:
        print(self.term.bold("SELECT BASE:"))
        print("1. Base 2")
        print("2. Base 4")
        print("3. Base 8")
        print("4. Base 16")
        print("5. Base 32")
        print("6. Base 64")
        print("7. Base 128")
        print("8. Base 256 (hex)")
        print("0. Back")
        mapping = {"1": "2", "2": "4", "3": "8", "4": "16", "5": "32", "6": "64", "7": "128", "8": "256"}
        return mapping.get(self.read("> ").strip())

    def _print_cipher_menu(self) -> None:
        for number, label, _cipher_type in CIPHER_MENU:
            print(f"{number}. {label}")

    def _ask_key_for_cipher(self, cipher_type: str) -> str:
        if cipher_type == "psk":
            return self.read_secret("Shared Secret for Secure Seal: ")
        if cipher_type == "otp":
            return self.read("OTP Key (hex): ").strip()
        if cipher_type == "caesar":
            return self.read("Shift: ").strip()
        if cipher_type == "vigenere":
            return self.read("Vigenere Key (A-Z letters): ").strip()
        if cipher_type == "xor":
            return self.read("XOR Key: ").strip()
        if cipher_type == "rail_fence":
            return self.read("Number of Rails (2-10000): ").strip()
        if cipher_type == "affine":
            a = self.read("Affine 'a' value: ").strip()
            b = self.read("Affine 'b' value: ").strip()
            return f"{a},{b}"
        if cipher_type == "playfair":
            return self.read("Playfair Key (A-Z, J treated as I): ").strip()
        if cipher_type == "beaufort":
            return self.read("Beaufort Key (A-Z letters): ").strip()
        if cipher_type == "autokey":
            return self.read("Autokey Primer (A-Z letters): ").strip()
        if cipher_type == "columnar":
            return self.read("Columnar Key (A-Z letters): ").strip()
        return ""

    def _print_cipher_details(
        self, secret: Dict[str, Any], plaintext: Optional[str] = None
    ) -> None:
        cipher_type = str(secret.get("cipher", ""))
        print("-" * 50)
        print(self.term.cyan(f"Cipher: {cipher_display_name(cipher_type)}"))
        if cipher_type == "stacked":
            print(self.term.cyan("Stack:"))
            for index, op in enumerate(secret.get("ops", []), 1):
                op_type = str(op.get("cipher", ""))
                key = op.get("key", "")
                if op_type == "base":
                    print(f"  {index}. Base-{key}")
                else:
                    shown_key = str(key) if key not in ("", "N/A") else "(none)"
                    print(f"  {index}. {cipher_display_name(op_type)} | Key: {shown_key}")
        else:
            key = secret.get("key", "")
            if cipher_type.startswith("base"):
                print(self.term.cyan("Key: (none; encoding only)"))
            else:
                shown_key = str(key) if key not in ("", "N/A") else "(none)"
                print(self.term.cyan(f"Key: {shown_key}"))
        print(self.term.cyan("Ciphertext:"))
        print(secret.get("ciphertext", ""))
        if plaintext is not None:
            print(self.term.green("Plaintext:"))
            print(plaintext)
        print("-" * 50)

    def _ask_new_individual_password(self) -> str:
        first = self.read_secret("Set individual password (optional, Enter to skip): ")
        if not first:
            return ""
        try:
            validate_new_password(first, "Individual password")
        except VaultError as exc:
            print(self.term.yellow(f"{exc} Skipping individual password."))
            return ""
        second = self.read_secret("Confirm individual password: ")
        if not secure_equals(first, second):
            print(self.term.yellow("Individual passwords do not match. Skipping individual password."))
            return ""
        return first

    def _read_plaintext(self) -> Optional[str]:
        text = self.read("Enter Plaintext (empty to cancel): ")
        if text == "":
            print(self.term.yellow("Cancelled."))
            return None
        return text

    def _finish_new_record(self, name: str, secret: Dict[str, Any]) -> None:
        individual = self._ask_new_individual_password()
        single_use = self.yes_no("Single-use entry?")
        record = self.vault.create_record(
            name,
            secret,
            individual_password=individual or None,
            single_use=single_use,
        )
        self.stats.encrypted += 1
        print(self.term.green(f"Saved {record['name']} [{record['id'][:8]}] ({cipher_display_name(str(secret.get('cipher')))})."))
        self._print_cipher_details(secret)
        self.pause()

    def encrypt_wizard(self) -> None:
        self.term.clear()
        print(self.term.cyan("=== ENCRYPT & SAVE ==="))
        print("The vault always protects saved entries with authenticated encryption.")
        print("These choices only select the optional text transform stored inside the vault.")
        self._print_cipher_menu()
        print("S. Stack Mode")
        print("0. Back")
        choice = self.read("> ").strip()
        if choice == "0":
            return
        if choice.upper() == "S":
            self.stack_wizard()
            return
        text = self._read_plaintext()
        if text is None:
            self.pause()
            return
        try:
            secret = self._build_secret(choice, text)
        except VaultError as exc:
            print(self.term.red(f"Encryption error: {exc}"))
            self.pause()
            return
        if secret is None:
            return
        name = self.read("Vault Entry Name (optional): ").strip()
        self._finish_new_record(name, secret)

    def _build_secret(self, choice: str, text: str) -> Optional[Dict[str, Any]]:
        cipher_type = MANUAL_CIPHER_MAP.get(choice)
        if cipher_type is None:
            print(self.term.red("Invalid selection."))
            self.pause()
            return None
        if cipher_type == "base":
            base = self._select_base()
            if not base:
                return None
            return {
                "cipher": f"base{base}",
                "key": "N/A",
                "ciphertext": multi_base_codec(text, base, encrypt=True),
            }
        if cipher_type == "otp":
            ciphertext, key = otp_encrypt(text)
            return {"cipher": "otp", "key": key, "ciphertext": ciphertext}
        key = self._ask_key_for_cipher(cipher_type)
        normalized = normalize_stack_op(cipher_type, key)
        ciphertext = _apply_stack_op(normalized, text, encrypt=True)
        return {
            "cipher": cipher_type,
            "key": normalized.get("key", ""),
            "ciphertext": ciphertext,
        }

    def _ask_stack_parameters(self, choice: str) -> Optional[Dict[str, str]]:
        mapping = {
            "1": ("atbash", ""),
            "2": ("rot13", ""),
            "3": ("caesar", ""),
            "4": ("vigenere", ""),
            "5": ("xor", ""),
            "6": ("rail_fence", ""),
            "7": ("affine", ""),
            "8": ("morse", ""),
            "9": ("camouflage", ""),
            "10": ("playfair", ""),
            "11": ("beaufort", ""),
            "12": ("autokey", ""),
            "13": ("columnar", ""),
            "14": ("rot47", ""),
            "15": ("base", ""),
            "16": ("psk", ""),
            "17": ("otp", ""),
        }
        if choice not in mapping:
            return None
        cipher_type, default_key = mapping[choice]
        del default_key
        if cipher_type == "base":
            base = self._select_base()
            if not base:
                return None
            key = base
        elif cipher_type == "otp":
            key = ""
        else:
            key = self._ask_key_for_cipher(cipher_type)
        return normalize_stack_op(cipher_type, key)

    def _stack_build_loop(
        self,
        title: str = "ENCRYPTION STACK",
        finish_label: str = "E. Encrypt & Save",
    ) -> Optional[List[Dict[str, str]]]:
        self.term.clear()
        ops: List[Dict[str, str]] = []
        print(self.term.cyan(f"=== {title} ==="))
        print("Build a sequence of ciphers to apply in order:")
        while True:
            current = " -> ".join(op["cipher"] for op in ops) if ops else "(empty)"
            print(f"\nCurrent stack: {self.term.cyan(current)}")
            print("1. Atbash")
            print("2. ROT13")
            print("3. Caesar")
            print("4. Vigenere")
            print("5. XOR")
            print("6. Rail Fence")
            print("7. Affine")
            print("8. Morse")
            print("9. Camouflage")
            print("10. Playfair (5x5)")
            print("11. Beaufort")
            print("12. Autokey")
            print("13. Columnar Transposition")
            print("14. ROT47")
            print("15. Base encoding")
            print("16. Secure Seal (PSK)")
            print("17. One-time pad (OTP)")
            print(f"S. Show Stack | C. Clear Stack | {finish_label} | 0. Back")
            choice = self.read("> ").strip().upper()
            if choice == "0":
                return None
            if choice == "S":
                if not ops:
                    print(self.term.yellow("Stack is empty."))
                else:
                    for index, op in enumerate(ops, 1):
                        key = op.get("key")
                        print(f"{index}. {op['cipher'].upper()}" + (f" (key: {key})" if key else ""))
                    print(f"Layers: {len(ops)}")
                continue
            if choice == "C":
                ops = []
                print(self.term.green("Stack cleared."))
                continue
            if choice in ("E", "D"):
                if not ops:
                    print(self.term.yellow("Stack is empty. Add a cipher first."))
                    continue
                return ops
            try:
                op = self._ask_stack_parameters(choice)
            except VaultError as exc:
                print(self.term.red(str(exc)))
                continue
            if op is None:
                print(self.term.red("Invalid selection."))
            else:
                ops.append(op)

    def stack_wizard(self) -> None:
        ops = self._stack_build_loop()
        if ops is None:
            return
        text = self._read_plaintext()
        if text is None:
            self.pause()
            return
        try:
            ciphertext = encrypt_stack(text, ops)
        except VaultError as exc:
            print(self.term.red(f"Stack encryption error: {exc}"))
            self.pause()
            return
        name = self.read("Vault Entry Name (optional): ").strip()
        secret = {
            "cipher": "stacked",
            "key": "",
            "ops": [dict(op) for op in ops],
            "ciphertext": ciphertext,
        }
        self._finish_new_record(name, secret)

    # -- manual decrypt ----------------------------------------------------

    def manual_decrypt(self) -> None:
        self.term.clear()
        print(self.term.cyan("=== MANUAL DECRYPT ==="))
        self._print_cipher_menu()
        print("0. Back")
        choice = self.read("> ").strip()
        if choice == "0" or not choice:
            return
        cipher_type = MANUAL_CIPHER_MAP.get(choice)
        if cipher_type is None:
            print(self.term.red("Invalid selection."))
            self.pause()
            return
        if cipher_type == "base":
            base = self._select_base()
            if not base:
                return
            cipher_type = f"base{base}"
        ciphertext = self.read("Enter Ciphertext: ")
        if ciphertext == "":
            return
        try:
            key = "" if cipher_type.startswith("base") else self._ask_key_for_cipher(cipher_type)
            if not cipher_type.startswith("base"):
                key = normalize_stack_op(cipher_type, key).get("key", "")
            secret = {"cipher": cipher_type, "key": key, "ciphertext": ciphertext}
            plaintext = decrypt_secret(secret)
        except VaultError as exc:
            print(self.term.red(f"Decryption failed: {exc}"))
            self.vault.record_audit("MANUAL_DECRYPT_FAILED", f"Cipher: {cipher_type}", False)
            self.pause()
            return
        self.stats.decrypted += 1
        self.vault.record_audit("MANUAL_DECRYPT", f"Cipher: {cipher_type}", True)
        self._print_cipher_details(secret, plaintext)
        self.pause()

    # -- vault screens -----------------------------------------------------

    def _individual_password_for(self, record: Dict[str, Any]) -> Optional[str]:
        if not self.vault.is_protected(record):
            return None
        return self.read_secret("Individual Password: ")

    def vault_menu(self) -> None:
        while True:
            if self._check_idle():
                return
            self.term.clear()
            records = self.vault.records()
            print(self.term.cyan("=== VAULT CONTENT ==="))
            print(self.term.bold(f"Time: {get_current_time()}"))
            if not records:
                print(self.term.yellow("Vault is empty."))
            else:
                for index, record in enumerate(records, 1):
                    flags = []
                    if self.vault.is_protected(record):
                        flags.append(self.term.cyan("[PWD]"))
                    if record["immune"]:
                        flags.append(self.term.yellow("[IMM]"))
                    if record["single_use"]:
                        flags.append(self.term.red("[ONE]"))
                    flag_text = " ".join(flags) if flags else "[OPEN]"
                    folder = f" | Folder: {record['folder']}" if record["folder"] else ""
                    print(
                        f"{index}. {flag_text} {record['name']} | {cipher_display_name(str(record.get('secret', {}).get('cipher', 'protected')))}"
                        f" | Views: {record['view_count']} | Last: {_display_time(record['last_viewed'])}{folder}"
                    )
            print()
            print(self.term.bold("R. Rename | F. Folder Mode | M. Mass Operations | W. Wipe Vault | 0. Back"))
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice.upper() == "R":
                self.rename_record_flow()
            elif choice.upper() == "F":
                self.folder_menu()
            elif choice.upper() == "M":
                self.mass_menu()
            elif choice.upper() == "W":
                if self.wipe_vault_flow():
                    raise SystemExit(0)
            elif choice.isdigit():
                index = int(choice) - 1
                if 0 <= index < len(records):
                    self.record_menu(records[index]["id"])
                else:
                    print(self.term.red("Invalid selection."))
                    self.pause()

    def rename_record_flow(self) -> None:
        records = self.vault.records()
        if not records:
            print(self.term.yellow("No entries to rename."))
            self.pause()
            return
        for index, record in enumerate(records, 1):
            print(f"{index}. {record['name']}")
        try:
            index = int(self.read("Select entry to rename: ").strip()) - 1
            if not (0 <= index < len(records)):
                raise ValueError
            new_name = self.read("New name: ").strip()
            individual = self._individual_password_for(records[index])
            self.vault.rename_record(records[index]["id"], new_name, individual)
            print(self.term.green("Entry renamed."))
        except ValueError:
            print(self.term.red("Invalid selection or empty name."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        self.pause()

    def record_menu(self, record_id: str) -> None:
        while True:
            if self._check_idle():
                return
            self.term.clear()
            try:
                record = self.vault._record(record_id)
            except VaultError:
                return
            protected = "password protected" if self.vault.is_protected(record) else "no individual password"
            flags = []
            if record["immune"]:
                flags.append("immune")
            if record["single_use"]:
                flags.append("single-use")
            flag_text = ", ".join(flags) if flags else "normal"
            print(self.term.bold(f"ENTRY: {record['name']}"))
            print(f"Status: {protected}; {flag_text}; created {_display_time(record['created'])}")
            print(f"Views: {record['view_count']}; last viewed: {_display_time(record['last_viewed'])}")
            print("-" * 50)
            print("1. Decrypt / View")
            print("2. Set or Change Individual Password")
            print("3. Toggle Immune")
            print("4. Enable Single-Use")
            print("5. Delete Entry")
            print("6. Export Entry")
            print("0. Back")
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                if self.view_record(record):
                    return
            elif choice == "2":
                self.change_individual_password_flow(record)
            elif choice == "3":
                individual = self._individual_password_for(record)
                try:
                    self.vault.set_immune(
                        record_id,
                        not record["immune"],
                        individual_password=individual,
                    )
                    print(self.term.green(f"Immune flag {'enabled' if not record['immune'] else 'cleared'}."))
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                self.pause()
            elif choice == "4":
                individual = self._individual_password_for(record)
                try:
                    self.vault.enable_single_use(
                        record_id, individual_password=individual
                    )
                    print(self.term.green("Single-use enabled. The next successful view deletes this entry."))
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                self.pause()
            elif choice == "6":
                self.export_record_flow(record)
            elif choice == "5":
                if record["immune"]:
                    print(self.term.red("This entry is immune. Clear that flag before deleting it."))
                    self.pause()
                    continue
                master = self.read_secret("Confirm Master Password: ")
                individual = self._individual_password_for(record)
                try:
                    self.vault.delete_record(record_id, master, individual)
                    print(self.term.green("Entry deleted."))
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                    self.pause()
                    continue
                self.pause()
                return
            else:
                print(self.term.red("Invalid selection."))
                self.pause()

    def view_record(self, record: Dict[str, Any]) -> bool:
        """Return True if the entry was deleted after a single-use view."""
        individual = None
        try:
            individual = self._individual_password_for(record)
            secret = self.vault.decrypt_record_secret(record["id"], individual)
            plaintext = decrypt_secret(secret)
        except VaultError as exc:
            print(self.term.red(f"Decryption failed: {exc}"))
            self.vault.record_audit("RECORD_DECRYPT_FAILED", f"Entry {record['id'][:8]}", False)
            self.pause()
            return False
        deleted = self.vault.complete_view(record["id"], individual)
        self.stats.decrypted += 1
        self._print_cipher_details(secret, plaintext)
        if deleted:
            print(self.term.red("Single-use entry deleted after this view."))
        self.pause()
        return deleted

    def change_individual_password_flow(self, record: Dict[str, Any]) -> None:
        try:
            if self.vault.is_protected(record):
                current = self.read_secret("Current Individual Password: ")
                new = self.read_secret("New individual password (empty to remove): ")
                if new:
                    confirm = self.read_secret("Confirm new individual password: ")
                    if not secure_equals(new, confirm):
                        print(self.term.red("New passwords do not match."))
                        self.pause()
                        return
                self.vault.set_individual_password(record["id"], new, current)
                print(self.term.green("Individual password removed." if not new else "Individual password changed."))
            else:
                new = self.read_secret("New Individual Password: ")
                if not new:
                    print(self.term.yellow("No change."))
                    self.pause()
                    return
                confirm = self.read_secret("Confirm Individual Password: ")
                if not secure_equals(new, confirm):
                    print(self.term.red("Passwords do not match."))
                    self.pause()
                    return
                self.vault.set_individual_password(record["id"], new)
                print(self.term.green("Individual password set. It will be required to view, change, or remove it."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        self.pause()

    # -- portable cipher files ---------------------------------------------

    def _share_entry_for_record(
        self, record: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        try:
            individual = self._individual_password_for(record)
            secret = self.vault.decrypt_record_secret(record["id"], individual)
        except VaultError as exc:
            print(self.term.red(f"Export failed: {exc}"))
            return None
        return {"name": record["name"], "secret": secret}

    def _encrypt_file_payload(self, plaintext: str) -> Optional[Dict[str, Any]]:
        self.term.clear()
        print(self.term.cyan("=== ENCRYPT CIPHER FILE ==="))
        print("Choose the cipher that will protect this .cvshare file:")
        print(self.term.yellow("Secure Seal is authenticated encryption. Classical/encoding choices are weaker; do not use them alone for real secrets."))
        self._print_cipher_menu()
        print("S. Stack Mode")
        print("0. Back")
        choice = self.read("> ").strip()
        if choice == "0":
            return None
        if choice.upper() == "S":
            ops = self._stack_build_loop("ENCRYPT CIPHER FILE: STACK", "E. Use Stack")
            if ops is None:
                return None
            try:
                ciphertext = encrypt_stack(plaintext, ops)
            except VaultError as exc:
                print(self.term.red(f"File encryption error: {exc}"))
                self.pause()
                return None
            return {
                "cipher": "stacked",
                "key": "",
                "ops": [dict(op) for op in ops],
                "ciphertext": ciphertext,
            }
        try:
            return self._build_secret(choice, plaintext)
        except VaultError as exc:
            print(self.term.red(f"File encryption error: {exc}"))
            self.pause()
            return None

    def _finish_export(self, entries: Sequence[Dict[str, Any]], suggested: str) -> None:
        file_secret: Dict[str, Dict[str, Any]] = {}

        def encrypt_file(plaintext: str) -> Dict[str, Any]:
            secret = self._encrypt_file_payload(plaintext)
            if secret is None:
                raise _ExportCancelled()
            file_secret["secret"] = secret
            return secret

        try:
            text = make_share_text(entries, encrypt_file)
            path = write_share_export(text, suggested)
            self.vault.record_audit(
                "CIPHER_FILE_EXPORTED", f"{len(entries)} entry(s) to {path.name}"
            )
        except _ExportCancelled:
            return
        except (VaultError, OSError) as exc:
            print(self.term.red(f"Export failed: {exc}"))
            self.pause()
            return
        print(self.term.green(f"Exported {len(entries)} entry(s) to {path}"))
        print(self.term.cyan("File cipher details:"))
        self._print_cipher_details(file_secret["secret"])
        self.pause()

    def export_record_flow(self, record: Dict[str, Any]) -> None:
        entry = self._share_entry_for_record(record)
        if entry is None:
            self.pause()
            return
        self._finish_export([entry], "cipher")

    def export_entries_flow(self, all_entries: bool = False) -> None:
        records = self.vault.records()
        if not records:
            print(self.term.yellow("Vault is empty."))
            self.pause()
            return
        if all_entries:
            selected = records
        else:
            for index, record in enumerate(records, 1):
                print(f"{index}. {record['name']}")
            raw = self.read("Entry numbers separated by spaces: ").strip()
            if not raw:
                return
            try:
                indexes = []
                for token in raw.split():
                    number = int(token) - 1
                    if not (0 <= number < len(records)):
                        raise ValueError
                    if number not in indexes:
                        indexes.append(number)
            except ValueError:
                print(self.term.red("Invalid selection."))
                self.pause()
                return
            selected = [records[number] for number in indexes]
        entries = []
        for record in selected:
            entry = self._share_entry_for_record(record)
            if entry is None:
                self.pause()
                return
            entries.append(entry)
        suggested = "cipher" if len(selected) == 1 else "vault-export"
        self._finish_export(entries, suggested)

    def _choose_share_file(self) -> Optional[Path]:
        folder = default_export_dir()
        files: List[Path] = []
        try:
            if folder.is_dir():
                files = sorted(
                    folder.glob(f"*{SHARE_EXTENSION}"),
                    key=lambda path: path.stat().st_mtime,
                    reverse=True,
                )[:20]
        except OSError:
            files = []
        if files:
            print(f"Cipher files in {folder}:")
            for index, path in enumerate(files, 1):
                print(f"{index}. {path.name}")
            raw = self.read("Select a number or enter a path (0 Back): ").strip()
        else:
            print(self.term.yellow(f"No cipher files in {folder}."))
            raw = self.read("Cipher file path (0 Back): ").strip()
        if raw in ("", "0"):
            return None
        raw = raw.strip('"')
        if raw.isdigit() and files:
            index = int(raw) - 1
            if 0 <= index < len(files):
                return files[index]
            print(self.term.red("Invalid selection."))
            self.pause()
            return None
        return Path(raw).expanduser()

    def _unlock_cipher_file(self, path: Path) -> Optional[List[Dict[str, Any]]]:
        try:
            recipe, ciphertext = read_share_file(path)
        except VaultError as exc:
            print(self.term.red(str(exc)))
            self.pause()
            return None
        if recipe["cipher"] == "stacked":
            names = " -> ".join(
                cipher_display_name(op["cipher"]) if op["cipher"] != "base" else f"Base-{op['key']}"
                for op in recipe["ops"]
            )
            print(self.term.cyan(f"File cipher: Stack ({names})"))
        else:
            print(self.term.cyan(f"File cipher: {cipher_display_name(recipe['cipher'])}"))
        try:
            keys = [
                self._ask_key_for_cipher(cipher_type)
                for cipher_type in share_recipe_ciphers(recipe)
            ]
            return decrypt_share_entries(recipe, ciphertext, keys)
        except VaultError as exc:
            print(self.term.red(str(exc)))
            self.pause()
            return None

    def read_cipher_file_flow(self) -> None:
        path = self._choose_share_file()
        if path is None:
            return
        entries = self._unlock_cipher_file(path)
        if entries is None:
            return
        print(self.term.cyan(f"\n--- {path.name}: {len(entries)} entry(s) ---"))
        read_count = 0
        for entry in entries:
            try:
                plaintext = decrypt_secret(entry["secret"])
            except VaultError as exc:
                print(self.term.red(f"{entry['name']}: {exc}"))
                continue
            read_count += 1
            print(self.term.bold(f"\nENTRY: {entry['name']}"))
            self._print_cipher_details(entry["secret"], plaintext)
        try:
            self.vault.record_audit(
                "CIPHER_FILE_READ",
                f"{path.name}: {read_count}/{len(entries)} entry(s)",
                read_count > 0,
            )
        except VaultConflict:
            raise
        except VaultError as exc:
            print(self.term.red(f"Read audit could not be saved: {exc}"))
        self.pause()

    def import_cipher_file_flow(self) -> None:
        path = self._choose_share_file()
        if path is None:
            return
        entries = self._unlock_cipher_file(path)
        if entries is None:
            return
        try:
            imported = self.vault.import_records(entries)
        except VaultError as exc:
            print(self.term.red(str(exc)))
            self.pause()
            return
        print(self.term.green(f"Imported {len(imported)} entry(s) from {path.name}:"))
        for record in imported:
            print(self.term.bold(f"\nENTRY: {record['name']} [{record['id'][:8]}]"))
            try:
                plaintext = decrypt_secret(record["secret"])
            except VaultError as exc:
                print(self.term.red(f"Imported entry could not be shown: {exc}"))
                continue
            self._print_cipher_details(record["secret"], plaintext)
        self.pause()

    def share_menu(self) -> None:
        while True:
            self.term.clear()
            print(self.term.cyan("=== IMPORT / EXPORT ==="))
            print("1. Export chosen entries")
            print("2. Export all entries")
            print("3. Read cipher file")
            print("4. Import into vault")
            print("0. Back")
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                self.export_entries_flow(all_entries=False)
            elif choice == "2":
                self.export_entries_flow(all_entries=True)
            elif choice == "3":
                self.read_cipher_file_flow()
            elif choice == "4":
                self.import_cipher_file_flow()
            else:
                print(self.term.red("Invalid selection."))
                self.pause()

    # -- folders -----------------------------------------------------------

    def folder_menu(self) -> None:
        while True:
            self.term.clear()
            print(self.term.cyan("=== FOLDER MODE ==="))
            print(f"Folders: {', '.join(self.vault.folders()) or '(none)'}")
            print("1. Create Folder")
            print("2. Move Entry to Folder")
            print("3. Browse Folders")
            print("4. Delete Empty Folder")
            print("0. Back")
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                try:
                    self.vault.create_folder(self.read("Folder name: ").strip())
                    print(self.term.green("Folder created."))
                except VaultError as exc:
                    print(self.term.red(str(exc)))
                self.pause()
            elif choice == "2":
                self.move_to_folder_flow()
            elif choice == "3":
                self.browse_folders()
            elif choice == "4":
                self.delete_folder_flow()

    def move_to_folder_flow(self) -> None:
        records = self.vault.records()
        folders = self.vault.folders()
        if not records or not folders:
            print(self.term.yellow("You need at least one entry and one folder."))
            self.pause()
            return
        for index, record in enumerate(records, 1):
            print(f"{index}. {record['name']} (currently: {record['folder'] or 'root'})")
        print(f"Folders: {', '.join(folders)}")
        try:
            index = int(self.read("Select entry: ").strip()) - 1
            if not (0 <= index < len(records)):
                raise ValueError
            folder = self.read("Folder name (empty for root): ").strip()
            individual = self._individual_password_for(records[index])
            self.vault.move_to_folder(records[index]["id"], folder, individual)
            print(self.term.green("Entry moved."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        except ValueError:
            print(self.term.red("Invalid selection."))
        self.pause()

    def browse_folders(self) -> None:
        folders = self.vault.folders()
        if not folders:
            print(self.term.yellow("No folders exist."))
            self.pause()
            return
        for index, folder in enumerate(folders, 1):
            print(f"{index}. {folder}")
        try:
            index = int(self.read("Select folder: ").strip()) - 1
            if not (0 <= index < len(folders)):
                raise ValueError
        except ValueError:
            print(self.term.red("Invalid selection."))
            self.pause()
            return
        folder = folders[index]
        entries = [record for record in self.vault.records() if record["folder"] == folder]
        print(f"\nEntries in {folder}:")
        if not entries:
            print("  (empty)")
        for record in entries:
            print(f"  - {record['name']}")
        self.pause()

    def delete_folder_flow(self) -> None:
        folders = self.vault.folders()
        if not folders:
            print(self.term.yellow("No folders exist."))
            self.pause()
            return
        for index, folder in enumerate(folders, 1):
            print(f"{index}. {folder}")
        try:
            index = int(self.read("Select folder to delete: ").strip()) - 1
            if not (0 <= index < len(folders)):
                raise ValueError
            self.vault.delete_folder(folders[index])
            print(self.term.green("Folder deleted."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        except ValueError:
            print(self.term.red("Invalid selection."))
        self.pause()

    # -- mass operations ---------------------------------------------------

    def mass_menu(self) -> None:
        selected_ids: List[str] = []
        while True:
            self.term.clear()
            records = self.vault.records()
            selected_ids = [rid for rid in selected_ids if any(record["id"] == rid for record in records)]
            print(self.term.cyan("=== MASS OPERATIONS ==="))
            print(f"Selected entries: {len(selected_ids)}")
            print("1. Select Entries")
            print("2. Mass Decrypt")
            print("3. Mass Delete")
            print("4. Clear Selection")
            print("0. Back")
            choice = self.read("> ").strip()
            if choice == "0":
                return
            if choice == "1":
                if not records:
                    print(self.term.yellow("Vault is empty."))
                    self.pause()
                    continue
                for index, record in enumerate(records, 1):
                    marker = "[X]" if record["id"] in selected_ids else "[ ]"
                    print(f"{index}. {marker} {record['name']}")
                raw = self.read("Entry numbers separated by spaces (empty to finish): ").strip()
                if raw:
                    try:
                        for token in raw.split():
                            index = int(token) - 1
                            if not (0 <= index < len(records)):
                                raise ValueError
                            rid = records[index]["id"]
                            if rid not in selected_ids:
                                selected_ids.append(rid)
                    except ValueError:
                        print(self.term.red("Invalid number in selection."))
                        self.pause()
            elif choice == "2":
                self.mass_decrypt(selected_ids)
                selected_ids = []
            elif choice == "3":
                self.mass_delete(selected_ids)
                selected_ids = []
            elif choice == "4":
                selected_ids = []
                print(self.term.green("Selection cleared."))
                self.pause()

    def mass_decrypt(self, record_ids: Sequence[str]) -> None:
        if not record_ids:
            print(self.term.yellow("No entries selected."))
            self.pause()
            return
        self.term.clear()
        for index, record_id in enumerate(list(record_ids), 1):
            try:
                record = self.vault._record(record_id)
            except VaultError:
                continue
            print(f"\n--- {index}/{len(record_ids)}: {record['name']} ---")
            if self.view_record(record):
                continue
        print(self.term.green("Mass decryption finished."))
        self.pause()

    def mass_delete(self, record_ids: Sequence[str]) -> None:
        if not record_ids:
            print(self.term.yellow("No entries selected."))
            self.pause()
            return
        records = [self.vault._record(rid) for rid in record_ids if any(r["id"] == rid for r in self.vault.records())]
        if any(record["immune"] for record in records):
            print(self.term.red("Selection includes an immune entry. Clear its immune flag first."))
            self.pause()
            return
        print(self.term.red(f"Delete {len(records)} selected entries permanently?"))
        if not self.yes_no("Confirm mass delete"):
            return
        master = self.read_secret("Confirm Master Password: ")
        passwords: Dict[str, str] = {}
        try:
            for record in records:
                if self.vault.is_protected(record):
                    passwords[record["id"]] = self.read_secret(
                        f"Individual Password for {record['name']}: "
                    )
            count = self.vault.delete_records([r["id"] for r in records], master, passwords)
            print(self.term.green(f"{count} entries deleted."))
        except VaultError as exc:
            print(self.term.red(str(exc)))
        self.pause()

    # -- audit -------------------------------------------------------------

    def show_audit_log(self) -> None:
        while True:
            self.term.clear()
            entries = self.vault.audit_entries()
            print(self.term.cyan("=== AUDIT LOG ==="))
            print(f"Total entries: {len(entries)}")
            print("S. Search | 0. Back\n")
            for entry in entries[-20:]:
                mark = self.term.green("[OK]") if entry.get("success", True) else self.term.red("[FAIL]")
                print(f"{mark} [{entry.get('timestamp', '')}] {entry.get('action', '')}")
                if entry.get("details"):
                    print(f"    {entry['details']}")
            choice = self.read("\n> ").strip().upper()
            if choice in ("0", "B"):
                return
            if choice == "S":
                term = self.read("Search term: ").strip().lower()
                results = []
                for entry in entries:
                    haystack = " ".join(
                        str(entry.get(key, "")) for key in ("timestamp", "action", "details")
                    ).lower()
                    if term in haystack:
                        results.append(entry)
                print(self.term.green(f"Found {len(results)} result(s)."))
                for entry in results[-30:]:
                    print(f"[{entry.get('timestamp', '')}] {entry.get('action', '')} - {entry.get('details', '')}")
                self.pause()

    # -- wipe --------------------------------------------------------------

    def wipe_vault_flow(self) -> bool:
        self.term.clear()
        print(self.term.red("=== WIPE ENTIRE VAULT ==="))
        print("Emergency wipe permanently deletes all entries, folders, history, and the vault file.")
        if not self.yes_no("Wipe entire vault now?"):
            return False
        try:
            self.vault.wipe()
        except (VaultError, VaultConflict) as exc:
            print(self.term.red(str(exc)))
            return False
        self.vault = None
        print(self.term.green("Vault wiped. No vault file remains."))
        return True


def parse_cli(argv: Sequence[str]) -> Tuple[Optional[Path], bool]:
    vault_dir: Optional[Path] = None
    show_help = False
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--version":
            print(f"{APP_NAME} {VERSION}")
            raise SystemExit(0)
        if arg in ("-h", "--help"):
            show_help = True
            index += 1
            continue
        if arg == "--vault-dir":
            if index + 1 >= len(argv):
                raise SystemExit("--vault-dir needs a path")
            vault_dir = Path(argv[index + 1]).expanduser()
            index += 2
            continue
        if arg.startswith("--vault-dir="):
            vault_dir = Path(arg.split("=", 1)[1]).expanduser()
            index += 1
            continue
        raise SystemExit(f"Unknown argument: {arg}\nTry --help.")
    return vault_dir, show_help


def print_help() -> None:
    print(f"{APP_NAME} {VERSION}")
    print("Usage: CypherVault.py [--vault-dir PATH] [--version] [--help]")
    print()
    print("Environment:")
    print("  CYPHER_VAULT_DIR     Override the vault folder.")
    print("  CYPHER_EXPORT_DIR    Override where cipher files are exported/searched.")
    print("  CYPHER_IDLE_TIMEOUT  Idle seconds before locking (default 900, 0 disables).")
    print("  NO_COLOR             Disable ANSI colour.")
    print("  CYPHER_NO_CLEAR      Disable screen clearing.")
    print()
    print("Default vault folder:")
    print(f"  {Vault.default_dir()}")
    print("Default cipher-file folder:")
    print(f"  {default_export_dir()}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    vault_dir, show_help = parse_cli(args)
    if show_help:
        print_help()
        return 0
    app = CypherVaultApp(vault_dir=vault_dir)
    return app.run()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nVault locked.")
        raise SystemExit(130)
