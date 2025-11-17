# passphrase-crypto

Educational Rust CLI demonstrating multiple cryptographic operations:

- Argon2 password hashing (recommended for password storage)
- MD5 hashing (insecure — shown only for demonstration)
- AES-GCM symmetric encryption/decryption (key derived from passphrase via SHA-256 for demo)
- RSA key generation and RSA-OAEP encryption/decryption (asymmetric encryption demo)

IMPORTANT SAFETY & LEGAL NOTES

- Only run this software on files and systems you own or on which you have explicit written permission to test.
- MD5 is cryptographically broken and MUST NOT be used for password storage or authentication. It is included here for educational/compatibility demonstration only.
- Argon2 (hash-argon2 / verify-argon2) is the recommended password hash method in this project.
- The AES key derivation in this demo is SHA-256(passphrase) for simplicity ONLY. For real-world systems use a proper KDF (Argon2id, PBKDF2, or HKDF) with a salt and appropriate parameters.
- RSA encryption in this demo uses OpenSSL RSA functions and is intended for small messages. For large files, use hybrid encryption (encrypt data with AES and wrap the AES key with RSA).

Prerequisites

- Rust toolchain (rustup, cargo). Install from https://rustup.rs
- pkg-config and OpenSSL development libraries (for the openssl crate):
  - Debian/Ubuntu: sudo apt install pkg-config libssl-dev
  - Fedora: sudo dnf install pkg-config openssl-devel
  - macOS (Homebrew): brew install openssl@3 pkg-config
  - If you prefer using system OpenSSL instead of the vendored one, edit Cargo.toml and remove the "vendored" feature for openssl.

Build

- Build debug (fast):
  cargo build
- Build release (optimized):
  cargo build --release

Run (usage)
This program uses subcommands. When running with cargo, pass program arguments after `--` so cargo doesn't interpret them.

- Show usage/help (no args prints usage and exits with an error code):
  cargo run --

- Argon2: hash a passphrase (writes PHC-encoded Argon2 string to password file)
  cargo run -- hash-argon2 <passphrase.txt> <password.txt>
  Example:
  echo -n 'my secret passphrase' > passphrase.txt
  cargo run -- hash-argon2 passphrase.txt password.txt
  The password.txt will contain a PHC-format Argon2 string, e.g.:
  $argon2id$v=19$m=4096,t=3,p=1$<salt>$<hash>

- Argon2: verify a passphrase against a stored Argon2 hash
  cargo run -- verify-argon2 <passphrase.txt> <password.txt>
  Example:
  cargo run -- verify-argon2 passphrase.txt password.txt

- MD5 (INSECURE demo): compute MD5 hex of the passphrase and write to file
  cargo run -- hash-md5 <passphrase.txt> <out.md5>
  Example:
  cargo run -- hash-md5 passphrase.txt md5.txt
  md5.txt will contain a hex string like:
  5e884898da28047151d0e56f8dc6292773603d0d

- AES-GCM encrypt: symmetric encryption using a key derived (demo) from passphrase
  Format: ciphertext is base64(nonce || ciphertext), nonce is 12 bytes.
  cargo run -- aes-encrypt <passphrase.txt> <in_plain.txt> <out_cipher.b64>
  Example:
  echo -n 'Hello, AES and RSA test' > plaintext.txt
  cargo run -- aes-encrypt passphrase.txt plaintext.txt cipher.b64

- AES-GCM decrypt:
  cargo run -- aes-decrypt <passphrase.txt> <in_cipher.b64> <out_plain.txt>
  Example:
  cargo run -- aes-decrypt passphrase.txt cipher.b64 decrypted.txt
  cat decrypted.txt # should contain original plaintext

- RSA key generation:
  Generates a PEM private key and PEM public key (PKCS#1 PEM for private key).
  cargo run -- rsa-gen-keys <bits> <private.pem> <public.pem>
  Example:
  cargo run -- rsa-gen-keys 2048 private.pem public.pem

- RSA encrypt (public):
  Reads public PEM, encrypts the input, writes base64 ciphertext.
  cargo run -- rsa-encrypt <public.pem> <in_plain.txt> <out_cipher.b64>
  Example:
  cargo run -- rsa-encrypt public.pem plaintext.txt cipher-rsa.b64

- RSA decrypt (private):
  Reads private PEM, decrypts base64 ciphertext, writes plaintext.
  cargo run -- rsa-decrypt <private.pem> <in_cipher.b64> <out_plain.txt>
  Example:
  cargo run -- rsa-decrypt private.pem cipher-rsa.b64 decrypted-rsa.txt
  cat decrypted-rsa.txt

Quick example workflow (copy/paste)

1. Prepare sample files:
   echo -n 'my secret passphrase' > passphrase.txt
   echo -n 'Hello, AES and RSA test' > plaintext.txt

2. Hash with Argon2 and verify:
   cargo run -- hash-argon2 passphrase.txt password.txt
   cargo run -- verify-argon2 passphrase.txt password.txt

3. MD5 demo:
   cargo run -- hash-md5 passphrase.txt md5.txt
   cat md5.txt

4. AES encrypt + decrypt:
   cargo run -- aes-encrypt passphrase.txt plaintext.txt cipher.b64
   cargo run -- aes-decrypt passphrase.txt cipher.b64 decrypted.txt
   cat decrypted.txt

5. RSA generate + encrypt + decrypt:
   cargo run -- rsa-gen-keys 2048 private.pem public.pem
   cargo run -- rsa-encrypt public.pem plaintext.txt cipher-rsa.b64
   cargo run -- rsa-decrypt private.pem cipher-rsa.b64 decrypted-rsa.txt
   cat decrypted-rsa.txt

Notes & implementation details

- Argon2: uses the `argon2` crate and writes the PHC string (includes salt and parameters). This is suitable for verification via verify-argon2.
- MD5: uses the `md5` crate and writes hex (for demonstration/legacy-checking only).
- AES-GCM: for demo we derive a 32-byte key with SHA-256(passphrase). The output file format is base64(concatenated 12-byte nonce || ciphertext). This approach is NOT recommended for production key derivation — use Argon2id or another KDF with a salt.
- RSA: uses OpenSSL via the `openssl` crate. Private key is written as PEM (PKCS#1). The RSA encrypt/decrypt use OAEP padding.

Troubleshooting

- OpenSSL build/link errors: ensure pkg-config and system OpenSSL dev libs are installed:
  - Debian/Ubuntu: sudo apt install pkg-config libssl-dev
  - Fedora: sudo dnf install pkg-config openssl-devel
  - macOS (Homebrew): brew install openssl@3 pkg-config
    If you prefer to use the system OpenSSL instead of vendored, remove the "vendored" feature for openssl in Cargo.toml and ensure PKG_CONFIG_PATH points to the Homebrew OpenSSL (macOS).
- If you see "Invalid usage" when running `cargo run` with no args — supply subcommand and its args or run with `cargo run -- <subcommand> ...`.

Extending or improving

- Replace SHA-256 key derivation for AES with Argon2id-based KDF (recommended) — I can add this change if you want.
- Add hybrid RSA+AES file encryption (random AES key + RSA-wrapped AES key) for large files.
- Add a dictionary-based passphrase checker (parallelized) to test candidate passphrases against stored Argon2 or MD5 hashes — only to be used on targets you control (I can add this if you confirm intent).

License / Attribution

- This repository is an educational demo and not intended for production use.
- Use at your own risk.