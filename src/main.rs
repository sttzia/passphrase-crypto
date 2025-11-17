use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::path::Path;

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};

use rand::rngs::OsRng;

use base64::{engine::general_purpose, Engine as _};
use md5;
use sha2::{Digest, Sha256};

use aes_gcm::Nonce;
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
use generic_array::GenericArray;

use openssl::rsa::Padding;
use openssl::rsa::Rsa;

use rand::RngCore;

fn read_file_trim<P: AsRef<Path>>(path: P) -> Result<String> {
    let s = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read file {:?}", path.as_ref()))?;
    Ok(s.lines().next().unwrap_or("").trim().to_string())
}

fn write_file<P: AsRef<Path>>(path: P, data: &str) -> Result<()> {
    fs::write(&path, data).with_context(|| format!("Failed to write file {:?}", path.as_ref()))?;
    Ok(())
}

fn cmd_hash_argon2(passphrase_path: &str, out_path: &str) -> Result<()> {
    let passphrase = read_file_trim(passphrase_path)?;
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is empty in {}", passphrase_path);
    }

    // Generate a random salt
    let salt = SaltString::generate(&mut OsRng);

    let argon2 = Argon2::default();

    // hash_password returns a password_hash::Result which does not implement std::error::Error,
    // so map the error into anyhow before using `?`.
    let password_hash = argon2
        .hash_password(passphrase.as_bytes(), &salt)
        .map(|ph| ph.to_string())
        .map_err(|e| anyhow::anyhow!("Argon2 hashing failed: {:?}", e))?;

    write_file(out_path, &password_hash)?;
    println!("Wrote Argon2 hash to {}", out_path);
    Ok(())
}

fn cmd_verify_argon2(passphrase_path: &str, hash_path: &str) -> Result<()> {
    let passphrase = read_file_trim(passphrase_path)?;
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is empty in {}", passphrase_path);
    }
    let encoded = read_file_trim(hash_path)?;
    if encoded.is_empty() {
        anyhow::bail!("Hash file {} is empty", hash_path);
    }

    // PasswordHash::new returns password_hash::Error which isn't StdError; map it.
    let parsed_hash = PasswordHash::new(&encoded)
        .map_err(|e| anyhow::anyhow!("Failed to parse password hash: {:?}", e))?;
    let argon2 = Argon2::default();

    match argon2.verify_password(passphrase.as_bytes(), &parsed_hash) {
        Ok(_) => {
            println!("PASS: passphrase matches the stored hash.");
            Ok(())
        }
        Err(_) => {
            println!("FAIL: passphrase does NOT match the stored hash.");
            anyhow::bail!("verification failed");
        }
    }
}

fn cmd_hash_md5(passphrase_path: &str, out_path: &str) -> Result<()> {
    let passphrase = read_file_trim(passphrase_path)?;
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is empty in {}", passphrase_path);
    }
    let digest = md5::compute(passphrase.as_bytes());
    let hex = format!("{:x}", digest);
    write_file(out_path, &hex)?;
    println!("Wrote MD5 (hex) to {}", out_path);
    Ok(())
}

/// AES-GCM: derive 32-byte key by SHA-256(passphrase) (DEMO only).
/// Output format: base64(nonce || ciphertext)
fn cmd_aes_encrypt(passphrase_path: &str, in_plain: &str, out_cipher: &str) -> Result<()> {
    let passphrase = read_file_trim(passphrase_path)?;
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is empty in {}", passphrase_path);
    }
    let plaintext = fs::read(in_plain)
        .with_context(|| format!("Failed to read plaintext file {}", in_plain))?;

    // Key derivation (demo): SHA-256(passphrase) => 32 bytes
    let key_bytes = Sha256::digest(passphrase.as_bytes());
    let key = GenericArray::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);

    // 12-byte nonce
    let mut nonce_bytes = [0u8; 12];
    let mut rng = OsRng;
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // aes-gcm's Error doesn't implement std::error::Error; map to anyhow
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| anyhow::anyhow!("AES-GCM encryption failed: {:?}", e))?;

    // store nonce || ciphertext as base64
    let mut out = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    let b64 = general_purpose::STANDARD.encode(&out);
    write_file(out_cipher, &b64)?;
    println!("Wrote AES-GCM ciphertext (base64) to {}", out_cipher);
    Ok(())
}

fn cmd_aes_decrypt(passphrase_path: &str, in_cipher: &str, out_plain: &str) -> Result<()> {
    let passphrase = read_file_trim(passphrase_path)?;
    if passphrase.is_empty() {
        anyhow::bail!("Passphrase is empty in {}", passphrase_path);
    }
    let b64 = read_file_trim(in_cipher)?;
    if b64.is_empty() {
        anyhow::bail!("Cipher file {} is empty", in_cipher);
    }

    let data = general_purpose::STANDARD
        .decode(b64.as_bytes())
        .with_context(|| "Failed to decode base64 ciphertext")?;
    if data.len() < 12 {
        anyhow::bail!("Ciphertext too short");
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);

    let key_bytes = Sha256::digest(passphrase.as_bytes());
    let key = GenericArray::from_slice(&key_bytes);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|e| {
        anyhow::anyhow!("AES-GCM decryption failed (authentication error): {:?}", e)
    })?;

    fs::write(out_plain, &plaintext)
        .with_context(|| format!("Failed to write plaintext to {}", out_plain))?;
    println!("Wrote decrypted plaintext to {}", out_plain);
    Ok(())
}

fn cmd_rsa_gen(bits: usize, out_priv: &str, out_pub: &str) -> Result<()> {
    // Generate RSA private key (openssl). convert bits to u32 safely.
    let bits_u32: u32 = bits
        .try_into()
        .map_err(|_| anyhow::anyhow!("bits value too large"))?;
    let rsa = Rsa::generate(bits_u32)
        .map_err(|e| anyhow::anyhow!("Failed to generate RSA key: {:?}", e))?;

    // private PEM (PKCS#1) and public PEM
    let priv_pem = rsa
        .private_key_to_pem()
        .map_err(|e| anyhow::anyhow!("Failed to encode private key to PEM: {:?}", e))?;
    let pub_pem = rsa
        .public_key_to_pem()
        .map_err(|e| anyhow::anyhow!("Failed to encode public key to PEM: {:?}", e))?;

    fs::write(out_priv, &priv_pem)
        .with_context(|| format!("Failed to write private key to {}", out_priv))?;
    fs::write(out_pub, &pub_pem)
        .with_context(|| format!("Failed to write public key to {}", out_pub))?;
    println!(
        "Wrote private key to {} and public key to {}",
        out_priv, out_pub
    );
    Ok(())
}

fn cmd_rsa_encrypt(pub_pem_path: &str, in_plain: &str, out_cipher: &str) -> Result<()> {
    let pub_pem = fs::read(pub_pem_path)
        .with_context(|| format!("Failed to read public key PEM {}", pub_pem_path))?;
    // Parse public key from PEM
    let rsa = Rsa::public_key_from_pem(&pub_pem)
        .map_err(|e| anyhow::anyhow!("Failed to parse public key PEM: {:?}", e))?;

    let plaintext = fs::read(in_plain)
        .with_context(|| format!("Failed to read plaintext file {}", in_plain))?;

    // allocate buffer sized to key size
    let mut buf = vec![0u8; rsa.size() as usize];
    // Use OAEP padding (PKCS1_OAEP works with openssl)
    let len = rsa
        .public_encrypt(&plaintext, &mut buf, Padding::PKCS1_OAEP)
        .map_err(|e| anyhow::anyhow!("RSA public_encrypt (OAEP) failed: {:?}", e))?;
    let encrypted = &buf[..len];

    let b64 = general_purpose::STANDARD.encode(encrypted);
    write_file(out_cipher, &b64)?;
    println!("Wrote RSA-encrypted ciphertext (base64) to {}", out_cipher);
    Ok(())
}

fn cmd_rsa_decrypt(priv_pem_path: &str, in_cipher: &str, out_plain: &str) -> Result<()> {
    let priv_pem = fs::read(priv_pem_path)
        .with_context(|| format!("Failed to read private key PEM {}", priv_pem_path))?;
    // Try PKCS#1 first; private_key_from_pem will parse PEM private key.
    let rsa = Rsa::private_key_from_pem(&priv_pem)
        .map_err(|e| anyhow::anyhow!("Failed to parse private key PEM: {:?}", e))?;

    let b64 = read_file_trim(in_cipher)?;
    let ciphertext = general_purpose::STANDARD
        .decode(b64.as_bytes())
        .with_context(|| "Failed to decode base64 ciphertext")?;

    let mut buf = vec![0u8; rsa.size() as usize];
    let len = rsa
        .private_decrypt(&ciphertext, &mut buf, Padding::PKCS1_OAEP)
        .map_err(|e| anyhow::anyhow!("RSA private_decrypt (OAEP) failed: {:?}", e))?;
    let decrypted = &buf[..len];

    fs::write(out_plain, decrypted)
        .with_context(|| format!("Failed to write plaintext to {}", out_plain))?;
    println!("Wrote RSA-decrypted plaintext to {}", out_plain);
    Ok(())
}

fn print_usage(program: &str) {
    eprintln!("Usage:");
    eprintln!(
        "  {} hash-argon2 <passphrase.txt> <password.txt>    # Argon2 hash",
        program
    );
    eprintln!(
        "  {} verify-argon2 <passphrase.txt> <password.txt>  # verify Argon2",
        program
    );
    eprintln!(
        "  {} hash-md5 <passphrase.txt> <password.txt>       # MD5 (INSECURE demo)",
        program
    );
    eprintln!("  {} aes-encrypt <passphrase.txt> <in> <out>        # AES-GCM encrypt (key=SHA256(passphrase))", program);
    eprintln!(
        "  {} aes-decrypt <passphrase.txt> <in> <out>        # AES-GCM decrypt",
        program
    );
    eprintln!(
        "  {} rsa-gen-keys <bits> <private.pem> <public.pem> # generate RSA keypair",
        program
    );
    eprintln!(
        "  {} rsa-encrypt <public.pem> <in> <out>            # RSA-OAEP encrypt (public)",
        program
    );
    eprintln!(
        "  {} rsa-decrypt <private.pem> <in> <out>           # RSA-OAEP decrypt (private)",
        program
    );
}

fn main() -> Result<()> {
    let mut args = env::args();
    let program = args.next().unwrap_or_else(|| "passphrase-crypto".into());
    match (
        args.next().as_deref(),
        args.next().as_deref(),
        args.next().as_deref(),
        args.next().as_deref(),
    ) {
        (Some("hash-argon2"), Some(passphrase_path), Some(out_path), _) => {
            cmd_hash_argon2(passphrase_path, out_path)
        }
        (Some("verify-argon2"), Some(passphrase_path), Some(hash_path), _) => {
            cmd_verify_argon2(passphrase_path, hash_path)
        }
        (Some("hash-md5"), Some(passphrase_path), Some(out_path), _) => {
            cmd_hash_md5(passphrase_path, out_path)
        }
        (Some("aes-encrypt"), Some(passphrase_path), Some(in_plain), Some(out_cipher)) => {
            cmd_aes_encrypt(passphrase_path, in_plain, out_cipher)
        }
        (Some("aes-decrypt"), Some(passphrase_path), Some(in_cipher), Some(out_plain)) => {
            cmd_aes_decrypt(passphrase_path, in_cipher, out_plain)
        }
        (Some("rsa-gen-keys"), Some(bits_str), Some(priv_pem), Some(pub_pem)) => {
            let bits: usize = bits_str
                .parse()
                .with_context(|| "bits must be an integer, e.g., 2048")?;
            cmd_rsa_gen(bits, priv_pem, pub_pem)
        }
        (Some("rsa-encrypt"), Some(pub_pem), Some(in_plain), Some(out_cipher)) => {
            cmd_rsa_encrypt(pub_pem, in_plain, out_cipher)
        }
        (Some("rsa-decrypt"), Some(priv_pem), Some(in_cipher), Some(out_plain)) => {
            cmd_rsa_decrypt(priv_pem, in_cipher, out_plain)
        }
        _ => {
            print_usage(&program);
            anyhow::bail!("Invalid usage");
        }
    }
}