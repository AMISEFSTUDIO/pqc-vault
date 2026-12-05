use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use pqc_vault::vault::{
    decrypt_bytes, encrypt_bytes, sign_bytes, verify_bytes, DetachedSignature, KeyBundle,
    VaultEnvelope,
};

#[derive(Parser)]
#[command(
    name = "pqc-vault",
    version,
    about = "Post-Quantum File/Secret Encryption Vault & Hybrid Signer (ML-KEM-768 + X25519, ML-DSA-65 + Ed25519)",
    author = "AMISEF"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a hybrid ML-KEM-768+X25519 & ML-DSA-65+Ed25519 keybundle
    Keygen {
        /// Output keybundle path
        #[arg(short, long)]
        out: PathBuf,
        /// Optional passphrase to encrypt private keys with Argon2id
        #[arg(short, long)]
        passphrase: Option<String>,
    },
    /// Encrypt a file into a .pqvault envelope
    Encrypt {
        /// Recipient keybundle path
        #[arg(short, long)]
        key: PathBuf,
        /// Input plaintext file
        #[arg(short, long)]
        input: PathBuf,
        /// Output .pqvault file
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Decrypt a .pqvault envelope
    Decrypt {
        /// Recipient keybundle path
        #[arg(short, long)]
        key: PathBuf,
        /// Passphrase if keybundle is encrypted
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Input .pqvault file
        #[arg(short, long)]
        input: PathBuf,
        /// Output decrypted file
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Create a hybrid ML-DSA-65 + Ed25519 detached signature (.pqsig)
    Sign {
        /// Signer keybundle path
        #[arg(short, long)]
        key: PathBuf,
        /// Passphrase if keybundle is encrypted
        #[arg(short, long)]
        passphrase: Option<String>,
        /// Input file to sign
        #[arg(short, long)]
        input: PathBuf,
        /// Output .pqsig signature file
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verify a hybrid detached signature (.pqsig)
    Verify {
        /// Signer keybundle path (only public keys are used)
        #[arg(short, long)]
        key: PathBuf,
        /// Input file to verify
        #[arg(short, long)]
        input: PathBuf,
        /// Input .pqsig signature file
        #[arg(short, long)]
        sig: PathBuf,
    },
    /// Inspect a .pqvault or .pqsig file metadata
    Inspect {
        /// Path to .pqvault or .pqsig file
        #[arg(short, long)]
        input: PathBuf,
    },
}

fn load_bundle(path: &PathBuf) -> Result<KeyBundle> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read keybundle {}", path.display()))?;
    serde_json::from_str(&raw).context("invalid keybundle JSON")
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out, passphrase } => {
            let bundle = KeyBundle::generate(passphrase.as_deref())?;
            let json = serde_json::to_string_pretty(&bundle)?;
            fs::write(&out, json)
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!("Generated PQC keybundle at {}", out.display());
            println!("Fingerprint: {}", bundle.fingerprint);
        }
        Commands::Encrypt { key, input, output } => {
            let bundle = load_bundle(&key)?;
            let data = fs::read(&input)?;
            let env = encrypt_bytes(&bundle.public, &data)?;
            fs::write(&output, serde_json::to_string_pretty(&env)?)?;
            println!("Encrypted {} -> {} (recipient={})", input.display(), output.display(), bundle.fingerprint);
        }
        Commands::Decrypt {
            key,
            passphrase,
            input,
            output,
        } => {
            let bundle = load_bundle(&key)?;
            let env: VaultEnvelope = serde_json::from_str(&fs::read_to_string(&input)?)?;
            let pt = decrypt_bytes(&bundle, passphrase.as_deref(), &env)?;
            fs::write(&output, pt)?;
            println!("Decrypted {} -> {}", input.display(), output.display());
        }
        Commands::Sign {
            key,
            passphrase,
            input,
            output,
        } => {
            let bundle = load_bundle(&key)?;
            let data = fs::read(&input)?;
            let sig = sign_bytes(&bundle, passphrase.as_deref(), &data)?;
            fs::write(&output, serde_json::to_string_pretty(&sig)?)?;
            println!("Signed {} -> {} (signer={})", input.display(), output.display(), bundle.fingerprint);
        }
        Commands::Verify { key, input, sig } => {
            let bundle = load_bundle(&key)?;
            let data = fs::read(&input)?;
            let parsed_sig: DetachedSignature = serde_json::from_str(&fs::read_to_string(&sig)?)?;
            verify_bytes(&bundle.public, &data, &parsed_sig)?;
            println!("VALID hybrid ML-DSA-65 + Ed25519 signature (signer={})", parsed_sig.signer_fingerprint);
        }
        Commands::Inspect { input } => {
            let raw = fs::read_to_string(&input)?;
            if let Ok(env) = serde_json::from_str::<VaultEnvelope>(&raw) {
                println!("Type: {} (v{})", env.magic, env.version);
                println!("Recipient Fingerprint: {}", env.recipient_fingerprint);
                println!("Ciphertext Bytes (b64 len): {}", env.ciphertext_b64.len());
            } else if let Ok(sig) = serde_json::from_str::<DetachedSignature>(&raw) {
                println!("Type: {} (v{})", sig.magic, sig.version);
                println!("Signer Fingerprint: {}", sig.signer_fingerprint);
                println!("BLAKE3 Digest: {}", sig.blake3_digest_hex);
            } else {
                anyhow::bail!("unknown file format");
            }
        }
    }

    Ok(())
}
