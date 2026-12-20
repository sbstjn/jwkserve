use std::io::Write;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Args, ValueEnum};

use crate::{
    errors::JWKServeError,
    key::{EcdsaPrivateKey, Ed25519PrivateKey, KeyError, RsaPrivateKey},
};

#[derive(ValueEnum, Clone, Debug)]
pub enum KeyFormat {
    /// PEM format (textual)
    #[value(name = "pem")]
    Pem,
    /// DER format (raw binary)
    #[value(name = "der")]
    Der,
    /// DER format (base64-encoded, safe for terminal output)
    #[value(name = "der-base64")]
    DerBase64,
}

#[derive(Args)]
pub struct ArgsShow {
    /// Path to PEM-encoded RSA, ECDSA, or Ed25519 private key file
    #[arg(short, long = "key", value_name = "FILE")]
    pub key_file: PathBuf,

    /// Extract and display public key instead of private key
    #[arg(long)]
    pub public: bool,

    /// Output format (pem, der, or der-base64)
    #[arg(long, default_value = "pem", value_name = "FORMAT")]
    pub format: KeyFormat,
}

/// Load a key of any supported type and export it as PEM and DER
fn export_key(path: &Path, public: bool) -> Result<(String, Vec<u8>), KeyError> {
    /// Export the requested half of the key (helper macro to eliminate duplication)
    macro_rules! export {
        ($key:expr) => {
            if public {
                Ok(($key.to_public_pem()?, $key.to_public_der()?))
            } else {
                Ok(($key.to_pem()?, $key.to_der()?))
            }
        };
    }

    if let Ok(key) = RsaPrivateKey::from_pem_file(path) {
        export!(key)
    } else if let Ok(key) = EcdsaPrivateKey::from_pem_file(path) {
        export!(key)
    } else if let Ok(key) = Ed25519PrivateKey::from_pem_file(path) {
        export!(key)
    } else {
        Err(KeyError::FailedToDecode {
            key_type: "RSA, ECDSA, or Ed25519".to_string(),
        })
    }
}

pub async fn handle_show(args: &ArgsShow) -> color_eyre::Result<()> {
    let (pem, der) = export_key(&args.key_file, args.public).map_err(JWKServeError::KeyError)?;

    match args.format {
        KeyFormat::Pem => println!("{pem}"),
        // Output raw binary DER (use with redirection: > file.der)
        KeyFormat::Der => {
            std::io::stdout()
                .write_all(&der)
                .map_err(|e| JWKServeError::IoError {
                    path: PathBuf::from("<stdout>"),
                    source: e,
                })?;
        }
        // Base64-encode DER for safe terminal output
        KeyFormat::DerBase64 => println!("{}", STANDARD.encode(&der)),
    }

    Ok(())
}
