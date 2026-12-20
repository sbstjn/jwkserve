use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use tracing::info;

use clap::{Args, ValueEnum};

use crate::{
    errors::JWKServeError,
    key::{EcdsaCurve, EcdsaPrivateKey, Ed25519PrivateKey, RsaPrivateKey},
    router::{build_router, ServerState},
    KeySignAlgorithm,
};

#[derive(Args)]
pub struct ArgsServe {
    #[arg(short, long, default_value = "3000", value_name = "PORT")]
    pub port: u16,

    #[arg(short, long, default_value = "127.0.0.1", value_name = "ADDR")]
    pub bind: String,

    #[arg(short, long, value_name = "URL")]
    pub issuer: Option<String>,

    #[arg(short, long = "algorithm", value_enum, value_name = "ALG")]
    pub algorithms: Vec<KeySignAlgorithm>,

    #[arg(short, long = "key", value_name = "FILE")]
    pub key_files: Vec<PathBuf>,
}

fn generate_issuer(bind: &IpAddr, port: u16) -> String {
    let host = if bind.is_unspecified() {
        "localhost"
    } else if bind.is_ipv6() {
        return format!("http://[{bind}]:{port}");
    } else {
        &bind.to_string()
    };

    format!("http://{host}:{port}")
}

fn validate_issuer_url(url_str: &str) -> color_eyre::Result<()> {
    if url_str.is_empty() {
        return Err(color_eyre::eyre::eyre!("issuer URL cannot be empty"));
    }

    if url_str.len() > 2048 {
        return Err(color_eyre::eyre::eyre!(
            "issuer URL exceeds maximum length of 2048 characters"
        ));
    }

    let url = url_str
        .parse::<url::Url>()
        .map_err(|e| color_eyre::eyre::eyre!("invalid issuer URL: {}", e))?;

    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(color_eyre::eyre::eyre!(
            "issuer URL must use http or https scheme"
        ));
    }

    if url_str.ends_with('/') {
        return Err(color_eyre::eyre::eyre!(
            "issuer URL must not end with trailing slash"
        ));
    }

    if url.host_str().is_none() {
        return Err(color_eyre::eyre::eyre!("issuer URL must have a valid host"));
    }

    Ok(())
}

fn validate_bind_address(addr: &str) -> color_eyre::Result<IpAddr> {
    addr.parse::<IpAddr>()
        .map_err(|_| color_eyre::eyre::eyre!("invalid bind address: {}", addr))
}

struct KeyCollection {
    rsa: Option<RsaPrivateKey>,
    ecdsa: HashMap<EcdsaCurve, EcdsaPrivateKey>,
    ed25519: Option<Ed25519PrivateKey>,
}

fn load_keys(paths: &[PathBuf]) -> color_eyre::Result<KeyCollection> {
    let mut collection = KeyCollection {
        rsa: None,
        ecdsa: HashMap::new(),
        ed25519: None,
    };

    for path in paths {
        if let Ok(key) = RsaPrivateKey::from_pem_file(path) {
            info!("Loaded RSA key from {:?} ({} bits)", path, key.size_bits());
            if collection.rsa.is_some() {
                return Err(color_eyre::eyre::eyre!(
                    "Multiple RSA keys provided - only one RSA key is supported"
                ));
            }
            collection.rsa = Some(key);
            continue;
        }

        if let Ok(key) = EcdsaPrivateKey::from_pem_file(path) {
            let curve = key.curve().clone();
            info!("Loaded ECDSA {} key from {:?}", curve.as_str(), path);

            if collection.ecdsa.contains_key(&curve) {
                return Err(color_eyre::eyre::eyre!(
                    "Multiple ECDSA {} keys provided - only one {} key is supported",
                    curve.as_str(),
                    curve.as_str()
                ));
            }
            collection.ecdsa.insert(curve, key);
            continue;
        }

        if let Ok(key) = Ed25519PrivateKey::from_pem_file(path) {
            info!("Loaded Ed25519 key from {:?}", path);
            if collection.ed25519.is_some() {
                return Err(color_eyre::eyre::eyre!(
                    "Multiple Ed25519 keys provided - only one Ed25519 key is supported"
                ));
            }
            collection.ed25519 = Some(key);
            continue;
        }

        return Err(color_eyre::eyre::eyre!(
            "Failed to load key from {:?}: not a valid RSA, ECDSA (P-256, P-384, P-521) or Ed25519 key",
            path
        ));
    }

    Ok(collection)
}

pub async fn handle_serve(args: &ArgsServe) -> color_eyre::Result<()> {
    info!("Starting jwkserve");

    let bind_ip = validate_bind_address(&args.bind)?;

    let issuer = if let Some(ref issuer_url) = args.issuer {
        validate_issuer_url(issuer_url)?;
        issuer_url.clone()
    } else {
        generate_issuer(&bind_ip, args.port)
    };

    let algorithms = if args.algorithms.is_empty() {
        KeySignAlgorithm::value_variants()
    } else {
        &args.algorithms[..]
    };

    let mut collection = load_keys(&args.key_files)?;

    use crate::KeyType;
    let log_rsa = algorithms.iter().any(|alg| alg.key_type() == KeyType::Rsa);
    let log_p256 = algorithms
        .iter()
        .any(|alg| alg.curve() == Some(EcdsaCurve::P256));
    let log_p384 = algorithms
        .iter()
        .any(|alg| alg.curve() == Some(EcdsaCurve::P384));
    let log_p521 = algorithms
        .iter()
        .any(|alg| alg.curve() == Some(EcdsaCurve::P521));
    let log_ed25519 = algorithms
        .iter()
        .any(|alg| alg.key_type() == KeyType::Ed25519);

    let rsa_key = if let Some(key) = collection.rsa.take() {
        key
    } else {
        if log_rsa {
            info!("Generating new RSA-2048 key");
        }
        RsaPrivateKey::generate(2048).map_err(JWKServeError::KeyError)?
    };

    let ecdsa_p256_key = if let Some(key) = collection.ecdsa.remove(&EcdsaCurve::P256) {
        key
    } else {
        if log_p256 {
            info!("Generating ECDSA P-256 key");
        }
        EcdsaPrivateKey::generate(EcdsaCurve::P256).map_err(JWKServeError::KeyError)?
    };

    let ecdsa_p384_key = if let Some(key) = collection.ecdsa.remove(&EcdsaCurve::P384) {
        key
    } else {
        if log_p384 {
            info!("Generating ECDSA P-384 key");
        }
        EcdsaPrivateKey::generate(EcdsaCurve::P384).map_err(JWKServeError::KeyError)?
    };

    let ecdsa_p521_key = if let Some(key) = collection.ecdsa.remove(&EcdsaCurve::P521) {
        key
    } else {
        if log_p521 {
            info!("Generating ECDSA P-521 key");
        }
        EcdsaPrivateKey::generate(EcdsaCurve::P521).map_err(JWKServeError::KeyError)?
    };

    let ed25519_key = if let Some(key) = collection.ed25519.take() {
        key
    } else {
        if log_ed25519 {
            info!("Generating Ed25519 key");
        }
        Ed25519PrivateKey::generate().map_err(JWKServeError::KeyError)?
    };

    let state = ServerState::new(
        issuer.clone(),
        algorithms.to_vec(),
        rsa_key,
        ecdsa_p256_key,
        ecdsa_p384_key,
        ecdsa_p521_key,
        ed25519_key,
    );
    let router = build_router(state);

    let addr = SocketAddr::new(bind_ip, args.port);
    info!("Server listening on {} for issuer {}", addr, issuer);
    info!("Supported algorithms: {:?}", algorithms);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    #[test]
    fn test_load_keys_by_type() {
        let keys = load_keys(&[
            fixture("rsa_2048.pem"),
            fixture("ecdsa_p256.pem"),
            fixture("ed25519.pem"),
        ])
        .unwrap();

        assert!(keys.rsa.is_some());
        assert!(keys.ecdsa.contains_key(&EcdsaCurve::P256));
        assert!(keys.ed25519.is_some());
    }

    #[test]
    fn test_load_keys_rejects_second_ed25519_key() {
        let path = fixture("ed25519.pem");
        let error = load_keys(&[path.clone(), path]).err().unwrap();
        assert!(error.to_string().contains("Multiple Ed25519 keys"));
    }

    #[test]
    fn test_generate_issuer_localhost() {
        let bind = "127.0.0.1".parse::<IpAddr>().unwrap();
        assert_eq!(generate_issuer(&bind, 3000), "http://127.0.0.1:3000");
    }

    #[test]
    fn test_generate_issuer_unspecified() {
        let bind = "0.0.0.0".parse::<IpAddr>().unwrap();
        assert_eq!(generate_issuer(&bind, 8080), "http://localhost:8080");
    }

    #[test]
    fn test_generate_issuer_ipv6() {
        let bind = "::1".parse::<IpAddr>().unwrap();
        assert_eq!(generate_issuer(&bind, 3000), "http://[::1]:3000");
    }

    #[test]
    fn test_generate_issuer_ipv6_unspecified() {
        let bind = "::".parse::<IpAddr>().unwrap();
        assert_eq!(generate_issuer(&bind, 9000), "http://localhost:9000");
    }

    #[test]
    fn test_validate_issuer_url_valid() {
        assert!(validate_issuer_url("http://localhost:3000").is_ok());
        assert!(validate_issuer_url("https://example.com").is_ok());
    }

    #[test]
    fn test_validate_issuer_url_trailing_slash() {
        assert!(validate_issuer_url("http://localhost:3000/").is_err());
    }

    #[test]
    fn test_validate_issuer_url_missing_scheme() {
        assert!(validate_issuer_url("localhost:3000").is_err());
    }
}
