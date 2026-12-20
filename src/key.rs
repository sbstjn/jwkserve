use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::{
    encoding::{AsDer, PublicKeyX509Der},
    signature::{Ed25519KeyPair, KeyPair},
};
use der::{Document, SecretDocument};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use p256::ecdsa::SigningKey as P256SigningKey;
use p384::ecdsa::SigningKey as P384SigningKey;
use p521::ecdsa::{signature::Signer, Signature as P521Signature, SigningKey as P521SigningKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::utils::base64 as base64url;
use crate::{KeySignAlgorithm, KeyType};

/// Maximum size for PEM-encoded keys (64KB)
const MAX_PEM_SIZE: usize = 64 * 1024;

/// Maximum size for key files (64KB)
const MAX_KEY_FILE_SIZE: u64 = 64 * 1024;

/// Validate PEM string size to prevent resource exhaustion
fn validate_pem_size(pem: &str) -> Result<(), KeyError> {
    if pem.len() > MAX_PEM_SIZE {
        return Err(KeyError::FileTooLarge {
            size: pem.len() as u64,
            max: MAX_PEM_SIZE as u64,
        });
    }
    Ok(())
}

/// Validate file size before reading to prevent resource exhaustion
fn validate_file_size(path: &Path) -> Result<(), KeyError> {
    let metadata = std::fs::metadata(path).map_err(|e| KeyError::FailedToReadFile {
        path: path.to_string_lossy().to_string(),
        source: e,
    })?;

    if metadata.len() > MAX_KEY_FILE_SIZE {
        return Err(KeyError::FileTooLarge {
            size: metadata.len(),
            max: MAX_KEY_FILE_SIZE,
        });
    }
    Ok(())
}

#[derive(Error, Debug)]
pub enum KeyError {
    #[error("invalid key size for {key_type}: {size} {constraint}")]
    InvalidKeySize {
        key_type: String,
        size: usize,
        constraint: String,
    },

    #[error("failed to generate {key_type} key")]
    FailedToGenerate { key_type: String },

    #[error("failed to encode {key_type} key to PEM format")]
    FailedToEncode { key_type: String },

    #[error("failed to decode {key_type} key from PEM format")]
    FailedToDecode { key_type: String },

    #[error("failed to read key file: {path}")]
    FailedToReadFile {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("key file too large: {size} bytes (maximum: {max} bytes)")]
    FileTooLarge { size: u64, max: u64 },

    #[error("failed to sign JWT: {0}")]
    FailedToSign(String),
}

/// Assemble a compact JWS for algorithms `jsonwebtoken` does not support
fn encode_jwt(
    claims: &Value,
    algorithm: &KeySignAlgorithm,
    kid: &str,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<String, KeyError> {
    let header = json!({
        "alg": algorithm.as_str(),
        "typ": "JWT",
        "kid": kid
    });

    let header_json = serde_json::to_string(&header)
        .map_err(|e| KeyError::FailedToSign(format!("header serialization: {}", e)))?;
    let claims_json = serde_json::to_string(claims)
        .map_err(|e| KeyError::FailedToSign(format!("claims serialization: {}", e)))?;

    let signing_input = format!(
        "{}.{}",
        base64url::encode(header_json.as_bytes()),
        base64url::encode(claims_json.as_bytes())
    );
    let signature = sign(signing_input.as_bytes());

    Ok(format!(
        "{}.{}",
        signing_input,
        base64url::encode(&signature)
    ))
}

#[derive(Clone, Debug)]
pub struct RsaPrivateKey {
    inner: rsa::RsaPrivateKey,
    pem_cache: String,
}

impl RsaPrivateKey {
    pub fn generate(bits: usize) -> Result<Self, KeyError> {
        if bits != 2048 && bits != 3072 && bits != 4096 {
            return Err(KeyError::InvalidKeySize {
                key_type: "RSA".to_string(),
                size: bits,
                constraint: "(must be 2048, 3072, or 4096)".to_string(),
            });
        }

        let mut rng = rand::thread_rng();
        let inner =
            rsa::RsaPrivateKey::new(&mut rng, bits).map_err(|_| KeyError::FailedToGenerate {
                key_type: "RSA".to_string(),
            })?;

        let pem_cache = inner
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|_| KeyError::FailedToEncode {
                key_type: "RSA".to_string(),
            })?
            .to_string();

        Ok(Self { inner, pem_cache })
    }

    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        validate_pem_size(pem)?;

        let inner =
            rsa::RsaPrivateKey::from_pkcs8_pem(pem).map_err(|_| KeyError::FailedToDecode {
                key_type: "RSA".to_string(),
            })?;

        Ok(Self {
            inner,
            pem_cache: pem.to_string(),
        })
    }

    pub fn from_pem_file(path: &Path) -> Result<Self, KeyError> {
        validate_file_size(path)?;

        let pem = std::fs::read_to_string(path).map_err(|e| KeyError::FailedToReadFile {
            path: path.to_string_lossy().to_string(),
            source: e,
        })?;

        Self::from_pem(&pem)
    }

    pub fn to_pem(&self) -> Result<String, KeyError> {
        Ok(self.pem_cache.clone())
    }

    pub fn to_public_pem(&self) -> Result<String, KeyError> {
        let public_key = RsaPublicKey::from(&self.inner);

        public_key
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .map_err(|_| KeyError::FailedToEncode {
                key_type: "RSA".to_string(),
            })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, KeyError> {
        self.inner
            .to_pkcs8_der()
            .map(|der| der.as_bytes().to_vec())
            .map_err(|_| KeyError::FailedToEncode {
                key_type: "RSA".to_string(),
            })
    }

    pub fn to_public_der(&self) -> Result<Vec<u8>, KeyError> {
        let public_key = RsaPublicKey::from(&self.inner);

        public_key
            .to_public_key_der()
            .map(|der| der.as_bytes().to_vec())
            .map_err(|_| KeyError::FailedToEncode {
                key_type: "RSA".to_string(),
            })
    }

    pub fn size_bits(&self) -> usize {
        self.inner.n().bits()
    }

    pub fn sign_jwt(
        &self,
        claims: &Value,
        algorithm: &KeySignAlgorithm,
    ) -> Result<String, KeyError> {
        use KeySignAlgorithm::{RS256, RS384, RS512};

        let alg = match algorithm {
            RS256 => Algorithm::RS256,
            RS384 => Algorithm::RS384,
            RS512 => Algorithm::RS512,
            _ => {
                return Err(KeyError::FailedToSign(
                    "unsupported algorithm for RSA key".to_string(),
                ))
            }
        };

        let encoding_key = EncodingKey::from_rsa_pem(self.pem_cache.as_bytes())
            .map_err(|e| KeyError::FailedToSign(e.to_string()))?;

        let kid = self.calculate_kid(algorithm);

        let mut header = Header::new(alg);
        header.kid = Some(kid);

        encode(&header, claims, &encoding_key).map_err(|e| KeyError::FailedToSign(e.to_string()))
    }

    fn calculate_kid(&self, alg: &KeySignAlgorithm) -> String {
        let n = self.inner.n().to_bytes_be();
        let e = self.inner.e().to_bytes_be();

        let n_b64 = base64url::encode(&n);
        let e_b64 = base64url::encode(&e);

        let thumbprint_input = format!(r#"{{"e":"{e_b64}","kty":"RSA","n":"{n_b64}"}}"#);
        let mut hasher = Sha256::new();
        hasher.update(thumbprint_input.as_bytes());
        let thumbprint = hasher.finalize();
        let kid_base = base64url::encode(&thumbprint);

        format!("{}-{}", kid_base, alg.as_ref())
    }

    pub fn to_jwk(&self, alg: &KeySignAlgorithm) -> Value {
        let n = self.inner.n().to_bytes_be();
        let e = self.inner.e().to_bytes_be();

        let n_b64 = base64url::encode(&n);
        let e_b64 = base64url::encode(&e);

        let kid = self.calculate_kid(alg);

        json!({
            "kty": "RSA",
            "use": "sig",
            "kid": kid,
            "alg": alg.as_ref(),
            "n": n_b64,
            "e": e_b64
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EcdsaCurve {
    P256,
    P384,
    P521,
}

impl EcdsaCurve {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }
}

impl std::fmt::Display for EcdsaCurve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl AsRef<str> for EcdsaCurve {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

#[derive(Clone, Debug)]
enum EcdsaKey {
    P256(P256SigningKey),
    P384(P384SigningKey),
    P521(P521SigningKey),
}

#[derive(Clone, Debug)]
pub struct EcdsaPrivateKey {
    inner: EcdsaKey,
    curve: EcdsaCurve,
    pem_cache: String,
}

impl EcdsaPrivateKey {
    fn extract_curve_point(&self) -> (Vec<u8>, Vec<u8>) {
        /// Extract x and y coordinates from encoded point (helper macro to eliminate duplication)
        macro_rules! extract_point {
            ($key:expr) => {{
                let point = $key.verifying_key().to_encoded_point(false);
                (
                    point.x().unwrap().as_slice().to_vec(),
                    point.y().unwrap().as_slice().to_vec(),
                )
            }};
        }

        match &self.inner {
            EcdsaKey::P256(key) => extract_point!(key),
            EcdsaKey::P384(key) => extract_point!(key),
            EcdsaKey::P521(key) => extract_point!(key),
        }
    }

    pub fn generate(curve: EcdsaCurve) -> Result<Self, KeyError> {
        use elliptic_curve::pkcs8::EncodePrivateKey as EcEncodePrivateKey;

        /// Generate and encode key (helper macro to eliminate duplication)
        macro_rules! generate_key {
            ($key_type:ty, $variant:ident, $curve:expr) => {{
                let key = <$key_type>::generate();
                let pem = key
                    .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                    .map_err(|_| KeyError::FailedToEncode {
                        key_type: format!("ECDSA {}", $curve),
                    })?
                    .to_string();
                (EcdsaKey::$variant(key), pem)
            }};
        }

        let (inner, pem_cache) = match &curve {
            EcdsaCurve::P256 => generate_key!(P256SigningKey, P256, curve),
            EcdsaCurve::P384 => generate_key!(P384SigningKey, P384, curve),
            EcdsaCurve::P521 => generate_key!(P521SigningKey, P521, curve),
        };

        Ok(Self {
            inner,
            curve,
            pem_cache,
        })
    }

    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        use elliptic_curve::pkcs8::DecodePrivateKey as EcDecodePrivateKey;

        validate_pem_size(pem)?;

        if let Ok(key) = P256SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self {
                inner: EcdsaKey::P256(key),
                curve: EcdsaCurve::P256,
                pem_cache: pem.to_string(),
            });
        }

        if let Ok(key) = P384SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self {
                inner: EcdsaKey::P384(key),
                curve: EcdsaCurve::P384,
                pem_cache: pem.to_string(),
            });
        }

        if let Ok(key) = P521SigningKey::from_pkcs8_pem(pem) {
            return Ok(Self {
                inner: EcdsaKey::P521(key),
                curve: EcdsaCurve::P521,
                pem_cache: pem.to_string(),
            });
        }

        Err(KeyError::FailedToDecode {
            key_type: "ECDSA".to_string(),
        })
    }

    pub fn from_pem_file(path: &Path) -> Result<Self, KeyError> {
        validate_file_size(path)?;

        let pem = std::fs::read_to_string(path).map_err(|e| KeyError::FailedToReadFile {
            path: path.to_string_lossy().to_string(),
            source: e,
        })?;

        Self::from_pem(&pem)
    }

    pub fn to_pem(&self) -> Result<String, KeyError> {
        Ok(self.pem_cache.clone())
    }

    pub fn to_public_pem(&self) -> Result<String, KeyError> {
        use elliptic_curve::pkcs8::EncodePublicKey as EcEncodePublicKey;

        /// Export public key PEM (helper macro to eliminate duplication)
        macro_rules! export_public {
            ($key:expr) => {
                $key.verifying_key()
                    .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            };
        }

        let pem = match &self.inner {
            EcdsaKey::P256(key) => export_public!(key),
            EcdsaKey::P384(key) => export_public!(key),
            EcdsaKey::P521(key) => export_public!(key),
        };

        pem.map_err(|_| KeyError::FailedToEncode {
            key_type: format!("ECDSA {}", self.curve),
        })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, KeyError> {
        use elliptic_curve::pkcs8::EncodePrivateKey as EcEncodePrivateKey;

        /// Export private key DER (helper macro to eliminate duplication)
        macro_rules! export_der {
            ($key:expr) => {
                $key.to_pkcs8_der().map(|der| der.as_bytes().to_vec())
            };
        }

        let der = match &self.inner {
            EcdsaKey::P256(key) => export_der!(key),
            EcdsaKey::P384(key) => export_der!(key),
            EcdsaKey::P521(key) => export_der!(key),
        };

        der.map_err(|_| KeyError::FailedToEncode {
            key_type: format!("ECDSA {}", self.curve),
        })
    }

    pub fn to_public_der(&self) -> Result<Vec<u8>, KeyError> {
        use elliptic_curve::pkcs8::EncodePublicKey as EcEncodePublicKey;

        /// Export public key DER (helper macro to eliminate duplication)
        macro_rules! export_public_der {
            ($key:expr) => {
                $key.verifying_key()
                    .to_public_key_der()
                    .map(|der| der.as_bytes().to_vec())
            };
        }

        let der = match &self.inner {
            EcdsaKey::P256(key) => export_public_der!(key),
            EcdsaKey::P384(key) => export_public_der!(key),
            EcdsaKey::P521(key) => export_public_der!(key),
        };

        der.map_err(|_| KeyError::FailedToEncode {
            key_type: format!("ECDSA {}", self.curve),
        })
    }

    pub fn curve(&self) -> &EcdsaCurve {
        &self.curve
    }

    pub fn sign_jwt(
        &self,
        claims: &Value,
        algorithm: &KeySignAlgorithm,
    ) -> Result<String, KeyError> {
        use KeySignAlgorithm::{ES256, ES384, ES512};

        match (&self.curve, algorithm) {
            (EcdsaCurve::P256, ES256) | (EcdsaCurve::P384, ES384) | (EcdsaCurve::P521, ES512) => {}
            _ => {
                return Err(KeyError::FailedToSign(format!(
                    "algorithm {} does not match curve {}",
                    algorithm, self.curve
                )))
            }
        }

        if matches!(algorithm, ES512) {
            return self.sign_jwt_es512(claims);
        }

        let alg = match algorithm {
            ES256 => Algorithm::ES256,
            ES384 => Algorithm::ES384,
            _ => {
                return Err(KeyError::FailedToSign(
                    "unsupported algorithm for ECDSA key".to_string(),
                ))
            }
        };

        let encoding_key = EncodingKey::from_ec_pem(self.pem_cache.as_bytes())
            .map_err(|e| KeyError::FailedToSign(e.to_string()))?;

        let kid = self.calculate_kid(algorithm);

        let mut header = Header::new(alg);
        header.kid = Some(kid);

        encode(&header, claims, &encoding_key).map_err(|e| KeyError::FailedToSign(e.to_string()))
    }

    fn sign_jwt_es512(&self, claims: &Value) -> Result<String, KeyError> {
        let EcdsaKey::P521(key) = &self.inner else {
            return Err(KeyError::FailedToSign(
                "P-521 key required for ES512".to_string(),
            ));
        };
        let algorithm = KeySignAlgorithm::ES512;

        encode_jwt(
            claims,
            &algorithm,
            &self.calculate_kid(&algorithm),
            |message| {
                // Sign the raw message - the ECDSA signer internally handles SHA-512 hashing
                // per RFC 7518 Section 3.4 (ES512 = ECDSA using P-521 and SHA-512)
                let signature: P521Signature = key.sign(message);
                signature.to_bytes().to_vec()
            },
        )
    }

    fn calculate_kid(&self, alg: &KeySignAlgorithm) -> String {
        let (x_bytes, y_bytes) = self.extract_curve_point();

        let x_b64 = base64url::encode(&x_bytes);
        let y_b64 = base64url::encode(&y_bytes);

        let thumbprint_input = format!(
            r#"{{"crv":"{}","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#,
            self.curve
        );
        let mut hasher = Sha256::new();
        hasher.update(thumbprint_input.as_bytes());
        let thumbprint = hasher.finalize();
        let kid_base = base64url::encode(&thumbprint);

        format!("{}-{}", kid_base, alg.as_ref())
    }

    pub fn to_jwk(&self, alg: &KeySignAlgorithm) -> Value {
        let (x_bytes, y_bytes) = self.extract_curve_point();

        let x_b64 = base64url::encode(&x_bytes);
        let y_b64 = base64url::encode(&y_bytes);

        let kid = self.calculate_kid(alg);

        json!({
            "kty": "EC",
            "use": "sig",
            "crv": self.curve.as_ref(),
            "kid": kid,
            "alg": alg.as_ref(),
            "x": x_b64,
            "y": y_b64
        })
    }
}

/// PEM label of unencrypted PKCS#8 private keys
const PEM_LABEL_PRIVATE: &str = "PRIVATE KEY";

/// PEM label of SubjectPublicKeyInfo public keys
const PEM_LABEL_PUBLIC: &str = "PUBLIC KEY";

#[derive(Clone, Debug)]
pub struct Ed25519PrivateKey {
    inner: Arc<Ed25519KeyPair>,
    pem_cache: String,
}

impl Ed25519PrivateKey {
    fn encode_error() -> KeyError {
        KeyError::FailedToEncode {
            key_type: "Ed25519".to_string(),
        }
    }

    fn decode_error() -> KeyError {
        KeyError::FailedToDecode {
            key_type: "Ed25519".to_string(),
        }
    }

    pub fn generate() -> Result<Self, KeyError> {
        let inner = Ed25519KeyPair::generate().map_err(|_| KeyError::FailedToGenerate {
            key_type: "Ed25519".to_string(),
        })?;

        // PKCS#8 v1 is the format OpenSSL writes and the widest supported one
        let der = inner.to_pkcs8v1().map_err(|_| Self::encode_error())?;
        let pem_cache = SecretDocument::try_from(der.as_ref())
            .and_then(|document| document.to_pem(PEM_LABEL_PRIVATE, der::pem::LineEnding::LF))
            .map_err(|_| Self::encode_error())?
            .to_string();

        Ok(Self {
            inner: Arc::new(inner),
            pem_cache,
        })
    }

    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        validate_pem_size(pem)?;

        let (label, document) = SecretDocument::from_pem(pem).map_err(|_| Self::decode_error())?;
        if label != PEM_LABEL_PRIVATE {
            return Err(Self::decode_error());
        }

        // "Unchecked" only concerns the public key, which PKCS#8 v1 does not contain
        let inner = Ed25519KeyPair::from_pkcs8_maybe_unchecked(document.as_bytes())
            .map_err(|_| Self::decode_error())?;

        Ok(Self {
            inner: Arc::new(inner),
            pem_cache: pem.to_string(),
        })
    }

    pub fn from_pem_file(path: &Path) -> Result<Self, KeyError> {
        validate_file_size(path)?;

        let pem = std::fs::read_to_string(path).map_err(|e| KeyError::FailedToReadFile {
            path: path.to_string_lossy().to_string(),
            source: e,
        })?;

        Self::from_pem(&pem)
    }

    pub fn to_pem(&self) -> Result<String, KeyError> {
        Ok(self.pem_cache.clone())
    }

    pub fn to_public_pem(&self) -> Result<String, KeyError> {
        Document::try_from(self.to_public_der()?)
            .and_then(|document| document.to_pem(PEM_LABEL_PUBLIC, der::pem::LineEnding::LF))
            .map_err(|_| Self::encode_error())
    }

    pub fn to_der(&self) -> Result<Vec<u8>, KeyError> {
        self.inner
            .to_pkcs8v1()
            .map(|der| der.as_ref().to_vec())
            .map_err(|_| Self::encode_error())
    }

    pub fn to_public_der(&self) -> Result<Vec<u8>, KeyError> {
        AsDer::<PublicKeyX509Der>::as_der(self.inner.public_key())
            .map(|der| der.as_ref().to_vec())
            .map_err(|_| Self::encode_error())
    }

    pub fn sign_jwt(
        &self,
        claims: &Value,
        algorithm: &KeySignAlgorithm,
    ) -> Result<String, KeyError> {
        if algorithm.key_type() != KeyType::Ed25519 {
            return Err(KeyError::FailedToSign(
                "unsupported algorithm for Ed25519 key".to_string(),
            ));
        }

        encode_jwt(
            claims,
            algorithm,
            &self.calculate_kid(algorithm),
            |message| self.inner.sign(message).as_ref().to_vec(),
        )
    }

    fn public_key_b64(&self) -> String {
        base64url::encode(self.inner.public_key().as_ref())
    }

    /// Key ID from the RFC 7638 thumbprint, with the members RFC 8037 requires
    fn calculate_kid(&self, alg: &KeySignAlgorithm) -> String {
        let thumbprint_input = format!(
            r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
            self.public_key_b64()
        );
        let thumbprint = Sha256::digest(thumbprint_input.as_bytes());

        format!("{}-{}", base64url::encode(&thumbprint), alg.as_ref())
    }

    pub fn to_jwk(&self, alg: &KeySignAlgorithm) -> Value {
        json!({
            "kty": "OKP",
            "use": "sig",
            "crv": "Ed25519",
            "kid": self.calculate_kid(alg),
            "alg": alg.as_ref(),
            "x": self.public_key_b64()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_PEM: &str = include_str!("../tests/fixtures/ed25519.pem");

    #[test]
    fn test_ed25519_public_key_matches_rfc8037() {
        // The fixture is the example key from RFC 8037 appendix A
        let key = Ed25519PrivateKey::from_pem(ED25519_PEM).expect("Failed to load key");
        let der = key.to_public_der().expect("Failed to export public key");

        assert_eq!(
            base64url::encode(&der[der.len() - 32..]),
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
    }

    #[test]
    fn test_ed25519_jwk_matches_rfc8037() {
        let key = Ed25519PrivateKey::from_pem(ED25519_PEM).expect("Failed to load key");

        for algorithm in [KeySignAlgorithm::EdDSA, KeySignAlgorithm::Ed25519] {
            assert_eq!(
                key.to_jwk(&algorithm),
                json!({
                    "kty": "OKP",
                    "use": "sig",
                    "crv": "Ed25519",
                    "kid": format!("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k-{algorithm}"),
                    "alg": algorithm.as_str(),
                    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
                })
            );
        }
    }

    #[test]
    fn test_ed25519_rejects_other_algorithms() {
        let key = Ed25519PrivateKey::from_pem(ED25519_PEM).expect("Failed to load key");

        for algorithm in [KeySignAlgorithm::RS256, KeySignAlgorithm::ES256] {
            assert!(matches!(
                key.sign_jwt(&json!({}), &algorithm),
                Err(KeyError::FailedToSign(_))
            ));
        }
    }

    #[test]
    fn test_ed25519_pem_roundtrip() {
        let key = Ed25519PrivateKey::generate().expect("Failed to generate key");
        let pem = key.to_pem().expect("Failed to export key");
        let loaded = Ed25519PrivateKey::from_pem(&pem).expect("Failed to load key");

        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(loaded.to_der().unwrap(), key.to_der().unwrap());
        assert_eq!(
            loaded.to_public_pem().unwrap(),
            key.to_public_pem().unwrap()
        );

        let public_pem = key.to_public_pem().unwrap();
        assert!(public_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert!(matches!(
            Ed25519PrivateKey::from_pem(&public_pem),
            Err(KeyError::FailedToDecode { .. })
        ));
    }

    #[test]
    fn test_key_types_reject_each_other() {
        let rsa = include_str!("../tests/fixtures/rsa_2048.pem");
        let ecdsa = include_str!("../tests/fixtures/ecdsa_p256.pem");

        for pem in [rsa, ecdsa, "not a valid pem"] {
            assert!(matches!(
                Ed25519PrivateKey::from_pem(pem),
                Err(KeyError::FailedToDecode { .. })
            ));
        }
        assert!(RsaPrivateKey::from_pem(ED25519_PEM).is_err());
        assert!(EcdsaPrivateKey::from_pem(ED25519_PEM).is_err());
    }

    #[test]
    fn test_ed25519_from_pem_validates_size() {
        assert!(matches!(
            Ed25519PrivateKey::from_pem(&"x".repeat(65 * 1024)),
            Err(KeyError::FileTooLarge { .. })
        ));
    }

    #[test]
    fn test_from_pem_validates_size() {
        // Create a string larger than 64KB
        let oversized_pem = "x".repeat(65 * 1024);

        let result = RsaPrivateKey::from_pem(&oversized_pem);
        assert!(result.is_err());

        match result.unwrap_err() {
            KeyError::FileTooLarge { size, max } => {
                assert_eq!(size, 65 * 1024);
                assert_eq!(max, 64 * 1024);
            }
            _ => panic!("Expected FileTooLarge error"),
        }
    }

    #[test]
    fn test_pem_cache_used_for_signing() {
        // Generate a key
        let key = RsaPrivateKey::generate(2048).expect("Failed to generate key");

        // Verify PEM cache is populated
        assert!(!key.pem_cache.is_empty());

        // Sign a JWT and ensure it works (uses cached PEM)
        let claims = serde_json::json!({"sub": "test", "exp": 9999999999_i64});
        let result = key.sign_jwt(&claims, &KeySignAlgorithm::RS256);
        assert!(result.is_ok());
    }

    #[test]
    fn test_to_pem_returns_cached_value() {
        let key = RsaPrivateKey::generate(2048).expect("Failed to generate key");

        let pem1 = key.to_pem().expect("Failed to get PEM");
        let pem2 = key.to_pem().expect("Failed to get PEM");

        // Should return identical cached value
        assert_eq!(pem1, pem2);
        assert_eq!(pem1, key.pem_cache);
    }

    #[test]
    fn test_invalid_key_size() {
        let result = RsaPrivateKey::generate(1024);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            KeyError::InvalidKeySize { .. }
        ));

        let result = RsaPrivateKey::generate(8192);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            KeyError::InvalidKeySize { .. }
        ));
    }

    #[test]
    fn test_from_pem_invalid_format() {
        let result = RsaPrivateKey::from_pem("not a valid pem");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            KeyError::FailedToDecode { .. }
        ));
    }

    #[test]
    fn test_to_public_pem() {
        let key = RsaPrivateKey::generate(2048).expect("Failed to generate key");
        let public_pem = key.to_public_pem().expect("Failed to export public key");

        // Should contain PUBLIC KEY header
        assert!(public_pem.contains("BEGIN PUBLIC KEY"));
        assert!(public_pem.contains("END PUBLIC KEY"));
        // Should NOT contain PRIVATE KEY
        assert!(!public_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn test_key_size_bits() {
        // Test with 2048-bit key (faster than testing all sizes)
        let key = RsaPrivateKey::generate(2048).expect("Failed to generate key");
        assert_eq!(key.size_bits(), 2048);
    }
}
