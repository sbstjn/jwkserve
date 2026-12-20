use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{
    EcdsaVerificationAlgorithm, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey,
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
};
use clap::Args;
use serde_json::Value;
use thiserror::Error;
use tracing::{debug, warn};

use crate::utils::base64;

/// Tolerated clock difference for `exp` and `nbf`, in seconds
const CLOCK_LEEWAY_SECONDS: f64 = 60.0;

#[derive(Args)]
pub struct ArgsVerify {
    /// JWT token to verify
    #[arg(value_name = "TOKEN")]
    pub token: String,

    /// Skip issuer validation (useful for testing)
    #[arg(long)]
    pub skip_issuer: bool,

    /// Skip expiration validation (useful for testing expired tokens)
    #[arg(long)]
    pub skip_exp: bool,

    /// Skip not-before validation
    #[arg(long)]
    pub skip_nbf: bool,

    /// Expected audience (can be specified multiple times)
    #[arg(long = "aud")]
    pub audience: Vec<String>,
}

#[derive(Error, Debug, PartialEq, Eq)]
enum VerifyError {
    #[error("malformed token: {0}")]
    MalformedToken(&'static str),

    #[error("algorithm '{0}' is not supported")]
    UnsupportedAlgorithm(String),

    #[error("no matching key found in JWKS")]
    KeyNotFound,

    #[error("key does not match algorithm '{algorithm}': '{field}' is '{actual}'")]
    KeyMismatch {
        algorithm: String,
        field: &'static str,
        actual: String,
    },

    #[error("key has a missing or invalid '{0}' component")]
    InvalidKey(&'static str),

    #[error("invalid signature")]
    InvalidSignature,

    #[error("claim '{0}' is missing or invalid")]
    InvalidClaim(&'static str),

    #[error("token has expired")]
    Expired,

    #[error("token is not valid yet")]
    NotYetValid,

    #[error("token audience does not match")]
    AudienceMismatch,
}

/// Signature scheme with the key properties it requires
enum Scheme {
    Rsa(&'static RsaParameters),
    Ecdsa {
        curve: &'static str,
        parameters: &'static EcdsaVerificationAlgorithm,
    },
    Ed25519,
}

impl Scheme {
    fn from_name(name: &str) -> Result<Self, VerifyError> {
        Ok(match name {
            "RS256" => Self::Rsa(&RSA_PKCS1_2048_8192_SHA256),
            "RS384" => Self::Rsa(&RSA_PKCS1_2048_8192_SHA384),
            "RS512" => Self::Rsa(&RSA_PKCS1_2048_8192_SHA512),
            "PS256" => Self::Rsa(&RSA_PSS_2048_8192_SHA256),
            "PS384" => Self::Rsa(&RSA_PSS_2048_8192_SHA384),
            "PS512" => Self::Rsa(&RSA_PSS_2048_8192_SHA512),
            "ES256" => Self::Ecdsa {
                curve: "P-256",
                parameters: &ECDSA_P256_SHA256_FIXED,
            },
            "ES384" => Self::Ecdsa {
                curve: "P-384",
                parameters: &ECDSA_P384_SHA384_FIXED,
            },
            "ES512" => Self::Ecdsa {
                curve: "P-521",
                parameters: &ECDSA_P521_SHA512_FIXED,
            },
            "EdDSA" | "Ed25519" => Self::Ed25519,
            _ => return Err(VerifyError::UnsupportedAlgorithm(name.to_string())),
        })
    }

    fn verify(&self, key: &Value, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        match self {
            Self::Rsa(parameters) => RsaPublicKeyComponents {
                n: key_component(key, "n")?,
                e: key_component(key, "e")?,
            }
            .verify(parameters, message, signature),
            Self::Ecdsa { parameters, .. } => {
                // Uncompressed point encoding: 0x04 || x || y
                let point = [
                    vec![0x04],
                    key_component(key, "x")?,
                    key_component(key, "y")?,
                ]
                .concat();
                UnparsedPublicKey::new(*parameters, point).verify(message, signature)
            }
            Self::Ed25519 => UnparsedPublicKey::new(&ED25519, key_component(key, "x")?)
                .verify(message, signature),
        }
        .map_err(|_| VerifyError::InvalidSignature)
    }
}

/// Claim checks requested on the command line
struct ClaimChecks<'a> {
    expiration: bool,
    not_before: bool,
    audience: &'a [String],
}

/// Compact JWS split into its parts; the signature has not been checked yet
struct ParsedToken<'a> {
    algorithm: String,
    kid: Option<String>,
    claims: Value,
    message: &'a str,
    signature: Vec<u8>,
}

fn decode_json(segment: &str, error: VerifyError) -> Result<Value, VerifyError> {
    base64::decode(segment)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(Value::is_object)
        .ok_or(error)
}

fn parse_token(token: &str) -> Result<ParsedToken<'_>, VerifyError> {
    let (message, signature) = token
        .rsplit_once('.')
        .ok_or(VerifyError::MalformedToken("expected three segments"))?;
    let (header, claims) = message
        .split_once('.')
        .filter(|(_, claims)| !claims.contains('.'))
        .ok_or(VerifyError::MalformedToken("expected three segments"))?;

    let header = decode_json(header, VerifyError::MalformedToken("invalid header"))?;
    let claims = decode_json(claims, VerifyError::MalformedToken("invalid claims"))?;
    let signature = base64::decode(signature)
        .map_err(|_| VerifyError::MalformedToken("invalid signature encoding"))?;

    // RFC 7515 section 4.1.11: reject critical extensions that are not understood
    if header.get("crit").is_some() {
        return Err(VerifyError::MalformedToken(
            "critical header extensions are not supported",
        ));
    }

    let algorithm = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(VerifyError::MalformedToken("header is missing 'alg'"))?
        .to_string();
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .map(str::to_string);

    Ok(ParsedToken {
        algorithm,
        kid,
        claims,
        message,
        signature,
    })
}

fn key_component(key: &Value, name: &'static str) -> Result<Vec<u8>, VerifyError> {
    key.get(name)
        .and_then(Value::as_str)
        .and_then(|value| base64::decode(value).ok())
        .ok_or(VerifyError::InvalidKey(name))
}

/// Find the key by `kid`, or by `alg` when the token does not name a key
fn find_key<'a>(keys: &'a [Value], token: &ParsedToken) -> Result<&'a Value, VerifyError> {
    let (field, expected) = match &token.kid {
        Some(kid) => ("kid", kid),
        None => ("alg", &token.algorithm),
    };

    keys.iter()
        .find(|key| key.get(field).and_then(Value::as_str) == Some(expected))
        .ok_or(VerifyError::KeyNotFound)
}

/// Ensure the token cannot choose an algorithm the key was not published for
fn ensure_key_matches(key: &Value, algorithm: &str, scheme: &Scheme) -> Result<(), VerifyError> {
    let ensure = |field: &'static str, expected: &str| {
        let actual = key.get(field).and_then(Value::as_str).unwrap_or_default();
        if actual == expected {
            return Ok(());
        }
        Err(VerifyError::KeyMismatch {
            algorithm: algorithm.to_string(),
            field,
            actual: actual.to_string(),
        })
    };

    // `alg` is optional in a JWK (RFC 7517 section 4.4)
    if key.get("alg").is_some() {
        ensure("alg", algorithm)?;
    }

    match scheme {
        Scheme::Rsa(_) => ensure("kty", "RSA"),
        Scheme::Ecdsa { curve, .. } => {
            ensure("kty", "EC")?;
            ensure("crv", curve)
        }
        Scheme::Ed25519 => {
            ensure("kty", "OKP")?;
            ensure("crv", "Ed25519")
        }
    }
}

fn validate_claims(claims: &Value, checks: &ClaimChecks, now: f64) -> Result<(), VerifyError> {
    if checks.expiration {
        let exp = claims
            .get("exp")
            .and_then(Value::as_f64)
            .ok_or(VerifyError::InvalidClaim("exp"))?;
        if exp < now - CLOCK_LEEWAY_SECONDS {
            return Err(VerifyError::Expired);
        }
    }

    if checks.not_before {
        if let Some(nbf) = claims.get("nbf") {
            let nbf = nbf.as_f64().ok_or(VerifyError::InvalidClaim("nbf"))?;
            if nbf > now + CLOCK_LEEWAY_SECONDS {
                return Err(VerifyError::NotYetValid);
            }
        }
    }

    if !checks.audience.is_empty() {
        let is_expected = |value: &Value| {
            value
                .as_str()
                .is_some_and(|aud| checks.audience.iter().any(|expected| expected == aud))
        };
        // `aud` is a single string or an array of strings (RFC 7519 section 4.1.3)
        let matches = match claims.get("aud") {
            Some(Value::Array(values)) => values.iter().any(is_expected),
            Some(value) => is_expected(value),
            None => false,
        };
        if !matches {
            return Err(VerifyError::AudienceMismatch);
        }
    }

    Ok(())
}

/// Verify the signature against the published keys, then the claims
fn verify_token(
    token: &ParsedToken,
    keys: &[Value],
    checks: &ClaimChecks,
    now: f64,
) -> Result<(), VerifyError> {
    let scheme = Scheme::from_name(&token.algorithm)?;
    let key = find_key(keys, token)?;
    debug!("Using key: {}", key);

    ensure_key_matches(key, &token.algorithm, &scheme)?;
    scheme.verify(key, token.message.as_bytes(), &token.signature)?;
    validate_claims(&token.claims, checks, now)
}

/// Validate that JWKS URI is from the same origin or trusted subdomain as issuer
fn validate_jwks_uri(issuer: &str, jwks_uri: &str) -> color_eyre::Result<()> {
    let issuer_url = issuer
        .parse::<url::Url>()
        .map_err(|_| color_eyre::eyre::eyre!("invalid issuer URL: {}", issuer))?;

    let jwks_url = jwks_uri
        .parse::<url::Url>()
        .map_err(|_| color_eyre::eyre::eyre!("invalid JWKS URI: {}", jwks_uri))?;

    // Ensure JWKS URI uses same scheme (http/https)
    if issuer_url.scheme() != jwks_url.scheme() {
        return Err(color_eyre::eyre::eyre!(
            "JWKS URI scheme '{}' does not match issuer scheme '{}'",
            jwks_url.scheme(),
            issuer_url.scheme()
        ));
    }

    // Ensure JWKS URI is from the same domain or subdomain
    let issuer_host = issuer_url
        .host_str()
        .ok_or_else(|| color_eyre::eyre::eyre!("issuer missing host"))?;

    let jwks_host = jwks_url
        .host_str()
        .ok_or_else(|| color_eyre::eyre::eyre!("JWKS URI missing host"))?;

    if jwks_host != issuer_host && !jwks_host.ends_with(&format!(".{issuer_host}")) {
        return Err(color_eyre::eyre::eyre!(
            "JWKS URI host '{}' is not from the same domain as issuer '{}'",
            jwks_host,
            issuer_host
        ));
    }

    Ok(())
}

/// Ensure the discovery document belongs to the token's issuer (OIDC Discovery section 4.3)
fn validate_discovered_issuer(issuer: &str, openid_config: &Value) -> color_eyre::Result<()> {
    let discovered = openid_config
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| color_eyre::eyre::eyre!("OpenID configuration missing 'issuer' field"))?;

    if discovered != issuer {
        return Err(color_eyre::eyre::eyre!(
            "Token issuer '{}' does not match OpenID configuration issuer '{}'",
            issuer,
            discovered
        ));
    }

    Ok(())
}

pub async fn handle_verify(args: &ArgsVerify) -> color_eyre::Result<()> {
    debug!("Verifying JWT token");

    // Create HTTP client with timeout
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .build()?;

    // Claims are untrusted until the signature is verified; 'iss' locates the keys
    let token = parse_token(&args.token)?;
    debug!("Token algorithm: {}", token.algorithm);
    if let Some(kid) = &token.kid {
        debug!("Token key ID (kid): {}", kid);
    }
    debug!(
        "Token claims: {}",
        serde_json::to_string_pretty(&token.claims)?
    );

    // Extract issuer
    let issuer = token
        .claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| color_eyre::eyre::eyre!("Token missing 'iss' claim"))?;

    debug!("Token issuer: {}", issuer);

    // Fetch OpenID configuration to discover JWKS URI
    let openid_config_url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    debug!("Fetching OpenID configuration from: {}", openid_config_url);

    let openid_config: Value = client.get(&openid_config_url).send().await?.json().await?;

    if args.skip_issuer {
        warn!("Skipping issuer validation");
    } else {
        validate_discovered_issuer(issuer, &openid_config)?;
    }

    let jwks_uri = openid_config
        .get("jwks_uri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "OpenID configuration missing 'jwks_uri' field at {}",
                openid_config_url
            )
        })?;

    // Validate JWKS URI is from the same domain
    validate_jwks_uri(issuer, jwks_uri)?;

    debug!("Fetching JWKS from: {}", jwks_uri);

    let jwks: Value = client.get(jwks_uri).send().await?.json().await?;

    let keys = jwks
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or_else(|| color_eyre::eyre::eyre!("Invalid JWKS format"))?;

    debug!("Found {} keys in JWKS", keys.len());

    if args.skip_exp {
        warn!("Skipping expiration validation");
    }

    if args.skip_nbf {
        warn!("Skipping not-before validation");
    }

    let checks = ClaimChecks {
        expiration: !args.skip_exp,
        not_before: !args.skip_nbf,
        audience: &args.audience,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64();

    verify_token(&token, keys, &checks, now)?;

    debug!("Token verified successfully!");

    println!("{}", serde_json::to_string_pretty(&token.claims)?);

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use clap::ValueEnum;
    use serde_json::json;

    use super::*;
    use crate::{
        key::{EcdsaPrivateKey, Ed25519PrivateKey, RsaPrivateKey},
        KeySignAlgorithm::{self, Ed25519, EdDSA, ES256, ES384, ES512, RS256, RS384, RS512},
    };

    const NOW: f64 = 1_000_000.0;
    const ALL_CHECKS: ClaimChecks = ClaimChecks {
        expiration: true,
        not_before: true,
        audience: &[],
    };

    /// Sign claims with a fixture key and return the token with its JWK
    fn sign(algorithm: &KeySignAlgorithm, claims: &Value) -> (String, Value) {
        let ecdsa = |pem: &str| {
            let key = EcdsaPrivateKey::from_pem(pem).unwrap();
            (
                key.sign_jwt(claims, algorithm).unwrap(),
                key.to_jwk(algorithm),
            )
        };

        match algorithm {
            ES256 => ecdsa(include_str!("../../tests/fixtures/ecdsa_p256.pem")),
            ES384 => ecdsa(include_str!("../../tests/fixtures/ecdsa_p384.pem")),
            ES512 => ecdsa(include_str!("../../tests/fixtures/ecdsa_p521.pem")),
            EdDSA | Ed25519 => {
                let pem = include_str!("../../tests/fixtures/ed25519.pem");
                let key = Ed25519PrivateKey::from_pem(pem).unwrap();
                (
                    key.sign_jwt(claims, algorithm).unwrap(),
                    key.to_jwk(algorithm),
                )
            }
            RS256 | RS384 | RS512 => {
                let pem = include_str!("../../tests/fixtures/rsa_2048.pem");
                let key = RsaPrivateKey::from_pem(pem).unwrap();
                (
                    key.sign_jwt(claims, algorithm).unwrap(),
                    key.to_jwk(algorithm),
                )
            }
        }
    }

    fn verify(token: &str, keys: &[Value], checks: &ClaimChecks) -> Result<(), VerifyError> {
        verify_token(&parse_token(token)?, keys, checks, NOW)
    }

    fn verify_claims(claims: Value, checks: &ClaimChecks) -> Result<(), VerifyError> {
        let (token, jwk) = sign(&ES256, &claims);
        verify(&token, &[jwk], checks)
    }

    fn with_header(token: &str, header: &Value) -> String {
        let (_, rest) = token.split_once('.').unwrap();
        format!("{}.{rest}", base64::encode(header.to_string().as_bytes()))
    }

    #[test]
    fn test_all_algorithms_accept_valid_and_reject_tampered() {
        for algorithm in KeySignAlgorithm::value_variants() {
            let (token, jwk) = sign(algorithm, &json!({"sub": "a", "exp": NOW}));
            let keys = [jwk];
            assert_eq!(verify(&token, &keys, &ALL_CHECKS), Ok(()), "{algorithm}");

            let (message, signature) = token.rsplit_once('.').unwrap();
            let mut signature = base64::decode(signature).unwrap();
            signature[10] ^= 1;
            let tampered = format!("{message}.{}", base64::encode(&signature));
            assert_eq!(
                verify(&tampered, &keys, &ALL_CHECKS),
                Err(VerifyError::InvalidSignature),
                "{algorithm}"
            );

            let (header, _) = message.split_once('.').unwrap();
            let (_, signature) = token.rsplit_once('.').unwrap();
            let claims = base64::encode(br#"{"sub":"b","exp":1000000}"#);
            assert_eq!(
                verify(
                    &format!("{header}.{claims}.{signature}"),
                    &keys,
                    &ALL_CHECKS
                ),
                Err(VerifyError::InvalidSignature),
                "{algorithm}"
            );
        }
    }

    #[test]
    fn test_rsa_pss_accepted() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

        let pem = include_bytes!("../../tests/fixtures/rsa_2048.pem");
        let (_, mut jwk) = sign(&RS256, &json!({}));
        for algorithm in [Algorithm::PS256, Algorithm::PS384, Algorithm::PS512] {
            jwk["alg"] = json!(algorithm);
            let token = encode(
                &Header::new(algorithm),
                &json!({"exp": NOW}),
                &EncodingKey::from_rsa_pem(pem).unwrap(),
            )
            .unwrap();
            assert_eq!(verify(&token, from_ref(&jwk), &ALL_CHECKS), Ok(()));
        }
    }

    #[test]
    fn test_key_lookup() {
        let (token, jwk) = sign(&ES256, &json!({"exp": NOW}));
        let (_, other) = sign(&ES384, &json!({}));
        let keys = [other.clone(), jwk.clone()];

        assert_eq!(verify(&token, &keys, &ALL_CHECKS), Ok(()));
        assert_eq!(
            verify(&token, &[other], &ALL_CHECKS),
            Err(VerifyError::KeyNotFound)
        );

        // Without kid the key is found by alg; the changed header breaks the signature
        let token = with_header(&token, &json!({"alg": "ES256"}));
        assert_eq!(
            verify(&token, &keys, &ALL_CHECKS),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn test_key_without_alg_accepted() {
        let (token, mut jwk) = sign(&RS256, &json!({"exp": NOW}));
        jwk.as_object_mut().unwrap().remove("alg");
        assert_eq!(verify(&token, &[jwk], &ALL_CHECKS), Ok(()));
    }

    #[test]
    fn test_algorithm_must_match_key() {
        let (token, jwk) = sign(&RS256, &json!({"exp": NOW}));
        let mismatch = |token: &str, jwk: &Value| match verify(token, from_ref(jwk), &ALL_CHECKS) {
            Err(VerifyError::KeyMismatch { field, .. }) => field,
            other => panic!("expected key mismatch, got {other:?}"),
        };

        let header = |alg: &str| json!({"alg": alg, "kid": jwk["kid"]});
        assert_eq!(
            mismatch(&with_header(&token, &header("RS512")), &jwk),
            "alg"
        );

        let mut without_alg = jwk.clone();
        without_alg.as_object_mut().unwrap().remove("alg");
        let es256 = with_header(&token, &header("ES256"));
        assert_eq!(mismatch(&es256, &without_alg), "kty");

        let (token, mut jwk) = sign(&ES256, &json!({"exp": NOW}));
        jwk["crv"] = json!("P-384");
        assert_eq!(mismatch(&token, &jwk), "crv");

        // EdDSA also covers Ed448, so the curve has to be checked
        let (token, mut jwk) = sign(&EdDSA, &json!({"exp": NOW}));
        jwk["crv"] = json!("Ed448");
        assert_eq!(mismatch(&token, &jwk), "crv");
        jwk["kty"] = json!("EC");
        assert_eq!(mismatch(&token, &jwk), "kty");
    }

    #[test]
    fn test_unsupported_algorithms_rejected() {
        let (token, jwk) = sign(&RS256, &json!({"exp": NOW}));
        for alg in ["none", "HS256", "rs256"] {
            let token = with_header(&token, &json!({"alg": alg, "kid": jwk["kid"]}));
            assert_eq!(
                verify(&token, from_ref(&jwk), &ALL_CHECKS),
                Err(VerifyError::UnsupportedAlgorithm(alg.to_string()))
            );
        }
    }

    #[test]
    fn test_malformed_input_rejected() {
        let (token, jwk) = sign(&ES256, &json!({"exp": NOW}));
        let critical = with_header(&token, &json!({"alg": "ES256", "crit": ["b64"]}));
        let extra = format!("{token}.x");
        for token in ["", "a", "a.b", "a.b.c", "W10.W10.", &critical, &extra] {
            assert!(
                matches!(
                    verify(token, from_ref(&jwk), &ALL_CHECKS),
                    Err(VerifyError::MalformedToken(_))
                ),
                "{token}"
            );
        }

        let mut broken = jwk;
        broken["y"] = json!("!");
        assert_eq!(
            verify(&token, &[broken], &ALL_CHECKS),
            Err(VerifyError::InvalidKey("y"))
        );
    }

    #[test]
    fn test_expiration() {
        let skip = ClaimChecks {
            expiration: false,
            ..ALL_CHECKS
        };

        assert_eq!(
            verify_claims(json!({"exp": NOW - 60.0}), &ALL_CHECKS),
            Ok(())
        );
        for (claims, error) in [
            (json!({"exp": NOW - 61.0}), VerifyError::Expired),
            (json!({}), VerifyError::InvalidClaim("exp")),
            (json!({"exp": "soon"}), VerifyError::InvalidClaim("exp")),
        ] {
            assert_eq!(verify_claims(claims.clone(), &ALL_CHECKS), Err(error));
            assert_eq!(verify_claims(claims, &skip), Ok(()));
        }
    }

    #[test]
    fn test_not_before() {
        let skip = ClaimChecks {
            not_before: false,
            ..ALL_CHECKS
        };

        assert_eq!(
            verify_claims(json!({"exp": NOW, "nbf": NOW + 60.0}), &ALL_CHECKS),
            Ok(())
        );
        for (nbf, error) in [
            (json!(NOW + 61.0), VerifyError::NotYetValid),
            (json!("soon"), VerifyError::InvalidClaim("nbf")),
        ] {
            let claims = json!({"exp": NOW, "nbf": nbf});
            assert_eq!(verify_claims(claims.clone(), &ALL_CHECKS), Err(error));
            assert_eq!(verify_claims(claims, &skip), Ok(()));
        }
    }

    #[test]
    fn test_audience() {
        let audience = ["app".to_string(), "api".to_string()];
        let checks = ClaimChecks {
            audience: &audience,
            ..ALL_CHECKS
        };

        for aud in [json!("app"), json!(["other", "api"])] {
            assert_eq!(
                verify_claims(json!({"exp": NOW, "aud": aud}), &checks),
                Ok(())
            );
        }
        for claims in [
            json!({"exp": NOW}),
            json!({"exp": NOW, "aud": "other"}),
            json!({"exp": NOW, "aud": ["other"]}),
        ] {
            assert_eq!(
                verify_claims(claims.clone(), &checks),
                Err(VerifyError::AudienceMismatch)
            );
            assert_eq!(verify_claims(claims, &ALL_CHECKS), Ok(()));
        }
    }

    #[test]
    fn test_discovered_issuer() {
        let config = json!({"issuer": "https://example.com"});
        assert!(validate_discovered_issuer("https://example.com", &config).is_ok());
        assert!(validate_discovered_issuer("https://example.org", &config).is_err());
        assert!(validate_discovered_issuer("https://example.com", &json!({})).is_err());
    }
}
