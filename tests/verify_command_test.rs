//! Verify command tests
//!
//! Runs `jwkserve verify` against a live server, including OpenID discovery.

mod common;

use common::TestServer;
use jwkserve::{
    commands::verify::{handle_verify, ArgsVerify},
    KeySignAlgorithm::{ES256, ES384, ES512, RS256, RS384, RS512},
};
use serde_json::json;

const FAR_FUTURE: i64 = 9999999999;

fn args(token: String) -> ArgsVerify {
    ArgsVerify {
        token,
        skip_issuer: false,
        skip_exp: false,
        skip_nbf: false,
        audience: vec![],
    }
}

#[tokio::test]
async fn test_verify_command_accepts_all_algorithms() {
    let algorithms = vec![RS256, RS384, RS512, ES256, ES384, ES512];
    let server = TestServer::spawn(2048, algorithms.clone())
        .await
        .expect("Failed to spawn server");

    for algorithm in algorithms {
        let token = server
            .sign_jwt(json!({"exp": FAR_FUTURE}), Some(algorithm.as_str()))
            .await
            .expect("Failed to sign token");

        handle_verify(&args(token))
            .await
            .unwrap_or_else(|e| panic!("{algorithm} token should verify: {e}"));
    }
}

#[tokio::test]
async fn test_verify_command_skip_flags() {
    let server = TestServer::spawn(2048, vec![ES256])
        .await
        .expect("Failed to spawn server");

    let cases: [(_, fn(&mut ArgsVerify)); 3] = [
        (json!({"exp": 1}), |args| args.skip_exp = true),
        (json!({"exp": FAR_FUTURE, "nbf": FAR_FUTURE}), |args| {
            args.skip_nbf = true
        }),
        // Reaches the same server, but is not the issuer it publishes
        (
            json!({"exp": FAR_FUTURE, "iss": format!("{}/", server.issuer)}),
            |args| args.skip_issuer = true,
        ),
    ];

    for (claims, skip) in cases {
        let token = server
            .sign_jwt(claims.clone(), Some("ES256"))
            .await
            .expect("Failed to sign token");

        let mut args = args(token);
        assert!(handle_verify(&args).await.is_err(), "{claims}");

        skip(&mut args);
        handle_verify(&args)
            .await
            .unwrap_or_else(|e| panic!("{claims} should pass with its flag: {e}"));
    }
}
