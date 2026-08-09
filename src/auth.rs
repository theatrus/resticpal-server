use axum::http::HeaderMap;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn bearer_matches(headers: &HeaderMap, expected_sha256: &str) -> bool {
    let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return false;
    };
    if value.is_empty() || value.contains(['\0', '\r', '\n']) {
        return false;
    }
    let actual = hex_digest(value.as_bytes());
    actual.as_bytes().ct_eq(expected_sha256.as_bytes()).into()
}

pub fn token_sha256(value: &[u8]) -> String {
    hex_digest(value)
}

fn hex_digest(value: &[u8]) -> String {
    Sha256::digest(value)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn bearer_tokens_are_hashed_before_constant_time_comparison() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer correct horse"),
        );
        assert!(bearer_matches(&headers, &token_sha256(b"correct horse")));
        assert!(!bearer_matches(&headers, &token_sha256(b"wrong")));
    }
}
