//! Tests for the drift-detection primitives in `guisu_engine::verify`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use guisu_crypto::Identity;
use guisu_engine::verify::decrypt_inline_age_values;

/// Build a file whose body carries one inline `age:` value.
fn content_with_inline_age_value() -> Vec<u8> {
    let identity = Identity::generate();
    let encrypted = guisu_crypto::encrypt_inline("s3cret", &[identity.to_public()])
        .expect("encryption should succeed");
    format!("password: {encrypted}\n").into_bytes()
}

#[test]
fn inline_age_value_without_any_identity_is_an_error() {
    // The dangerous case: no key is configured, but the file carries an
    // encrypted value. Returning the content unchanged would write the
    // ciphertext into the destination and report success.
    let content = content_with_inline_age_value();

    let result = decrypt_inline_age_values(&content, &[], true);

    match result {
        Err(guisu_engine::Error::InlineDecryption { message }) => {
            assert!(
                message.contains("No age identity available"),
                "message should explain the missing identity: {message}"
            );
        }
        Err(other) => panic!("Expected InlineDecryption, got {other}"),
        Ok(_) => panic!("Expected InlineDecryption, got Ok"),
    }
}

#[test]
fn inline_age_value_without_identity_is_tolerated_when_failures_are_allowed() {
    // `fail_on_decrypt_error = false` is the documented "warn and continue"
    // mode. The preview path relies on it.
    let content = content_with_inline_age_value();

    let result = decrypt_inline_age_values(&content, &[], false);

    let decrypted = result.expect("preview mode should not fail");
    assert_eq!(decrypted, content, "content should be returned unchanged");
}

#[test]
fn inline_age_value_is_decrypted_with_a_matching_identity() {
    let identity = Identity::generate();
    let encrypted = guisu_crypto::encrypt_inline("s3cret", &[identity.to_public()])
        .expect("encryption should succeed");
    let content = format!("password: {encrypted}\n").into_bytes();

    let decrypted =
        decrypt_inline_age_values(&content, &[identity], true).expect("decryption should succeed");

    assert_eq!(
        String::from_utf8(decrypted).expect("utf-8"),
        "password: s3cret\n"
    );
}

#[test]
fn content_without_an_age_value_is_untouched_without_identities() {
    // No `age:` prefix: nothing to decrypt, so an empty identity list is
    // perfectly fine.
    let content = b"password: plain\n";

    let result = decrypt_inline_age_values(content, &[], true).expect("should not fail");

    assert_eq!(result, content);
}

#[test]
fn binary_content_is_untouched() {
    let content = b"\xFF\xFE\xFD\xFC";

    let result = decrypt_inline_age_values(content, &[], true).expect("should not fail");

    assert_eq!(result, content);
}
