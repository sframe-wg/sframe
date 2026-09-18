// Test harness for SFrame per-SSRC key derivation vectors.
// Loads per-ssrc-key-derivation.json from the project's test-vectors directory
// and verifies that the Rust implementation produces identical keys, both for the
// initial per-SSRC derivation and for the first two ratchet steps.

use serde::Deserialize;
use sframe_reference::{derive_ssrc_key, ratchet_key};

#[derive(Deserialize)]
struct VectorEntry {
    cipher_suite: u16,
    base_key: String,
    ssrc_a: String,
    ssrc_b: String,
    ssrc_key_a: String,
    ssrc_key_a_1: String,
    ssrc_key_a_2: String,
    ssrc_key_b: String,
    ssrc_key_b_1: String,
    ssrc_key_b_2: String,
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

fn parse_ssrc(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).expect("invalid ssrc")
}

#[test]
fn per_ssrc_key_vectors() {
    let json = include_str!("../../test-vectors/test-vectors-per-ssrc-key-derivation.json");
    let entries: Vec<VectorEntry> = serde_json::from_str(json).expect("failed to parse vectors");

    assert!(!entries.is_empty(), "Expected at least one vector entry");

    for entry in &entries {
        let base_key = hex_to_bytes(&entry.base_key);
        let suite = entry.cipher_suite;

        // Each stream derives its key once from the base key, then ratchets that key
        // forward; the ratchet never revisits the base key.
        for (ssrc, expected) in [
            (
                &entry.ssrc_a,
                [&entry.ssrc_key_a, &entry.ssrc_key_a_1, &entry.ssrc_key_a_2],
            ),
            (
                &entry.ssrc_b,
                [&entry.ssrc_key_b, &entry.ssrc_key_b_1, &entry.ssrc_key_b_2],
            ),
        ] {
            let mut computed = derive_ssrc_key(parse_ssrc(ssrc), &base_key, suite);

            for (step, expected) in expected.iter().enumerate() {
                assert_eq!(
                    computed,
                    hex_to_bytes(expected),
                    "ssrc_key mismatch for cipher_suite 0x{suite:04x}, ssrc {ssrc}, ratchet step {step}"
                );

                computed = ratchet_key(&computed, suite);
            }
        }
    }
}
