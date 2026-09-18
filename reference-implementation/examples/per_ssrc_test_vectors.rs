// Generator for the SFrame per-SSRC stream key derivation test vectors.
//
// These vectors cover the RTP stream key derivation and the ratcheting of the resulting
// per-SSRC keys, as described in draft-ietf-avtcore-rtp-sframe.  The output is the bare
// JSON array consumed by `tests/per_ssrc_key_derivation.rs` and by other implementations.

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sframe_reference::{derive_ssrc_key, ratchet_key};

/// The two SSRCs used by every vector
const SSRC_A: u32 = 0x12345678;
const SSRC_B: u32 = 0x98765432;

/// The base key used by the SHA-256 cipher suites (0x0001-0x0004)
const BASE_KEY_SHA_256: &[u8] = &hex_literal::hex!("000102030405060708090a0b0c0d0e0f");

/// The base key used by the SHA-512 cipher suites (0x0005-0x0008)
const BASE_KEY_SHA_512: &[u8] = &hex_literal::hex!("000102030405060708090a0b0c0d0e0f"
                                                   "101112131415161718191a1b1c1d1e1f");

#[derive(Serialize, Deserialize)]
struct TestVector {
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

impl TestVector {
    fn new(cipher_suite: u16) -> Self {
        let base_key = match cipher_suite {
            0x0001..=0x0004 => BASE_KEY_SHA_256,
            _ => BASE_KEY_SHA_512,
        };

        // The per-SSRC derivation happens once, at the start of the session; each ratchet
        // step then operates on the previous per-SSRC key.
        let key_a = derive_ssrc_key(SSRC_A, base_key, cipher_suite);
        let key_a_1 = ratchet_key(&key_a, cipher_suite);
        let key_a_2 = ratchet_key(&key_a_1, cipher_suite);

        let key_b = derive_ssrc_key(SSRC_B, base_key, cipher_suite);
        let key_b_1 = ratchet_key(&key_b, cipher_suite);
        let key_b_2 = ratchet_key(&key_b_1, cipher_suite);

        Self {
            cipher_suite,
            base_key: hex::encode(base_key),
            ssrc_a: format!("0x{SSRC_A:08x}"),
            ssrc_b: format!("0x{SSRC_B:08x}"),
            ssrc_key_a: hex::encode(key_a),
            ssrc_key_a_1: hex::encode(key_a_1),
            ssrc_key_a_2: hex::encode(key_a_2),
            ssrc_key_b: hex::encode(key_b),
            ssrc_key_b_1: hex::encode(key_b_1),
            ssrc_key_b_2: hex::encode(key_b_2),
        }
    }

    fn make_all() -> Vec<Self> {
        (0x0001..=0x0008).map(Self::new).collect()
    }
}

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Json,
}

fn main() {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Json => {
            let vecs = TestVector::make_all();
            println!("{}", serde_json::to_string_pretty(&vecs).unwrap());
        }
    }
}
