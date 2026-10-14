use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

static STREAM_INFO: &[u8] = b"SFrame 1.0 RTP Stream";
static RATCHET_INFO: &[u8] = b"SFrame 1.0 Ratchet";

/// Derive the per-SSRC key for a given SFrame cipher suite, as defined in Section 7 of
/// draft-ietf-avtcore-rtp-sframe.
///
/// This implements the RTP stream key derivation from the SFrame RTP payload format draft:
/// ```text
/// PRK      = HKDF-Extract(salt=SSRC_big_endian_4_bytes, ikm=base_key)
/// ssrc_key = HKDF-Expand(PRK, info="SFrame 1.0 RTP Stream", L=Nh)
/// ```
///
/// Hash function and output length (Nh) are determined by cipher suite:
/// - Suites 0x0001–0x0004: SHA-256, Nh = 32
/// - Suites 0x0005–0x0008: SHA-512, Nh = 64
///
/// # Panics
/// Panics if `cipher_suite` is not in the range 0x0001–0x0008.
pub fn derive_ssrc_key(ssrc: u32, base_key: &[u8], cipher_suite: u16) -> Vec<u8> {
    let ssrc_salt = ssrc.to_be_bytes();
    hkdf(Some(&ssrc_salt), base_key, STREAM_INFO, cipher_suite)
}

/// Ratchet a key forward one step for a given SFrame cipher suite, as defined in Section
/// 5.1 of RFC 9605 and applied to per-SSRC keys by Section 8 of
/// draft-ietf-avtcore-rtp-sframe.
///
/// ```text
/// key[i+1] = HKDF-Expand(
///              HKDF-Extract("", key[i]),
///              "SFrame 1.0 Ratchet", L=Nh)
/// ```
///
/// When ratcheting is combined with per-SSRC key derivation, the per-SSRC derivation is
/// performed once at the start of the session and the ratchet is then applied to the
/// resulting per-SSRC key, so that `ssrc_key[i+1] = ratchet_key(ssrc_key[i])`.
///
/// Hash function and output length (Nh) are determined by cipher suite, as for
/// [`derive_ssrc_key`].
///
/// # Panics
/// Panics if `cipher_suite` is not in the range 0x0001–0x0008.
pub fn ratchet_key(key: &[u8], cipher_suite: u16) -> Vec<u8> {
    hkdf(None, key, RATCHET_INFO, cipher_suite)
}

/// HKDF-Extract followed by HKDF-Expand, with the hash function and output length (Nh)
/// selected by cipher suite.
fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], cipher_suite: u16) -> Vec<u8> {
    match cipher_suite {
        0x0001..=0x0004 => {
            let (_, h) = Hkdf::<Sha256>::extract(salt, ikm);
            let mut key = vec![0u8; 32];
            h.expand(info, &mut key).expect("HKDF-Expand failed");
            key
        }
        0x0005..=0x0008 => {
            let (_, h) = Hkdf::<Sha512>::extract(salt, ikm);
            let mut key = vec![0u8; 64];
            h.expand(info, &mut key).expect("HKDF-Expand failed");
            key
        }
        _ => panic!("Unsupported SFrame cipher suite: 0x{:04x}", cipher_suite),
    }
}
