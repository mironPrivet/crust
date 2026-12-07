//! Record-layer AEAD, BLAKE3 key derivation, framing helpers, and padding —
//! a direct port of the shared pieces of Xray/mihomo `encryption/common.go`.

use std::time::Duration;

use aes::Aes256;
use ctr::cipher::KeyIvInit;

use crate::aead::AeadError;

/// AES-256 in CTR mode with a 128-bit big-endian counter — matches Go's
/// `cipher.NewCTR(aes.NewCipher(k), iv)`.
pub(crate) type Aes256Ctr = ctr::Ctr128BE<Aes256>;

pub(crate) use crate::vless::encryption_format::{
    parse_padding, Padding, MLKEM768_EK_LEN, X25519_LEN,
};
/// ML-KEM-768 ciphertext length.
pub(crate) const MLKEM768_CT_LEN: usize = 1088;
/// AEAD tag length (both AES-256-GCM and ChaCha20-Poly1305).
pub(crate) const TAG_LEN: usize = 16;

/// All-`0xFF` nonce used as an explicit, counter-independent nonce for the
/// handshake's fixed-position seals (`Seal(..., MaxNonce, ...)`).
const MAX_NONCE: [u8; 12] = [0xFF; 12];

/// BLAKE3 keyed derivation with an arbitrary-bytes context.
///
/// Go calls `blake3.DeriveKey(out, string(ctx), key)` where `ctx` is raw bytes
/// (an IV, a public key, a record, …) reinterpreted as a Go string. The
/// `blake3` crate types the context as `&str`, so the context hash comes from
/// the byte-context BLAKE3 shared with xrust ([`xcommon::blake3_ctx`]); the
/// material stage runs through the crate's hazmat API (and its SIMD backend).
/// Output is byte-for-byte Go-compatible.
fn derive_key(ctx: &[u8], key_material: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    let context_key = xcommon::blake3_ctx::context_key(ctx);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(key_material);
    *hasher.finalize().as_bytes()
}

/// BLAKE3-256 hash — Go's `blake3.Sum256`.
pub(crate) fn blake3_sum256(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// `NewCTR(key, iv)` — AES-256-CTR keyed by `DeriveKey("VLESS", key)`.
pub(crate) fn new_ctr(key: &[u8], iv: &[u8; 16]) -> Aes256Ctr {
    let k = blake3::derive_key("VLESS", key);
    Aes256Ctr::new((&k).into(), iv.into())
}

/// An AEAD instance with a per-instance auto-incrementing nonce counter,
/// mirroring Go's `encryption.AEAD`.
pub(crate) struct Aead {
    /// AES-256-GCM or ChaCha20-Poly1305, on BoringSSL (see `crate::aead`).
    cipher: crate::aead::Aead,
    nonce: [u8; 12],
}

impl Aead {
    /// `NewAEAD(ctx, key, useAES)` — derives a 32-byte key via BLAKE3 and
    /// selects AES-256-GCM or ChaCha20-Poly1305.
    pub(crate) fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = derive_key(ctx, key);
        let cipher = if use_aes {
            crate::aead::Aead::aes_256_gcm(&k)
        } else {
            crate::aead::Aead::chacha20_poly1305(&k)
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    /// Pre-increment the big-endian nonce counter (Go's `IncreaseNonce`).
    fn increment_nonce(&mut self) {
        for i in 0..12 {
            let idx = 11 - i;
            self.nonce[idx] = self.nonce[idx].wrapping_add(1);
            if self.nonce[idx] != 0 {
                break;
            }
        }
    }

    /// `true` when the counter sits at the maximum nonce — the record layer
    /// re-keys on the boundary (`bytes.Equal(Nonce, MaxNonce)`).
    pub(crate) fn is_exhausted(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.cipher
            .seal_append(nonce, ad, &mut out)
            .expect("AEAD seal is infallible for valid inputs");
        out
    }

    fn decrypt(&self, nonce: &[u8; 12], ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, AeadError> {
        let mut out = ct.to_vec();
        self.cipher.open_trailing(nonce, ad, &mut out)?;
        Ok(out)
    }

    /// Seal with the auto-incrementing counter and no associated data.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.encrypt(&nonce, plaintext, &[])
    }

    /// Seal with the auto-incrementing counter and associated data (record header).
    #[cfg(test)]
    pub(crate) fn seal_ad(&mut self, plaintext: &[u8], ad: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        self.seal_ad_append(plaintext, ad, &mut out);
        out
    }

    /// Seal with the auto-incrementing counter and append ciphertext plus tag
    /// to a caller-owned buffer. The record relay reuses that buffer across
    /// chunks, avoiding a plaintext → sealed → output copy for every record.
    pub(crate) fn seal_ad_append(&mut self, plaintext: &[u8], ad: &[u8], out: &mut Vec<u8>) {
        self.increment_nonce();
        let nonce = self.nonce;
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.resize(start + plaintext.len() + TAG_LEN, 0);
        let (data, tag) = out[start..].split_at_mut(plaintext.len());
        self.cipher
            .seal_detached(&nonce, ad, data, tag)
            .expect("AEAD seal is infallible for valid inputs");
    }

    /// Seal with the explicit all-`0xFF` nonce (counter untouched).
    ///
    /// Only the server seals at `MaxNonce` (the client reads it via
    /// [`Self::open_max`]), so this is exercised solely by the reference test
    /// server today.
    #[cfg(test)]
    pub(crate) fn seal_max(&self, plaintext: &[u8]) -> Vec<u8> {
        self.encrypt(&MAX_NONCE, plaintext, &[])
    }

    /// Open with the auto-incrementing counter and no associated data.
    pub(crate) fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.decrypt(&nonce, ct, &[])
    }

    /// Open with the auto-incrementing counter and associated data (record header).
    #[cfg(test)]
    pub(crate) fn open_ad(&mut self, ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.decrypt(&nonce, ct, ad)
    }

    /// Open an associated-data record in place, removing its trailing tag.
    /// This is the read-side counterpart to [`Self::seal_ad_append`].
    pub(crate) fn open_ad_in_place(
        &mut self,
        ct: &mut Vec<u8>,
        ad: &[u8],
    ) -> Result<(), AeadError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.cipher.open_trailing(&nonce, ad, ct)
    }

    /// Open with the explicit all-`0xFF` nonce (counter untouched).
    pub(crate) fn open_max(&self, ct: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.decrypt(&MAX_NONCE, ct, &[])
    }
}

// ─── Length / header framing (`common.go`) ────────────────────────────────────

pub(crate) use xcommon::vless_enc::{decode_length, encode_header, encode_length};

/// `DecodeHeader(h)` — returns the record body length (17..=16640) or an error
/// for an out-of-range / malformed header. Matches Go byte-for-byte.
pub(crate) fn decode_header(h: &[u8; 5]) -> Result<usize, std::io::Error> {
    xcommon::vless_enc::decode_header(h).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("vless-encryption: invalid record header: {h:?}"),
        )
    })
}

/// `CreatPadding` — samples concrete padding lengths and inter-fragment gaps.
///
/// The exact random values need not match the Go implementation: the padding
/// content is random and its length is signalled to the peer via an encrypted
/// length prefix, so any in-range sample interoperates.
pub(crate) fn create_padding(p: &Padding) -> (usize, Vec<usize>, Vec<Duration>) {
    xcommon::vless_enc::create_padding(p, &mut rand::random::<u64>)
}

/// `crypto.RandBetween(from, to)` — uniform in `[from, to)` after ordering the
/// bounds; `from` when they are equal or adjacent. Only the reference
/// server (tests) draws ticket lifetimes with it.
#[cfg(test)]
pub(crate) fn rand_between(from: i64, to: i64) -> i64 {
    xcommon::vless_enc::rand_between(from, to, &mut rand::random::<u64>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_increments_big_endian_and_wraps() {
        let mut a = Aead::new(b"ctx", b"key", true);
        assert_eq!(a.nonce, [0u8; 12]);
        a.increment_nonce();
        assert_eq!(a.nonce[11], 1);
        // Force a carry.
        a.nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF];
        a.increment_nonce();
        assert_eq!(a.nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        // Wrap from max to zero.
        a.nonce = MAX_NONCE;
        assert!(a.is_exhausted());
        a.increment_nonce();
        assert_eq!(a.nonce, [0u8; 12]);
    }

    /// The hand-rolled context hash must reproduce `blake3::derive_key`
    /// bit-for-bit — checkable on any valid UTF-8 context, across every
    /// chunk-boundary length and tree depth.
    #[test]
    fn byte_context_derive_matches_str_derive_key() {
        let mut rng_state = 0x9E3779B97F4A7C15u64;
        let mut next = || {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state
        };
        for len in [
            0usize, 1, 63, 64, 65, 127, 1023, 1024, 1025, 1087, 2047, 2048, 2049, 3000, 4096,
            7168,  // 7 chunks — popcount 3: exercises the final-fold re-push
            15360, // 15 chunks — popcount 4: three re-push iterations
            16645, // VLESS rekey ctx: 5-byte header + a max-size record
            8192,
        ] {
            // Valid UTF-8 by construction: ASCII bytes only.
            let ctx: String = (0..len)
                .map(|_| ((next() % 95) as u8 + 32) as char)
                .collect();
            let material: Vec<u8> = (0..64).map(|_| next() as u8).collect();
            assert_eq!(
                derive_key(ctx.as_bytes(), &material),
                blake3::derive_key(&ctx, &material),
                "context length {len}"
            );
        }
    }

    /// The whole point: contexts that are not UTF-8 (IVs, keys, ciphertext)
    /// must not error or panic — and two different binary contexts derive
    /// different keys.
    #[test]
    fn byte_context_derive_accepts_arbitrary_bytes() {
        let a = derive_key(&[0xFF; 32], b"key");
        let b = derive_key(&[0xFE; 32], b"key");
        assert_ne!(a, b);
        // ~16 KiB of invalid-UTF-8 bytes — exercises the multi-chunk tree.
        let big = vec![0x80u8; 16 * 1024 + 7];
        let _ = derive_key(&big, b"key");
    }

    #[test]
    fn aead_round_trip_both_ciphers() {
        for use_aes in [true, false] {
            let mut enc = Aead::new(b"iv", b"key", use_aes);
            let mut dec = Aead::new(b"iv", b"key", use_aes);
            let header = b"\x17\x03\x03\x00\x1b";
            let mut out = b"prefix".to_vec();
            enc.seal_ad_append(b"hello world", header, &mut out);
            let mut ct = out.split_off(b"prefix".len());
            dec.open_ad_in_place(&mut ct, header).unwrap();
            assert_eq!(ct, b"hello world");
        }
    }

    /// RustCrypto, keyed with the same BLAKE3-derived key, must open what
    /// `seal_ad`/`seal_max` emit and seal what `open_ad`/`open_max` accept —
    /// pins key selection, nonce counting and AD handling to the wire
    /// format, which the loopback tests (one implementation on both ends)
    /// cannot.
    #[test]
    fn records_interoperate_with_independent_aead() {
        use aes_gcm::aead::{Aead as _, KeyInit, Payload};
        use aes_gcm::Aes256Gcm;
        use chacha20poly1305::ChaCha20Poly1305;

        let (ctx, key, hdr) = (b"iv", b"key", b"\x17\x03\x03\x00\x1b");
        let k = derive_key(ctx, key);
        let counter = |n: u8| {
            let mut nonce = [0u8; 12];
            nonce[11] = n;
            nonce
        };
        for use_aes in [true, false] {
            let seal = |nonce: [u8; 12], msg: &[u8], aad: &[u8]| {
                let payload = Payload { msg, aad };
                if use_aes {
                    Aes256Gcm::new((&k).into()).encrypt((&nonce).into(), payload)
                } else {
                    ChaCha20Poly1305::new((&k).into()).encrypt((&nonce).into(), payload)
                }
                .unwrap()
            };
            let open = |nonce: [u8; 12], msg: &[u8], aad: &[u8]| {
                let payload = Payload { msg, aad };
                if use_aes {
                    Aes256Gcm::new((&k).into()).decrypt((&nonce).into(), payload)
                } else {
                    ChaCha20Poly1305::new((&k).into()).decrypt((&nonce).into(), payload)
                }
                .unwrap()
            };

            let mut ours = Aead::new(ctx, key, use_aes);
            let first = ours.seal_ad(b"first", hdr);
            let second = ours.seal(b"second");
            assert_eq!(open(counter(1), &first, hdr), b"first");
            assert_eq!(open(counter(2), &second, b""), b"second");
            assert_eq!(open(MAX_NONCE, &ours.seal_max(b"max"), b""), b"max");

            let mut peer = Aead::new(ctx, key, use_aes);
            let reply = seal(counter(1), b"reply", hdr);
            assert_eq!(peer.open_ad(&reply, hdr).unwrap(), b"reply");
            let next = seal(counter(2), b"next", b"");
            assert_eq!(peer.open(&next).unwrap(), b"next");
            let max = seal(MAX_NONCE, b"max", b"");
            assert_eq!(peer.open_max(&max).unwrap(), b"max");
        }
    }

    #[test]
    fn header_round_trip_and_bounds() {
        let h = encode_header(20);
        assert_eq!(decode_header(&h).unwrap(), 20);
        // Too short / too long / wrong prefix are rejected.
        assert!(decode_header(&encode_header(16)).is_err());
        assert!(decode_header(&[0, 3, 3, 0, 20]).is_err());
    }

    #[test]
    fn parse_padding_rejects_short_first() {
        assert!(parse_padding("10-20-30").is_err());
        assert!(parse_padding("100-111-1111.75-0-111").is_ok());
        assert!(parse_padding("").is_ok());
    }

    #[test]
    fn parse_padding_bounded_against_overflow() {
        // Two i64::MAX lens endpoints would wrap `max_len` back under the
        // cap without `checked_add` (issue #648).
        let huge = format!("100-{m}-{m}.1-0-0.1-{m}-{m}", m = i64::MAX);
        assert!(parse_padding(&huge).is_err());
        // A single over-cap lens value is caught by the existing bound.
        assert!(parse_padding("100-35-999999").is_err());
        // Gaps get their own bound — a giant ms value is a dial-hang.
        assert!(parse_padding("100-111-1111.75-0-99999999").is_err());
        assert!(parse_padding("100-111-1111.75-0-111").is_ok());
    }
}
