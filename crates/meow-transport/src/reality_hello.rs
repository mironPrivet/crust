//! Browser-shaped ClientHello encoding for the REALITY handshake (issue #708).
//!
//! REALITY's whole point is that the handshake a censor sees is the one a
//! browser would send to the cover site, so the ClientHello has to carry a
//! real browser's cipher list, extension set and order, GREASE and padding —
//! not a minimal one-suite hello.  The REALITY client encodes its own hello
//! (`reality_tls.rs`), so shaping is pure byte work: this module owns the
//! profile tables and the encoder, and knows nothing about the REALITY
//! `session_id` seal beyond leaving the 32-byte field zeroed for it.
//!
//! The profile tables are transcribed from uTLS `u_parrots.go`
//! (refraction-networking/utls, BSD-3-Clause; the metacubex fork mihomo
//! ships) and deliberately match the versions the BoringSSL backend parrots
//! for plain TLS (`tls/boring_backend.rs`): `chrome` is Chrome 120,
//! `firefox` Firefox 120, `safari` Safari 16.0, `ios` iOS 14, `edge`
//! Edge 85.  None of those browsers offered a hybrid post-quantum share;
//! with `support-x25519mlkem768` every profile gets an X25519MLKEM768 share
//! ahead of X25519 anyway (current Xray REALITY servers require it) — a
//! deliberate deviation from the pre-PQ firefox/safari/ios parrots.

use crate::{Result, TransportError};

/// Marks a slot the encoder fills with a per-hello GREASE value
/// (RFC 8701); which value depends on the list the slot sits in.
const GREASE: u16 = 0x0a0a;

/// Shared with `reality_tls`'s ServerHello parse.
pub(crate) const GROUP_X25519: u16 = 0x001d;
const GROUP_P256: u16 = 0x0017;
/// Hybrid post-quantum group (draft-ietf-tls-ecdhe-mlkem); share =
/// ML-KEM-768 encapsulation key (1184) || X25519 public key (32).
pub(crate) const GROUP_X25519_MLKEM768: u16 = 0x11ec;

const EXT_PADDING: u16 = 21;
/// `key_share` extension id; shared with `reality_tls`'s ServerHello parse.
pub(crate) const EXT_KEY_SHARE: u16 = 51;

/// HPKE AEAD ids offered by a GREASE `encrypted_client_hello`.
const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
const HPKE_AEAD_CHACHA20_POLY1305: u16 = 0x0003;

/// Rough size the hybrid offer adds to a ClientHello — key_share entry
/// (group 2 + len 2 + ML-KEM-768 ek 1184 + X25519 32) + a
/// `supported_groups` slot(2) + 4 slack bytes: the key_share extension
/// is already in the hello, so no new extension header goes on the
/// wire.  Used only to pre-size buffers; the encoders below stay exact.
const HYBRID_HELLO_OVERHEAD: usize = (2 + 2 + 1184 + 32) + 2 + 4;

/// One ClientHello extension, in the shape the profile tables need.
#[derive(Clone, Copy)]
enum Ext {
    /// GREASE extension: the first is empty, the second carries one zero
    /// byte and a different GREASE id (BoringSSL's rule).
    Grease,
    ServerName,
    ExtendedMasterSecret,
    RenegotiationInfo,
    SupportedGroups(&'static [u16]),
    PointFormats,
    SessionTicket,
    Alpn,
    StatusRequest,
    SignatureAlgorithms(&'static [u16]),
    Sct,
    /// `key_share`: an optional GREASE entry, X25519MLKEM768 when offered,
    /// X25519, then optionally a decoy P-256 entry (Firefox sends both).
    KeyShare {
        grease: bool,
        p256: bool,
    },
    PskModes,
    SupportedVersions(&'static [u16]),
    /// `compress_certificate` advertising one algorithm.
    CompressCertificate(u16),
    /// Chrome's legacy ALPS (`application_settings`, 17513 / 0x4469) for `h2`.
    ApplicationSettings,
    /// ALPS with the codepoint Chrome ≥ 133 uses (0x44cd).
    ApplicationSettingsNew,
    /// `compress_certificate` advertising several algorithms in order.
    CompressCertificates(&'static [u16]),
    /// GREASE `encrypted_client_hello`: one AEAD and one payload length
    /// are picked per hello from the candidates.
    GreaseEch {
        aeads: &'static [u16],
        payload_lens: &'static [u16],
    },
    DelegatedCredentials(&'static [u16]),
    RecordSizeLimit(u16),
    /// BoringSSL-style padding to 512 bytes; emitted only when the
    /// unpadded hello lands in the 256..512 range.
    Padding,
}

impl Ext {
    /// GREASE and padding keep their position under Chrome's shuffle.
    fn is_pinned(self) -> bool {
        matches!(self, Self::Grease | Self::Padding)
    }
}

struct Spec {
    cipher_suites: &'static [u16],
    extensions: &'static [Ext],
    /// Randomise extension order per hello (Chrome ≥ 106).
    shuffle: bool,
}

/// Chrome's TLS 1.3 + TLS 1.2 suites.
const CHROME_CIPHERS: &[u16] = &[
    GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];

const APPLE_GROUPS: &[u16] = &[GREASE, GROUP_X25519, GROUP_P256, 0x0018, 0x0019];

/// Chrome / Edge signature algorithms with ML-DSA entries.
const EDGE_SIGALGS: &[u16] = &[
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const CHROME_SIGALGS: &[u16] = &[
    GREASE, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const CHROMIUM_GROUPS: &[u16] = &[GREASE, GROUP_X25519, GROUP_P256, 0x0018];

macro_rules! chromium_spec {
    ($sigalgs:expr, $ech_lens:expr) => {
        Spec {
            cipher_suites: CHROME_CIPHERS,
            extensions: &[
                Ext::Grease,
                Ext::ServerName,
                Ext::ExtendedMasterSecret,
                Ext::RenegotiationInfo,
                Ext::SupportedGroups(CHROMIUM_GROUPS),
                Ext::PointFormats,
                Ext::SessionTicket,
                Ext::Alpn,
                Ext::StatusRequest,
                Ext::SignatureAlgorithms($sigalgs),
                Ext::Sct,
                Ext::KeyShare {
                    grease: true,
                    p256: false,
                },
                Ext::PskModes,
                Ext::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
                Ext::CompressCertificate(2), // brotli
                Ext::ApplicationSettingsNew,
                Ext::GreaseEch {
                    aeads: &[HPKE_AEAD_AES_128_GCM],
                    payload_lens: $ech_lens,
                },
                Ext::Grease,
                Ext::Padding,
            ],
            shuffle: true,
        }
    };
}

/// Live Chrome 156 (GREASE sig_alg, ML-DSA, ALPS 0x44cd, GREASE ECH 176 B, permuted extensions).
const CHROME: Spec = chromium_spec!(CHROME_SIGALGS, &[176]);
/// Live Chromium/Edge 156 (as Chrome, no GREASE sig_alg).
const EDGE: Spec = chromium_spec!(EDGE_SIGALGS, &[176]);

const FIREFOX_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];

/// Live Firefox 161 (15 suites, session_ticket, 3 key shares, delegated credentials,
/// record size limit, GREASE ECH 240 B).
const FIREFOX: Spec = Spec {
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(&[GROUP_X25519, GROUP_P256, 0x0018, 0x0019]),
        Ext::PointFormats,
        Ext::SessionTicket,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::DelegatedCredentials(&[0x0403, 0x0503, 0x0603, 0x0203]),
        Ext::Sct,
        Ext::KeyShare {
            grease: false,
            p256: true,
        },
        Ext::SupportedVersions(&[0x0304, 0x0303]),
        Ext::SignatureAlgorithms(FIREFOX_SIGALGS),
        Ext::PskModes,
        Ext::RecordSizeLimit(0x4001),
        Ext::CompressCertificates(&[1, 2, 3]), // zlib, brotli, zstd
        Ext::GreaseEch {
            aeads: &[HPKE_AEAD_AES_128_GCM, HPKE_AEAD_CHACHA20_POLY1305],
            payload_lens: &[240],
        },
    ],
    shuffle: false,
};

/// Live iOS 18.7 / Safari 27.2 (Apple suite order, zlib).
const SAFARI: Spec = Spec {
    cipher_suites: &[
        GREASE, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Ext::Grease,
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(APPLE_GROUPS),
        Ext::PointFormats,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::SignatureAlgorithms(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        Ext::Sct,
        Ext::KeyShare {
            grease: true,
            p256: false,
        },
        Ext::PskModes,
        Ext::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Ext::CompressCertificate(1), // zlib
        Ext::Grease,
        Ext::Padding,
    ],
    shuffle: false,
};

/// Classic pre-PQ Chrome / Edge signature algorithms (no ML-DSA).
const CLASSIC_CHROME_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

/// Classic Apple signature algorithms (duplicated `0x0805` matches uTLS).
const CLASSIC_APPLE_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];

const CLASSIC_APPLE_VERSIONS: &[u16] = &[GREASE, 0x0304, 0x0303, 0x0302, 0x0301];

/// Xray uTLS `HelloChrome_Auto` / Chrome 133 (ML-KEM, ML-DSA, ALPS 0x44cd, ECH 144..240 B).
const XRAY_CHROME: Spec = chromium_spec!(EDGE_SIGALGS, &[144, 176, 208, 240]);

/// Xray uTLS `HelloFirefox_148` (ML-KEM, 9 suites, no session_ticket, ECH 239 B).
const XRAY_FIREFOX: Spec = Spec {
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030,
    ],
    extensions: &[
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(&[GROUP_X25519, GROUP_P256, 0x0018, 0x0019, 0x0100, 0x0101]),
        Ext::PointFormats,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::DelegatedCredentials(&[0x0403, 0x0503, 0x0603, 0x0203]),
        Ext::Sct,
        Ext::KeyShare {
            grease: false,
            p256: true,
        },
        Ext::SupportedVersions(&[0x0304, 0x0303]),
        Ext::SignatureAlgorithms(FIREFOX_SIGALGS),
        Ext::PskModes,
        Ext::RecordSizeLimit(0x4001),
        Ext::CompressCertificates(&[1, 2, 3]),
        Ext::GreaseEch {
            aeads: &[HPKE_AEAD_AES_128_GCM, HPKE_AEAD_CHACHA20_POLY1305],
            payload_lens: &[239],
        },
    ],
    shuffle: false,
};

/// Legacy Xray uTLS `HelloChrome_120` (no ML-KEM, legacy ALPS 0x4469, shuffled).
const CHROME_120: Spec = Spec {
    cipher_suites: CHROME_CIPHERS,
    extensions: &[
        Ext::Grease,
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(CHROMIUM_GROUPS),
        Ext::PointFormats,
        Ext::SessionTicket,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::SignatureAlgorithms(CLASSIC_CHROME_SIGALGS),
        Ext::Sct,
        Ext::KeyShare {
            grease: true,
            p256: false,
        },
        Ext::PskModes,
        Ext::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Ext::CompressCertificate(2), // brotli
        Ext::ApplicationSettings,
        Ext::GreaseEch {
            aeads: &[HPKE_AEAD_AES_128_GCM],
            payload_lens: &[144, 176, 208, 240],
        },
        Ext::Grease,
        Ext::Padding,
    ],
    shuffle: true,
};

/// Legacy Xray uTLS `HelloFirefox_120` (no ML-KEM, 17 suites, ECH 239 B).
const FIREFOX_120: Spec = Spec {
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(&[GROUP_X25519, GROUP_P256, 0x0018, 0x0019, 0x0100, 0x0101]),
        Ext::PointFormats,
        Ext::SessionTicket,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::DelegatedCredentials(&[0x0403, 0x0503, 0x0603, 0x0203]),
        Ext::KeyShare {
            grease: false,
            p256: true,
        },
        Ext::SupportedVersions(&[0x0304, 0x0303]),
        Ext::SignatureAlgorithms(FIREFOX_SIGALGS),
        Ext::PskModes,
        Ext::RecordSizeLimit(0x4001),
        Ext::GreaseEch {
            aeads: &[HPKE_AEAD_AES_128_GCM, HPKE_AEAD_CHACHA20_POLY1305],
            payload_lens: &[239],
        },
    ],
    shuffle: false,
};

/// Legacy Xray uTLS `HelloSafari_16_0` (no ML-KEM, zlib).
const SAFARI_16: Spec = Spec {
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Ext::Grease,
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(APPLE_GROUPS),
        Ext::PointFormats,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::SignatureAlgorithms(CLASSIC_APPLE_SIGALGS),
        Ext::Sct,
        Ext::KeyShare {
            grease: true,
            p256: false,
        },
        Ext::PskModes,
        Ext::SupportedVersions(CLASSIC_APPLE_VERSIONS),
        Ext::CompressCertificate(1), // zlib
        Ext::Grease,
        Ext::Padding,
    ],
    shuffle: false,
};

/// Legacy Xray uTLS `HelloIOS_14` (no ML-KEM, no compress_certificate).
const IOS_14: Spec = Spec {
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
        0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c,
        0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Ext::Grease,
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(APPLE_GROUPS),
        Ext::PointFormats,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::SignatureAlgorithms(CLASSIC_APPLE_SIGALGS),
        Ext::Sct,
        Ext::KeyShare {
            grease: true,
            p256: false,
        },
        Ext::PskModes,
        Ext::SupportedVersions(CLASSIC_APPLE_VERSIONS),
        Ext::Grease,
        Ext::Padding,
    ],
    shuffle: false,
};

/// Legacy Xray uTLS `HelloEdge_85` / `HelloEdge_106` / `Hello360_11_0` / `HelloQQ_11_1`
/// (no ML-KEM, no shuffle, no ALPS / ECH GREASE).
const EDGE_85: Spec = Spec {
    cipher_suites: CHROME_CIPHERS,
    extensions: &[
        Ext::Grease,
        Ext::ServerName,
        Ext::ExtendedMasterSecret,
        Ext::RenegotiationInfo,
        Ext::SupportedGroups(CHROMIUM_GROUPS),
        Ext::PointFormats,
        Ext::SessionTicket,
        Ext::Alpn,
        Ext::StatusRequest,
        Ext::SignatureAlgorithms(CLASSIC_CHROME_SIGALGS),
        Ext::Sct,
        Ext::KeyShare {
            grease: true,
            p256: false,
        },
        Ext::PskModes,
        Ext::SupportedVersions(&[GREASE, 0x0304, 0x0303, 0x0302, 0x0301]),
        Ext::CompressCertificate(2), // brotli
        Ext::Grease,
        Ext::Padding,
    ],
    shuffle: false,
};

/// The browser a REALITY / native TLS ClientHello imitates.
///
/// Default/generic names (`chrome`, `firefox`, `safari`, `ios`, `edge`,
/// `random`, `""`) always resolve to the latest browser profiles
/// (`Chrome`, `Firefox`, `Safari`, `Edge`). Older Xray/uTLS fingerprints
/// (including pre-ML-KEM profiles) are only selected when explicitly named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloProfile {
    Chrome,
    Firefox,
    Safari,
    Edge,
    XrayChrome,
    XrayFirefox,
    Chrome120,
    Firefox120,
    Safari16,
    Ios14,
    Edge85,
}

impl HelloProfile {
    /// Whether this profile offers a post-quantum `X25519MLKEM768` key share.
    /// Legacy pre-PQ Xray profiles return `false` and use classical X25519 only.
    pub(crate) const fn offers_mlkem(self) -> bool {
        matches!(
            self,
            Self::Chrome
                | Self::Firefox
                | Self::Safari
                | Self::Edge
                | Self::XrayChrome
                | Self::XrayFirefox
        )
    }

    /// Whether `fingerprint` is a known profile name for native `WebTlsLayer`.
    pub(crate) fn is_known_name(fingerprint: &str) -> bool {
        let lower = fingerprint.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "chrome"
                | "android"
                | "xrust"
                | "firefox"
                | "safari"
                | "ios"
                | "edge"
                | "random"
                | "randomized"
                | "randomizednoalpn"
                | "xray_chrome"
                | "chrome133"
                | "hellochrome_133"
                | "chrome_133"
                | "chrome131"
                | "hellochrome_131"
                | "chrome155"
                | "hellochrome_155"
                | "xray_firefox"
                | "firefox148"
                | "hellofirefox_148"
                | "firefox_148"
                | "chrome120"
                | "hellochrome_120"
                | "chrome_120"
                | "firefox120"
                | "hellofirefox_120"
                | "firefox_120"
                | "safari16"
                | "hellosafari_16_0"
                | "safari_16_0"
                | "safari16_0"
                | "xray_safari"
                | "hellosafari_26_3"
                | "ios14"
                | "helloios_14"
                | "ios_14"
                | "ios13"
                | "helloios_13"
                | "xray_ios"
                | "edge85"
                | "helloedge_85"
                | "edge_85"
                | "edge106"
                | "helloedge_106"
                | "edge_106"
                | "xray_edge"
                | "360"
                | "360_11"
                | "hello360_11_0"
                | "xray_360"
                | "qq"
                | "qq11"
                | "helloqq_11_1"
                | "xray_qq"
        )
    }

    /// Resolve a `client-fingerprint` value.
    pub(crate) fn resolve(fingerprint: Option<&str>) -> Self {
        let Some(raw) = fingerprint else {
            return Self::Chrome;
        };
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "" | "chrome" | "android" | "xrust" => Self::Chrome,
            "firefox" => Self::Firefox,
            "safari" | "ios" | "hellosafari_26_3" => Self::Safari,
            "edge" => Self::Edge,
            "random" | "randomized" | "randomizednoalpn" => match rand::random::<u8>() % 4 {
                0 => Self::Chrome,
                1 => Self::Firefox,
                2 => Self::Safari,
                _ => Self::Edge,
            },
            "xray_chrome" | "chrome133" | "hellochrome_133" | "chrome_133" | "chrome131"
            | "hellochrome_131" | "chrome155" | "hellochrome_155" => Self::XrayChrome,
            "xray_firefox" | "firefox148" | "hellofirefox_148" | "firefox_148" => {
                Self::XrayFirefox
            }
            "chrome120" | "hellochrome_120" | "chrome_120" => Self::Chrome120,
            "firefox120" | "hellofirefox_120" | "firefox_120" => Self::Firefox120,
            "safari16" | "hellosafari_16_0" | "safari_16_0" | "safari16_0" | "xray_safari" => {
                Self::Safari16
            }
            "ios14" | "helloios_14" | "ios_14" | "ios13" | "helloios_13" | "xray_ios" => {
                Self::Ios14
            }
            "edge85" | "helloedge_85" | "edge_85" | "edge106" | "helloedge_106" | "edge_106"
            | "xray_edge" | "360" | "360_11" | "hello360_11_0" | "xray_360" | "qq" | "qq11"
            | "helloqq_11_1" | "xray_qq" => Self::Edge85,
            other => {
                tracing::warn!(
                    "client-fingerprint=\"{other}\" has no TLS 1.3 profile for Reality TLS; \
                     using \"chrome\""
                );
                Self::Chrome
            }
        }
    }

    fn spec(self) -> &'static Spec {
        match self {
            Self::Chrome => &CHROME,
            Self::Firefox => &FIREFOX,
            Self::Safari => &SAFARI,
            Self::Edge => &EDGE,
            Self::XrayChrome => &XRAY_CHROME,
            Self::XrayFirefox => &XRAY_FIREFOX,
            Self::Chrome120 => &CHROME_120,
            Self::Firefox120 => &FIREFOX_120,
            Self::Safari16 => &SAFARI_16,
            Self::Ios14 => &IOS_14,
            Self::Edge85 => &EDGE_85,
        }
    }
}

/// Per-hello GREASE values, one per list kind (BoringSSL's
/// `ssl_grease_index_t`).
struct GreaseValues {
    cipher: u16,
    group: u16,
    extension1: u16,
    extension2: u16,
    version: u16,
    sigalg: u16,
}

impl GreaseValues {
    fn random() -> Self {
        let seed: [u8; 6] = rand::random();
        let value = |b: u8| u16::from((b & 0xf0) | 0x0a) * 0x0101;
        let extension1 = value(seed[2]);
        let mut extension2 = value(seed[3]);
        if extension2 == extension1 {
            extension2 ^= 0x1010;
        }
        Self {
            cipher: value(seed[0]),
            group: value(seed[1]),
            extension1,
            extension2,
            version: value(seed[4]),
            sigalg: value(seed[5]),
        }
    }
}

fn put_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Append `values` as a `u16`-length-prefixed list, swapping the GREASE
/// placeholder for `grease`. `values` are the profiles' static tables (a
/// few entries each), so the `* 2` length always fits a u16.
fn put_u16_list(values: &[u16], grease: u16, out: &mut Vec<u8>) {
    put_u16((values.len() * 2) as u16, out);
    for &value in values {
        put_u16(if value == GREASE { grease } else { value }, out);
    }
}

fn server_name_data(server_name: &str) -> Result<Vec<u8>> {
    // name_type(1) + length(2) + name, inside a u16 list.
    if server_name.len() > usize::from(u16::MAX) - 3 {
        return Err(TransportError::Config("SNI is too long".into()));
    }
    let mut out = Vec::with_capacity(5 + server_name.len());
    put_u16((server_name.len() + 3) as u16, &mut out);
    out.push(0);
    put_u16(server_name.len() as u16, &mut out);
    out.extend_from_slice(server_name.as_bytes());
    Ok(out)
}

fn alpn_data<S: AsRef<str>>(protocols: &[S]) -> Result<Vec<u8>> {
    let mut list = Vec::new();
    for protocol in protocols {
        let bytes = protocol.as_ref().as_bytes();
        let len = u8::try_from(bytes.len()).map_err(|_| {
            TransportError::Config(format!(
                "ALPN protocol id '{}' is too long",
                protocol.as_ref()
            ))
        })?;
        list.push(len);
        list.extend_from_slice(bytes);
    }
    let list_len = u16::try_from(list.len())
        .map_err(|_| TransportError::Config("ALPN protocol list is too long".into()))?;
    let mut out = Vec::with_capacity(2 + list.len());
    put_u16(list_len, &mut out);
    out.extend_from_slice(&list);
    Ok(out)
}

/// A fresh P-256 public key (uncompressed point) for the decoy share
/// Firefox sends next to X25519.  The private half is dropped: a REALITY
/// server authenticates on the X25519 share, and a peer that picks P-256
/// anyway is rejected by `parse_server_hello`.
fn p256_decoy_share() -> Result<Vec<u8>> {
    use boring::{
        bn::BigNumContext,
        ec::{EcGroup, EcKey, PointConversionForm},
        nid::Nid,
    };
    let err = |e: boring::error::ErrorStack| {
        TransportError::Tls(format!("Reality TLS: P-256 key share: {e}"))
    };
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(err)?;
    let key = EcKey::generate(&group).map_err(err)?;
    let mut ctx = BigNumContext::new().map_err(err)?;
    key.public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(err)
}

fn grease_ech_data(aeads: &[u16], payload_lens: &[u16]) -> Vec<u8> {
    let aead = aeads[rand::random_range(0..aeads.len())];
    let payload_len = usize::from(payload_lens[rand::random_range(0..payload_lens.len())]);
    let mut out = Vec::with_capacity(10 + 32 + payload_len);
    out.push(0); // ECHClientHelloType: outer
    put_u16(0x0001, &mut out); // HKDF-SHA256
    put_u16(aead, &mut out);
    out.push(rand::random()); // config_id
    put_u16(32, &mut out); // X25519 encapsulated key
    out.extend_from_slice(&rand::random::<[u8; 32]>());
    put_u16(payload_len as u16, &mut out);
    let start = out.len();
    out.resize(start + payload_len, 0);
    rand::fill(&mut out[start..]);
    out
}

/// Everything a hello carries that is not part of the browser profile.
pub(crate) struct HelloParams<'a> {
    pub(crate) server_name: &'a str,
    /// ALPN protocols from the proxy config; empty means the profile's
    /// own `h2`, `http/1.1` (uTLS behaviour).
    pub(crate) alpn: &'a [String],
    pub(crate) random: &'a [u8; 32],
    pub(crate) x25519_public: &'a [u8; 32],
    /// ML-KEM-768 encapsulation key and the hybrid's own X25519 public key:
    /// when set, X25519MLKEM768 is the first real group in
    /// `supported_groups` (right after the leading GREASE, if any) and
    /// the first real `key_share`, ahead of X25519 — as current Chrome
    /// does, and as current Xray REALITY servers require.
    pub(crate) x25519_mlkem768: Option<(&'a [u8], &'a [u8; 32])>,
}

/// Encode a framed ClientHello handshake message shaped like `profile`.
///
/// The 32-byte `session_id` at `hello[39..71]` is left zeroed for the
/// REALITY seal, which authenticates exactly these bytes as AAD — so the
/// caller must not change anything else afterwards.
pub(crate) fn build_client_hello(
    profile: HelloProfile,
    params: &HelloParams<'_>,
) -> Result<Vec<u8>> {
    let spec = profile.spec();
    let grease = GreaseValues::random();

    // The hybrid share adds ~1.2 KiB of key material; sizing the buffers
    // for it up front avoids a chain of doublings when it is appended.
    let hybrid_overhead = if params.x25519_mlkem768.is_some() {
        HYBRID_HELLO_OVERHEAD
    } else {
        0
    };

    let mut order: Vec<Ext> = spec.extensions.to_vec();
    if spec.shuffle {
        shuffle_unpinned(&mut order);
    }

    let mut body = Vec::with_capacity(1024 + hybrid_overhead);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(params.random);
    body.push(32);
    body.extend_from_slice(&[0u8; 32]);
    put_u16_list(spec.cipher_suites, grease.cipher, &mut body);
    body.extend_from_slice(&[1, 0]); // compression: null only

    let mut exts = Vec::with_capacity(768 + hybrid_overhead);
    let mut grease_seen = false;
    for ext in order {
        let (typ, data): (u16, Vec<u8>) = match ext {
            Ext::Grease => {
                let first = !grease_seen;
                grease_seen = true;
                if first {
                    (grease.extension1, Vec::new())
                } else {
                    (grease.extension2, vec![0])
                }
            }
            Ext::ServerName => (0, server_name_data(params.server_name)?),
            Ext::ExtendedMasterSecret => (23, Vec::new()),
            Ext::RenegotiationInfo => (0xff01, vec![0]),
            Ext::SupportedGroups(groups) => {
                let mut data = Vec::with_capacity(4 + (groups.len() + 1) * 2);
                if params.x25519_mlkem768.is_some() {
                    // Hybrid right after the leading GREASE (if any),
                    // emitted in place — no intermediate group list.
                    let list_len = u16::try_from((groups.len() + 1) * 2).map_err(|_| {
                        TransportError::Config("supported_groups list is too long".into())
                    })?;
                    put_u16(list_len, &mut data);
                    let lead = usize::from(groups.first() == Some(&GREASE));
                    let mut put = |group: u16| {
                        put_u16(
                            if group == GREASE { grease.group } else { group },
                            &mut data,
                        );
                    };
                    for &group in &groups[..lead] {
                        put(group);
                    }
                    put(GROUP_X25519_MLKEM768);
                    for &group in &groups[lead..] {
                        put(group);
                    }
                } else {
                    put_u16_list(groups, grease.group, &mut data);
                }
                (10, data)
            }
            Ext::PointFormats => (11, vec![1, 0]),
            Ext::SessionTicket => (35, Vec::new()),
            Ext::Alpn => {
                let data = if params.alpn.is_empty() {
                    alpn_data(&["h2", "http/1.1"])?
                } else {
                    alpn_data(params.alpn)?
                };
                (16, data)
            }
            Ext::StatusRequest => (5, vec![1, 0, 0, 0, 0]),
            Ext::SignatureAlgorithms(algs) => {
                let mut data = Vec::with_capacity(2 + algs.len() * 2);
                put_u16_list(algs, grease.sigalg, &mut data);
                (13, data)
            }
            Ext::Sct => (18, Vec::new()),
            Ext::KeyShare {
                grease: with_grease,
                p256,
            } => {
                let mut shares = Vec::with_capacity(128 + hybrid_overhead);
                if with_grease {
                    put_u16(grease.group, &mut shares);
                    put_u16(1, &mut shares);
                    shares.push(0);
                }
                if let Some((mlkem, x25519)) = params.x25519_mlkem768 {
                    let share_len = u16::try_from(mlkem.len() + 32).map_err(|_| {
                        TransportError::Config("X25519MLKEM768 key share is too long".into())
                    })?;
                    put_u16(GROUP_X25519_MLKEM768, &mut shares);
                    put_u16(share_len, &mut shares);
                    shares.extend_from_slice(mlkem);
                    shares.extend_from_slice(x25519);
                }
                put_u16(GROUP_X25519, &mut shares);
                put_u16(32, &mut shares);
                shares.extend_from_slice(params.x25519_public);
                if p256 {
                    let point = p256_decoy_share()?;
                    put_u16(GROUP_P256, &mut shares);
                    let point_len = u16::try_from(point.len()).map_err(|_| {
                        TransportError::Config("P-256 key share is too long".into())
                    })?;
                    put_u16(point_len, &mut shares);
                    shares.extend_from_slice(&point);
                }
                let shares_len = u16::try_from(shares.len()).map_err(|_| {
                    TransportError::Config("ClientHello key_share list is too long".into())
                })?;
                let mut data = Vec::with_capacity(2 + shares.len());
                put_u16(shares_len, &mut data);
                data.extend_from_slice(&shares);
                (EXT_KEY_SHARE, data)
            }
            Ext::PskModes => (45, vec![1, 1]),
            Ext::SupportedVersions(versions) => {
                let mut data = Vec::with_capacity(1 + versions.len() * 2);
                data.push((versions.len() * 2) as u8);
                for &version in versions {
                    put_u16(
                        if version == GREASE {
                            grease.version
                        } else {
                            version
                        },
                        &mut data,
                    );
                }
                (43, data)
            }
            Ext::CompressCertificate(alg) => {
                let alg = alg.to_be_bytes();
                (27, vec![2, alg[0], alg[1]])
            }
            Ext::ApplicationSettings => (17513, vec![0, 3, 2, b'h', b'2']),
            Ext::ApplicationSettingsNew => (0x44cd, vec![0, 3, 2, b'h', b'2']),
            Ext::CompressCertificates(algs) => {
                let mut data = vec![(algs.len() * 2) as u8];
                for alg in algs.iter() {
                    data.extend_from_slice(&alg.to_be_bytes());
                }
                (27, data)
            }
            Ext::GreaseEch {
                aeads,
                payload_lens,
            } => (0xfe0d, grease_ech_data(aeads, payload_lens)),
            Ext::DelegatedCredentials(algs) => {
                let mut data = Vec::with_capacity(2 + algs.len() * 2);
                put_u16_list(algs, GREASE, &mut data);
                (34, data)
            }
            Ext::RecordSizeLimit(limit) => (28, limit.to_be_bytes().to_vec()),
            Ext::Padding => {
                // BoringSSL pads the whole handshake message (4-byte header
                // included) up to 512 bytes when it would otherwise land in
                // 256..512; `+ 2` is the extensions-block length prefix.
                let unpadded = 4 + body.len() + 2 + exts.len();
                if !(0x100..0x200).contains(&unpadded) {
                    continue;
                }
                let padding = (0x200 - unpadded).saturating_sub(4).max(1);
                (EXT_PADDING, vec![0; padding])
            }
        };
        put_u16(typ, &mut exts);
        let data_len = u16::try_from(data.len()).map_err(|_| {
            TransportError::Config(format!("ClientHello extension {typ} is too long"))
        })?;
        put_u16(data_len, &mut exts);
        exts.extend_from_slice(&data);
    }

    let exts_len = u16::try_from(exts.len())
        .map_err(|_| TransportError::Config("ClientHello extensions are too long".into()))?;
    put_u16(exts_len, &mut body);
    body.extend_from_slice(&exts);

    let mut hello = Vec::with_capacity(4 + body.len());
    hello.push(1); // HandshakeType: client_hello
    hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hello.extend_from_slice(&body);
    Ok(hello)
}

/// Fisher–Yates over the extensions that are not position-pinned.
fn shuffle_unpinned(exts: &mut [Ext]) {
    let movable: Vec<usize> = (0..exts.len()).filter(|&i| !exts[i].is_pinned()).collect();
    for i in (1..movable.len()).rev() {
        let j = rand::random_range(0..=i);
        exts.swap(movable[i], movable[j]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Parsed {
        cipher_suites: Vec<u16>,
        /// `(type, data)` in wire order.
        extensions: Vec<(u16, Vec<u8>)>,
    }

    fn u16_at(buf: &[u8], pos: usize) -> u16 {
        u16::from_be_bytes([buf[pos], buf[pos + 1]])
    }

    /// Strict parse: every length prefix must account for the whole
    /// message, so an encoder slip surfaces here rather than at a server.
    fn parse(hello: &[u8]) -> Parsed {
        assert_eq!(hello[0], 1);
        let body_len = usize::from(hello[1]) << 16 | usize::from(u16_at(hello, 2));
        assert_eq!(hello.len(), 4 + body_len);
        assert_eq!(&hello[4..6], &[0x03, 0x03]);
        assert_eq!(hello[38], 32);
        assert_eq!(
            &hello[39..71],
            &[0u8; 32],
            "session_id is left for the seal"
        );
        let mut pos = 71;
        let cs_len = usize::from(u16_at(hello, pos));
        pos += 2;
        let cipher_suites = hello[pos..pos + cs_len]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        pos += cs_len;
        assert_eq!(&hello[pos..pos + 2], &[1, 0]);
        pos += 2;
        let exts_len = usize::from(u16_at(hello, pos));
        pos += 2;
        assert_eq!(pos + exts_len, hello.len());
        let mut extensions = Vec::new();
        while pos < hello.len() {
            let typ = u16_at(hello, pos);
            let len = usize::from(u16_at(hello, pos + 2));
            extensions.push((typ, hello[pos + 4..pos + 4 + len].to_vec()));
            pos += 4 + len;
        }
        assert_eq!(pos, hello.len());
        Parsed {
            cipher_suites,
            extensions,
        }
    }

    fn is_grease(value: u16) -> bool {
        value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
    }

    fn build(profile: HelloProfile, alpn: &[String]) -> Vec<u8> {
        build_client_hello(
            profile,
            &HelloParams {
                server_name: "example.com",
                alpn,
                random: &[7u8; 32],
                x25519_public: &[3u8; 32],
                x25519_mlkem768: None,
            },
        )
        .expect("client hello")
    }

    /// Chrome's extensions without the trailing padding, which BoringSSL
    /// appends only when a short ECH GREASE payload leaves the hello
    /// under 512 bytes.
    fn chrome_unpadded(parsed: &Parsed) -> &[(u16, Vec<u8>)] {
        match parsed.extensions.split_last() {
            Some(((EXT_PADDING, _), rest)) => rest,
            _ => &parsed.extensions,
        }
    }

    fn ext_ids(parsed: &Parsed) -> Vec<u16> {
        parsed
            .extensions
            .iter()
            .map(|(typ, _)| if is_grease(*typ) { GREASE } else { *typ })
            .collect()
    }

    fn ext(parsed: &Parsed, typ: u16) -> &[u8] {
        &parsed
            .extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .unwrap_or_else(|| panic!("extension {typ} missing"))
            .1
    }

    /// JA3-style extension order for the profiles that do not shuffle —
    /// the wire order must be the uTLS table's order.
    #[test]
    fn fixed_profiles_emit_reference_extension_order() {
        let cases: [(HelloProfile, &[u16]); 2] = [
            (
                HelloProfile::Firefox,
                &[
                    0,
                    23,
                    0xff01,
                    10,
                    11,
                    35,
                    16,
                    5,
                    34,
                    18,
                    EXT_KEY_SHARE,
                    43,
                    13,
                    45,
                    28,
                    27,
                    0xfe0d,
                ],
            ),
            (
                HelloProfile::Safari,
                &[
                    GREASE,
                    0,
                    23,
                    0xff01,
                    10,
                    11,
                    16,
                    5,
                    13,
                    18,
                    EXT_KEY_SHARE,
                    45,
                    43,
                    27,
                    GREASE,
                    21,
                ],
            ),
        ];
        for (profile, expected) in cases {
            let parsed = parse(&build(profile, &[]));
            assert_eq!(ext_ids(&parsed), expected, "{profile:?}");
        }
    }

    #[test]
    fn chrome_offers_the_chrome_cipher_list_with_grease_first() {
        let parsed = parse(&build(HelloProfile::Chrome, &[]));
        assert!(is_grease(parsed.cipher_suites[0]));
        assert_eq!(parsed.cipher_suites[1..], CHROME_CIPHERS[1..]);
    }

    /// Chrome's GREASE extensions bracket the hello: the first is empty,
    /// the last carries one zero byte, and the two ids differ.
    #[test]
    fn chrome_grease_extensions_follow_boringssl_rules() {
        for _ in 0..64 {
            let parsed = parse(&build(HelloProfile::Chrome, &[]));
            let exts = chrome_unpadded(&parsed);
            let (first, first_data) = &exts[0];
            let (last, last_data) = exts.last().unwrap();
            assert!(is_grease(*first) && is_grease(*last));
            assert_ne!(first, last);
            assert!(first_data.is_empty());
            assert_eq!(last_data, &[0]);

            let groups = ext(&parsed, 10);
            assert!(is_grease(u16_at(groups, 2)));
            let versions = ext(&parsed, 43);
            assert!(is_grease(u16_at(versions, 1)));
            // key_share: GREASE entry (same value as the group list's),
            // then the real X25519 share.
            let shares = ext(&parsed, EXT_KEY_SHARE);
            assert_eq!(u16_at(shares, 2), u16_at(groups, 2));
            assert_eq!(&shares[4..7], &[0, 1, 0]);
            assert_eq!(u16_at(shares, 7), GROUP_X25519);
            assert_eq!(&shares[11..43], &[3u8; 32]);
        }
    }

    /// Chrome ≥ 106 permutes its extensions per connection: the set is
    /// stable, the order is not, and GREASE stays first and last.
    #[test]
    fn chrome_shuffles_extensions_but_keeps_the_set() {
        let mut expected: Vec<u16> = vec![
            GREASE,
            0,
            23,
            0xff01,
            10,
            11,
            35,
            16,
            5,
            13,
            18,
            EXT_KEY_SHARE,
            45,
            43,
            27,
            0x44cd,
            0xfe0d,
            GREASE,
        ];
        expected.sort_unstable();

        let mut orders = std::collections::HashSet::new();
        for _ in 0..32 {
            let mut ids = ext_ids(&parse(&build(HelloProfile::Chrome, &[])));
            if ids.last() == Some(&EXT_PADDING) {
                ids.pop();
            }
            assert_eq!(ids[0], GREASE);
            assert_eq!(*ids.last().unwrap(), GREASE);
            let mut sorted = ids.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, expected);
            orders.insert(ids);
        }
        assert!(orders.len() > 1, "extension order never changed");
    }

    /// Profiles whose unpadded hello is under 512 bytes are padded to
    /// exactly 512 (BoringSSL / Secure Transport behaviour).  Chrome's
    /// ECH GREASE usually pushes it past 512; when it does not, the same
    /// rule pads it, so a Chrome hello is never shorter.
    #[test]
    fn padding_rounds_short_hellos_up_to_512_bytes() {
        let hello = build(HelloProfile::Safari, &[]);
        assert_eq!(hello.len(), 512);
        let parsed = parse(&hello);
        assert!(ext(&parsed, EXT_PADDING).iter().all(|b| *b == 0));
        for profile in [HelloProfile::Chrome, HelloProfile::Edge] {
            for _ in 0..16 {
                let h = build(profile, &[]);
                assert!(h.len() >= 512, "{profile:?}");
                let padded = ext_ids(&parse(&h)).contains(&EXT_PADDING);
                assert_eq!(padded, h.len() == 512);
            }
        }
    }

    #[test]
    fn firefox_sends_x25519_and_a_valid_p256_share() {
        let parsed = parse(&build(HelloProfile::Firefox, &[]));
        let shares = ext(&parsed, EXT_KEY_SHARE);
        assert_eq!(usize::from(u16_at(shares, 0)), shares.len() - 2);
        assert_eq!(u16_at(shares, 2), GROUP_X25519);
        assert_eq!(&shares[6..38], &[3u8; 32]);
        assert_eq!(u16_at(shares, 38), GROUP_P256);
        assert_eq!(u16_at(shares, 40), 65);
        assert_eq!(shares[42], 0x04, "uncompressed point");
        assert_eq!(shares.len(), 42 + 65);
        assert!(!parsed.cipher_suites.iter().any(|c| is_grease(*c)));
    }

    /// With `x25519_mlkem768` set, the three-part share order is
    /// hybrid || X25519 || P-256 (Firefox's decoy comes last), and the
    /// hybrid group leads `supported_groups` (Firefox sends no GREASE).
    #[test]
    fn firefox_hybrid_share_precedes_x25519_and_p256() {
        let ek = [0xABu8; 1184];
        let hybrid_x = [0xCDu8; 32];
        let hello = build_client_hello(
            HelloProfile::Firefox,
            &HelloParams {
                server_name: "example.com",
                alpn: &[],
                random: &[7u8; 32],
                x25519_public: &[3u8; 32],
                x25519_mlkem768: Some((&ek, &hybrid_x)),
            },
        )
        .expect("client hello");
        let parsed = parse(&hello);

        let shares = ext(&parsed, EXT_KEY_SHARE);
        assert_eq!(usize::from(u16_at(shares, 0)), shares.len() - 2);
        assert_eq!(u16_at(shares, 2), GROUP_X25519_MLKEM768);
        assert_eq!(u16_at(shares, 4), 1184 + 32);
        assert_eq!(&shares[6..6 + 1184], &ek);
        let mut pos = 6 + 1184;
        assert_eq!(&shares[pos..pos + 32], &hybrid_x);
        pos += 32;
        assert_eq!(u16_at(shares, pos), GROUP_X25519);
        assert_eq!(&shares[pos + 4..pos + 36], &[3u8; 32]);
        pos += 36;
        assert_eq!(u16_at(shares, pos), GROUP_P256);
        assert_eq!(u16_at(shares, pos + 2), 65);
        assert_eq!(shares.len(), pos + 4 + 65);

        let groups = ext(&parsed, 10);
        assert_eq!(u16_at(groups, 2), GROUP_X25519_MLKEM768);
        assert_eq!(u16_at(groups, 4), GROUP_X25519);
    }

    #[test]
    fn alpn_defaults_to_the_browser_list_and_honours_config() {
        let parsed = parse(&build(HelloProfile::Chrome, &[]));
        assert_eq!(ext(&parsed, 16), b"\x00\x0c\x02h2\x08http/1.1");
        let parsed = parse(&build(HelloProfile::Chrome, &["h2".to_string()]));
        assert_eq!(ext(&parsed, 16), b"\x00\x03\x02h2");
    }

    #[test]
    fn server_name_extension_carries_the_host() {
        let parsed = parse(&build(HelloProfile::Safari, &[]));
        assert_eq!(ext(&parsed, 0), b"\x00\x0e\x00\x00\x0bexample.com");
    }

    #[test]
    fn grease_ech_matches_the_profile_shape() {
        for _ in 0..32 {
            let parsed = parse(&build(HelloProfile::Chrome, &[]));
            let ech = ext(&parsed, 0xfe0d);
            assert_eq!(
                &ech[..5],
                &[0, 0, 1, 0, 1],
                "outer, HKDF-SHA256, AES-128-GCM"
            );
            assert_eq!(u16_at(ech, 6), 32);
            let payload_len = u16_at(ech, 40);
            assert_eq!(payload_len, 176);
            assert_eq!(ech.len(), 42 + usize::from(payload_len));
        }
        let parsed = parse(&build(HelloProfile::Firefox, &[]));
        assert_eq!(u16_at(ext(&parsed, 0xfe0d), 40), 240);
    }

    #[test]
    fn resolve_maps_names_and_falls_back_to_chrome() {
        // Defaults always resolve to latest profiles with ML-KEM.
        assert_eq!(HelloProfile::resolve(None), HelloProfile::Chrome);
        assert_eq!(HelloProfile::resolve(Some("")), HelloProfile::Chrome);
        assert_eq!(HelloProfile::resolve(Some("chrome")), HelloProfile::Chrome);
        assert_eq!(
            HelloProfile::resolve(Some("firefox")),
            HelloProfile::Firefox
        );
        assert_eq!(HelloProfile::resolve(Some("safari")), HelloProfile::Safari);
        assert_eq!(HelloProfile::resolve(Some("ios")), HelloProfile::Safari);
        assert_eq!(HelloProfile::resolve(Some("edge")), HelloProfile::Edge);
        assert_eq!(HelloProfile::resolve(Some("android")), HelloProfile::Chrome);
        assert!(HelloProfile::Chrome.offers_mlkem());
        assert!(HelloProfile::Firefox.offers_mlkem());
        assert!(HelloProfile::Safari.offers_mlkem());
        assert!(HelloProfile::Edge.offers_mlkem());

        // Explicit Xray PQ profiles keep ML-KEM.
        assert_eq!(
            HelloProfile::resolve(Some("xray_chrome")),
            HelloProfile::XrayChrome
        );
        assert_eq!(
            HelloProfile::resolve(Some("hellochrome_133")),
            HelloProfile::XrayChrome
        );
        assert_eq!(
            HelloProfile::resolve(Some("hellofirefox_148")),
            HelloProfile::XrayFirefox
        );
        assert!(HelloProfile::XrayChrome.offers_mlkem());
        assert!(HelloProfile::XrayFirefox.offers_mlkem());

        // Explicit legacy Xray profiles do not offer ML-KEM.
        assert_eq!(
            HelloProfile::resolve(Some("chrome120")),
            HelloProfile::Chrome120
        );
        assert_eq!(
            HelloProfile::resolve(Some("hellochrome_120")),
            HelloProfile::Chrome120
        );
        assert_eq!(
            HelloProfile::resolve(Some("firefox120")),
            HelloProfile::Firefox120
        );
        assert_eq!(
            HelloProfile::resolve(Some("safari16")),
            HelloProfile::Safari16
        );
        assert_eq!(HelloProfile::resolve(Some("ios14")), HelloProfile::Ios14);
        assert_eq!(
            HelloProfile::resolve(Some("edge106")),
            HelloProfile::Edge85
        );
        assert_eq!(HelloProfile::resolve(Some("360")), HelloProfile::Edge85);
        assert_eq!(HelloProfile::resolve(Some("qq")), HelloProfile::Edge85);
        for legacy in [
            HelloProfile::Chrome120,
            HelloProfile::Firefox120,
            HelloProfile::Safari16,
            HelloProfile::Ios14,
            HelloProfile::Edge85,
        ] {
            assert!(!legacy.offers_mlkem());
            let parsed = parse(&build(legacy, &[]));
            assert!(!parsed.cipher_suites.is_empty());
        }
    }
}
