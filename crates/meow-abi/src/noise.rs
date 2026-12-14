//! `crust_abi_noise_exp_json`: UDP `noise` items of `type: "exp"`
//! (`xcommon::finalmask::noise_exp`), parsed and expanded.

use meow_transport::finalmask::CRYPTO;
use serde_json::{json, Value};
use xcommon::finalmask::noise_exp::{NoiseExp, Segment, SizeKind};

use crate::json::{ok, Reply};

fn segment_json(seg: &Segment) -> Value {
    match seg {
        Segment::Bytes(b) => json!({ "kind": "bytes", "hex": hex::encode(b) }),
        Segment::Random { kind, min, max } => json!({
            "kind": match kind {
                SizeKind::Bytes => "random",
                SizeKind::Letters => "letters",
                SizeKind::Digits => "digits",
            },
            "min": min, "max": max,
        }),
        Segment::Timestamp => json!({ "kind": "timestamp" }),
        Segment::Counter => json!({ "kind": "counter" }),
        Segment::Nonce => json!({ "kind": "nonce" }),
    }
}

/// Parses `expr`; an error is the parse error (Go's `Build` message). On
/// success returns the segments, the fixed packet length (or null) and
/// `count` packets expanded with ONE counter (starting at 1) and the clock
/// fixed at `now` (Unix seconds), as `packetsHex`.
pub fn noise_exp(expr: &str, count: u32, now: u32) -> Reply {
    let exp = NoiseExp::parse(expr).map_err(|e| e.to_string())?;
    let mut fill = |b: &mut [u8]| CRYPTO.fill(b);
    let packets: Vec<String> = (0..count.min(10_000))
        .map(|_| hex::encode(exp.generate(&mut fill, now)))
        .collect();
    ok(json!({
        "segments": exp.segments().iter().map(segment_json).collect::<Vec<_>>(),
        "fixedLen": exp.fixed_len(),
        "normalized": exp.to_string(),
        "packetsHex": packets,
    }))
}
