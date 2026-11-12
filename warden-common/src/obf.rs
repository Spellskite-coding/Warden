//! Compile-time obfuscation of detection signatures.
//!
//! A security product must never carry its own signatures in clear text: a
//! review found the `warden` binary matched its own YARA rules (the
//! built-in rule source, compiled in verbatim, literally contains
//! `socket.socket`, `dup2`, `pty.spawn`, `nc -e`, ...; the persistence
//! heuristics carry `nc -e`, `/dev/tcp/`, `base64 -d`, `| bash` as string
//! literals). Copying the binary into a watched directory - or simply
//! building Warden inside one - raised "reverse shell" detections, and in
//! enforce mode would have quarantined it. Commercial AV/EDR engines
//! encrypt their signature databases for exactly this reason.
//!
//! `hidden!("...")` XOR-encodes a literal in a `const` item (evaluated by
//! the compiler, so only the encoded bytes reach the binary) and decodes it
//! at runtime. Not a secret - anyone can decode it - only a guarantee that
//! no scanner, Warden's own included, finds the plain pattern in the file.

/// Repeating key. Arbitrary; changing it changes nothing functionally.
pub const KEY: &[u8] = b"\x5a\xc3\x17\x9e\x41\xe8\x2b\x76";

pub const fn encode<const N: usize>(plain: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ KEY[i % KEY.len()];
        i += 1;
    }
    out
}

/// Inverse of `encode` (XOR is its own inverse), for runtime use.
pub fn decode_bytes(encoded: &[u8]) -> Vec<u8> {
    encoded.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()]).collect()
}

pub fn decode(encoded: &[u8]) -> String {
    String::from_utf8_lossy(&decode_bytes(encoded)).into_owned()
}

/// `hidden!("pattern")` -> `String`, with only the XOR-encoded bytes
/// stored in the binary.
#[macro_export]
macro_rules! hidden {
    ($s:literal) => {{
        const ENCODED: [u8; $s.len()] = $crate::obf::encode::<{ $s.len() }>($s.as_bytes());
        $crate::obf::decode(&ENCODED)
    }};
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trips() {
        assert_eq!(hidden!("nc -e"), "nc -e");
        assert_eq!(super::decode(&super::encode::<9>(b"/dev/tcp/")), "/dev/tcp/");
    }

    /// warden-yara's build.rs duplicates this key (a build script can't
    /// depend on the crate it builds for): keep them identical.
    #[test]
    fn key_matches_the_yara_build_script() {
        let build_rs = include_str!("../../warden-yara/build.rs");
        let expected = super::KEY.iter().map(|b| format!("\\x{b:02x}")).collect::<String>();
        assert!(build_rs.contains(&expected), "warden-yara/build.rs KEY differs from warden_common::obf::KEY");
    }

    #[test]
    fn encoded_form_differs_from_plain() {
        const E: [u8; 5] = super::encode::<5>(b"nc -e");
        assert_ne!(&E, b"nc -e");
    }
}
