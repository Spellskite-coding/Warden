//! Stores the built-in YARA rules XOR-encoded in the binary instead of as
//! plain text: compiled in verbatim, the rule source made Warden's own
//! binary match its own reverse-shell rules (see `warden_common::obf`).
//! Same key as `warden_common::obf::KEY` (checked by a unit test).
const KEY: &[u8] = b"\x5a\xc3\x17\x9e\x41\xe8\x2b\x76";

fn main() {
    println!("cargo:rerun-if-changed=rules/builtin.yar");
    let src = std::fs::read("rules/builtin.yar").expect("reading rules/builtin.yar");
    let encoded: Vec<u8> = src.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()]).collect();
    let out = std::path::Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("builtin.yar.enc");
    std::fs::write(out, encoded).expect("writing encoded rules");
}
