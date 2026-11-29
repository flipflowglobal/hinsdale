//! Every built-in selector must equal the first four bytes of keccak256 of
//! its signature. The table is hand-curated, and before this test existed
//! eight of its entries were wrong — so the analyzer printed confident,
//! incorrect function names (the README's own example among them).

use hinsdale::signatures::BUILTIN_SELECTORS;
use tiny_keccak::{Hasher, Keccak};

fn selector(signature: &str) -> u32 {
    let mut k = Keccak::v256();
    k.update(signature.as_bytes());
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    u32::from_be_bytes([out[0], out[1], out[2], out[3]])
}

#[test]
fn keccak_reference_vectors() {
    // Guard the guard: well-known selectors.
    assert_eq!(selector("transfer(address,uint256)"), 0xa9059cbb);
    assert_eq!(selector("balanceOf(address)"), 0x70a08231);
}

#[test]
fn every_builtin_selector_matches_its_signature() {
    let wrong: Vec<String> = BUILTIN_SELECTORS.iter()
        .filter(|(sel, sig)| selector(sig) != *sel)
        .map(|(sel, sig)| format!("0x{sel:08x} labelled {sig}, real selector 0x{:08x}", selector(sig)))
        .collect();
    assert!(wrong.is_empty(), "mislabelled selectors:\n  {}", wrong.join("\n  "));
}

#[test]
fn no_selector_appears_twice() {
    let mut seen = std::collections::HashMap::new();
    for (sel, sig) in BUILTIN_SELECTORS {
        if let Some(prev) = seen.insert(*sel, *sig) {
            panic!("0x{sel:08x} listed as both {prev} and {sig}");
        }
    }
}

#[test]
fn signatures_are_canonical() {
    // No spaces, no parameter names, balanced parentheses — the form
    // keccak256 is taken over. A non-canonical string hashes to garbage.
    for (_, sig) in BUILTIN_SELECTORS {
        assert!(!sig.contains(' '), "{sig} contains a space");
        assert!(sig.ends_with(')') && sig.matches('(').count() == sig.matches(')').count(),
            "{sig} is malformed");
    }
}
