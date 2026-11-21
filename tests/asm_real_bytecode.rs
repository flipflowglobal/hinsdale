//! Integration tests against real bytecode, not synthetic cases.
//!
//! The round-trip unit tests in `src/asm/tests.rs` are exhaustive over short
//! inputs and fuzzed over random ones. These check the two things that only
//! real artifacts can: that the assembler reproduces a contract the ecosystem
//! already depends on, and that solc output survives a round trip.

use hinsdale::asm::{assemble, assemble_unchecked, to_asm_source, wrap_deployer};
use hinsdale::disasm::disassemble;

/// The canonical EIP-1167 minimal proxy runtime, with the implementation
/// address this repo's examples use. This exact byte string has been deployed
/// as clone runtime millions of times; if the assembler cannot reproduce it,
/// the assembler is wrong.
const EIP1167: &str = concat!(
    "363d3d373d3d3d363d73",
    "eb5ec256972dbd4c9f02ef3231e9e1be90278337",
    "5af43d82803e903d91602b57fd5bf3",
);

#[test]
fn assembles_canonical_eip1167_minimal_proxy() {
    let src = include_str!("../examples/minimal_proxy.evm");
    let a = assemble(src).expect("minimal_proxy.evm must assemble");

    assert_eq!(a.hex(), EIP1167, "assembled proxy diverges from canonical EIP-1167");
    assert_eq!(a.len(), 45, "EIP-1167 runtime is 45 bytes");

    // The jump target must be computed, not hardcoded, and must be the
    // JUMPDEST at 0x2b.
    assert_eq!(a.labels["success"], 0x2b);
    assert_eq!(a.bytecode[0x2b], 0x5b);

    // One pass is enough: the only label fits in a single byte.
    assert_eq!(a.passes, 1);
}

#[test]
fn canonical_proxy_round_trips() {
    let code = hex::decode(EIP1167).unwrap();
    let src = to_asm_source(&disassemble(&code), false);
    let back = assemble_unchecked(&src).expect("proxy must reassemble");
    assert_eq!(back.hex(), EIP1167);
}

#[test]
fn proxy_deployer_has_the_expected_shape() {
    let runtime = hex::decode(EIP1167).unwrap();
    let init = wrap_deployer(&runtime).unwrap();

    assert_eq!(init.len(), 13 + 45);
    assert_eq!(u16::from_be_bytes([init[1], init[2]]) as usize, 45, "declared length");
    assert_eq!(u16::from_be_bytes([init[5], init[6]]) as usize, 13, "runtime offset");
    assert_eq!(&init[13..], &runtime[..]);
}

/// Real solc 0.8.26 output: the runtime of a contract with a dispatcher,
/// storage, external calls and trailing CBOR metadata — the metadata decodes
/// as nonsense opcodes and a truncated PUSH, which is exactly the case that
/// used to lose bytes.
const SOLC_RUNTIME: &str = include_str!("fixtures/timestamp_gate.runtime.hex");

#[test]
fn solc_output_round_trips_byte_for_byte() {
    let code = hex::decode(SOLC_RUNTIME.trim()).expect("fixture must be valid hex");
    assert!(code.len() > 100, "fixture should be a real contract");

    let dis = disassemble(&code);
    let src = to_asm_source(&dis, false);
    let back = assemble_unchecked(&src).expect("solc output must reassemble");

    assert_eq!(back.hex(), SOLC_RUNTIME.trim(), "solc runtime did not round trip");
}

/// Disassembly must account for every input byte. Before the truncation fix a
/// PUSH overrunning the end silently dropped the bytes that were present.
#[test]
fn disassembly_accounts_for_every_byte() {
    for code in [
        hex::decode(SOLC_RUNTIME.trim()).unwrap(),
        hex::decode(EIP1167).unwrap(),
        vec![0x61, 0x00],              // PUSH2, one immediate byte present
        vec![0x7f],                    // PUSH32, no immediate at all
        vec![0x60],                    // PUSH1, no immediate
    ] {
        let dis = disassemble(&code);
        let accounted: usize = dis.instructions.iter()
            .map(|i| 1 + i.imm.as_ref().map(|h| h.len() / 2).unwrap_or(0))
            .sum();
        assert_eq!(accounted, code.len(),
            "disassembly of {} bytes accounted for {accounted}", code.len());
    }
}
