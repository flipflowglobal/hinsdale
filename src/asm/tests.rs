use super::*;
use crate::disasm::disassemble;
use crate::opcodes::{lookup, OpcodeCategory};

fn asm(src: &str) -> Vec<u8> {
    match assemble(src) {
        Ok(a) => a.bytecode,
        Err(e) => panic!("assembly failed: {}", e.iter()
            .map(|x| x.to_string()).collect::<Vec<_>>().join("; ")),
    }
}

/// `from_mnemonic` is only well defined if valid mnemonics are unique.
#[test]
fn mnemonics_are_unique() {
    let mut seen: std::collections::HashMap<&str, u8> = std::collections::HashMap::new();
    for b in 0u8..=0xff {
        let op = lookup(b);
        if op.category == OpcodeCategory::Invalid {
            continue;
        }
        if let Some(prev) = seen.insert(op.mnemonic, b) {
            panic!("mnemonic {} maps to both 0x{:02x} and 0x{:02x}", op.mnemonic, prev, b);
        }
    }
    assert!(seen.len() > 140, "expected a full opcode table, got {} entries", seen.len());
}

/// Every valid opcode byte must survive mnemonic → byte → mnemonic.
#[test]
fn every_opcode_inverts() {
    for b in 0u8..=0xff {
        let op = lookup(b);
        if op.category == OpcodeCategory::Invalid {
            continue;
        }
        assert_eq!(from_mnemonic(op.mnemonic), Some(b), "{} did not invert", op.mnemonic);
    }
}

#[test]
fn case_insensitive_mnemonics() {
    assert_eq!(asm("push1 0x01\nSTOP"), asm("PUSH1 0x01\nstop"));
}

#[test]
fn basic_encoding() {
    assert_eq!(asm("STOP"), vec![0x00]);
    assert_eq!(asm("PUSH1 0x20"), vec![0x60, 0x20]);
    assert_eq!(asm("PUSH0"), vec![0x5f]);
    assert_eq!(asm("PUSH2 0x0001"), vec![0x61, 0x00, 0x01]);
    // Explicit width left-pads a short operand.
    assert_eq!(asm("PUSH4 0x01"), vec![0x63, 0x00, 0x00, 0x00, 0x01]);
    // Bare PUSH infers the minimum width.
    assert_eq!(asm("PUSH 0x01"), vec![0x60, 0x01]);
    assert_eq!(asm("PUSH 0xdead"), vec![0x61, 0xde, 0xad]);
    // Decimal operands.
    assert_eq!(asm("PUSH 255"), vec![0x60, 0xff]);
    assert_eq!(asm("PUSH 256"), vec![0x61, 0x01, 0x00]);
}

#[test]
fn comments_and_blank_lines() {
    let src = "
        ; leading comment
        PUSH1 0x01   ; trailing
        // slash comment
        POP
    ";
    assert_eq!(asm(src), vec![0x60, 0x01, 0x50]);
}

#[test]
fn odd_length_hex_is_padded() {
    assert_eq!(asm("PUSH 0x1"), vec![0x60, 0x01]);
    assert_eq!(asm("PUSH 0xabc"), vec![0x61, 0x0a, 0xbc]);
}

#[test]
fn raw_byte_directive() {
    assert_eq!(asm(".byte 0xfe"), vec![0xfe]);
    assert_eq!(asm(".bytes 0xdeadbeef"), vec![0xde, 0xad, 0xbe, 0xef]);
}

#[test]
fn labels_resolve_to_offsets() {
    // PUSH1 target(2) JUMP(1) = offset 3 for the JUMPDEST
    let out = asm("PUSH target\nJUMP\ntarget:\nJUMPDEST\nSTOP");
    assert_eq!(out, vec![0x60, 0x03, 0x56, 0x5b, 0x00]);
}

#[test]
fn label_on_same_line_as_instruction() {
    let out = asm("start: JUMPDEST\nPUSH start\nJUMP");
    assert_eq!(out, vec![0x5b, 0x60, 0x00, 0x56]);
}

#[test]
fn backward_and_forward_references_agree() {
    let out = asm("
        loop:
          JUMPDEST
          PUSH end
          JUMPI
          PUSH loop
          JUMP
        end:
          JUMPDEST
          STOP
    ");
    let a = assemble("loop:\nJUMPDEST\nPUSH end\nJUMPI\nPUSH loop\nJUMP\nend:\nJUMPDEST\nSTOP").unwrap();
    assert_eq!(out, a.bytecode);
    assert_eq!(a.labels["loop"], 0);
    assert_eq!(a.labels["end"], 7);
    assert_eq!(out[2], 0x07, "forward reference should encode end = 7");
}

/// The layout fixed point: a label past 0xff forces PUSH2, which shifts the
/// label further, and the pass must re-run rather than emit a stale offset.
#[test]
fn layout_widens_push_and_reconverges() {
    let mut src = String::from("PUSH over\nJUMP\n");
    // 254 bytes of filler puts `over` just past the one-byte boundary only
    // after the PUSH itself widens from 2 to 3 bytes.
    for _ in 0..254 {
        src.push_str("JUMPDEST\n");
    }
    src.push_str("over:\nJUMPDEST\nSTOP\n");

    let a = assemble(&src).unwrap();
    let target = a.labels["over"];
    assert!(target > 0xff, "target {target} should exceed one byte");
    assert_eq!(a.bytecode[0], 0x61, "PUSH should have widened to PUSH2");
    let encoded = u16::from_be_bytes([a.bytecode[1], a.bytecode[2]]) as usize;
    assert_eq!(encoded, target, "encoded target must match the settled offset");
    assert_eq!(a.bytecode[target], 0x5b, "target must land on a JUMPDEST");
    assert!(a.passes >= 2, "widening should have taken more than one pass");
}

#[test]
fn explicit_push_width_is_respected_for_labels() {
    let a = assemble("PUSH2 target\nJUMP\ntarget:\nJUMPDEST\nSTOP").unwrap();
    assert_eq!(a.bytecode[0], 0x61);
    assert_eq!(a.labels["target"], 4);
    assert_eq!(a.bytecode[1..3], [0x00, 0x04]);
}

// ── Error cases ───────────────────────────────────────────────────────────

fn errors_of(src: &str) -> Vec<String> {
    match assemble(src) {
        Ok(a)  => panic!("expected failure, assembled {} bytes", a.bytecode.len()),
        Err(e) => e.iter().map(|x| x.to_string()).collect(),
    }
}

#[test]
fn rejects_unknown_mnemonic() {
    assert!(errors_of("FLOOP")[0].contains("unknown mnemonic"));
}

#[test]
fn rejects_undefined_label() {
    assert!(errors_of("PUSH nowhere\nJUMP")[0].contains("undefined label"));
}

#[test]
fn rejects_duplicate_label() {
    assert!(errors_of("a:\nJUMPDEST\na:\nSTOP").iter().any(|e| e.contains("duplicate label")));
}

#[test]
fn rejects_operand_too_wide_for_push() {
    assert!(errors_of("PUSH1 0xdeadbeef")[0].contains("too wide"));
}

#[test]
fn rejects_operand_on_nullary_opcode() {
    assert!(errors_of("STOP 0x01")[0].contains("takes no operand"));
}

#[test]
fn rejects_odd_length_byte_directive() {
    assert!(errors_of(".byte 0xabc")[0].contains("even-length"));
}

#[test]
fn rejects_trailing_token() {
    assert!(errors_of("PUSH1 0x01 0x02")[0].contains("trailing token"));
}

/// The error that matters most in hand-written assembly.
#[test]
fn rejects_jump_to_non_jumpdest() {
    let errs = errors_of("PUSH target\nJUMP\ntarget:\nSTOP");
    assert!(errs[0].contains("not a JUMPDEST"), "got: {:?}", errs);
    assert!(errs[0].contains("STOP"), "error should name what is actually there: {:?}", errs);
}

#[test]
fn rejects_jump_past_end_of_code() {
    let errs = errors_of("PUSH1 0xf0\nJUMP");
    assert!(errs[0].contains("past the end"), "got: {:?}", errs);
}

#[test]
fn computed_jump_is_not_rejected() {
    // Target comes off arithmetic, so it cannot be checked — must not error.
    assert!(assemble("PUSH1 0x02\nPUSH1 0x02\nADD\nJUMP").is_ok());
}

// ── Deployer wrapper ──────────────────────────────────────────────────────

#[test]
fn deployer_wrapper_shape() {
    let runtime = vec![0x60, 0x00, 0x80, 0xf3];
    let init = wrap_deployer(&runtime).unwrap();

    assert_eq!(&init[..13], &[
        0x61, 0x00, 0x04,   // PUSH2 4      (runtime length)
        0x80,               // DUP1
        0x61, 0x00, 0x0d,   // PUSH2 13     (runtime offset)
        0x60, 0x00,         // PUSH1 0
        0x39,               // CODECOPY
        0x60, 0x00,         // PUSH1 0
        0xf3,               // RETURN
    ]);
    assert_eq!(&init[13..], &runtime[..], "runtime must follow the prelude verbatim");
    assert_eq!(init.len(), 13 + runtime.len());
}

#[test]
fn deployer_copies_the_right_slice() {
    // The declared length and offset must actually address the runtime.
    let runtime: Vec<u8> = (0u8..=200).collect();
    let init = wrap_deployer(&runtime).unwrap();
    let len = u16::from_be_bytes([init[1], init[2]]) as usize;
    let off = u16::from_be_bytes([init[5], init[6]]) as usize;
    assert_eq!(len, runtime.len());
    assert_eq!(&init[off..off + len], &runtime[..]);
}

#[test]
fn deployer_rejects_empty_and_oversize() {
    assert!(wrap_deployer(&[]).is_err());
    let too_big = vec![0x00; MAX_RUNTIME_SIZE + 1];
    let e = wrap_deployer(&too_big).unwrap_err();
    assert!(e.message.contains("EIP-170"), "got: {}", e.message);
}

#[test]
fn deployer_accepts_exactly_the_limit() {
    assert!(wrap_deployer(&vec![0x00; MAX_RUNTIME_SIZE]).is_ok());
}

// ── Round trip: the invariant that fuzzes both directions ─────────────────

fn round_trip(bytecode: &[u8]) {
    let dis = disassemble(bytecode);
    let src = to_asm_source(&dis, false);
    let back = assemble_unchecked(&src)
        .unwrap_or_else(|e| panic!("reassembly failed: {}\nsource:\n{}",
            e.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("; "), src));
    assert_eq!(
        hex::encode(&back.bytecode), hex::encode(bytecode),
        "round trip changed the bytes\nsource:\n{src}"
    );
}

#[test]
fn round_trip_every_single_opcode() {
    for b in 0u8..=0xff {
        round_trip(&[b]);
    }
}

/// Every PUSH with a full immediate, and every PUSH truncated by end of code.
#[test]
fn round_trip_all_push_widths_full_and_truncated() {
    for n in 1u8..=32 {
        let op = 0x5f + n;
        let full: Vec<u8> = std::iter::once(op).chain((0..n).map(|i| i.wrapping_add(1))).collect();
        round_trip(&full);

        // Truncated: immediate cut short by one byte, and cut off entirely.
        if n > 1 {
            round_trip(&full[..full.len() - 1]);
        }
        round_trip(&[op]);
    }
}

#[test]
fn round_trip_pathological_inputs() {
    round_trip(&[]);
    round_trip(&[0x00]);
    round_trip(&[0xfe]);                      // INVALID
    round_trip(&[0x0c, 0x0d, 0x0e, 0x0f]);    // undefined opcodes
    round_trip(&[0x5b, 0x5b, 0x5b]);          // JUMPDEST run
    round_trip(&[0x7f]);                      // PUSH32 with no data at all
}

/// Exhaustive over all two-byte programs: 65536 cases, every opcode pairing
/// including PUSH immediates that swallow the next byte.
#[test]
fn round_trip_all_two_byte_programs() {
    for a in 0u8..=0xff {
        for b in 0u8..=0xff {
            round_trip(&[a, b]);
        }
    }
}

/// Deterministic pseudo-random bytecode — the broad fuzz sweep.
#[test]
fn round_trip_fuzz() {
    let mut state = 0x243f_6a88_85a3_08d3u64;      // fixed seed: reproducible
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for case in 0..2000 {
        let len = (next() % 600) as usize + 1;
        let code: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
        let dis = disassemble(&code);
        let src = to_asm_source(&dis, false);
        let back = assemble_unchecked(&src)
            .unwrap_or_else(|e| panic!("case {case} (len {len}) failed to reassemble: {}",
                e.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("; ")));
        assert_eq!(hex::encode(&back.bytecode), hex::encode(&code),
            "case {case} (len {len}) did not round trip");
    }
}

/// Source with offset annotations must assemble to the same bytes as without.
#[test]
fn offset_annotations_do_not_change_output() {
    let code: Vec<u8> = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x5b, 0x56, 0x00, 0xfe];
    let dis = disassemble(&code);
    let plain = assemble_unchecked(&to_asm_source(&dis, false)).unwrap();
    assert_eq!(plain.bytecode, code);
    // Annotated source is for reading, not reassembly; assert it is rejected
    // cleanly rather than silently mis-assembling.
    assert!(assemble_unchecked(&to_asm_source(&dis, true)).is_err());
}

/// A hand-written program that assembles, disassembles and round-trips.
#[test]
fn end_to_end_hand_written_program() {
    let src = "
        ; return the caller's address as 32 bytes
        CALLER                  ; [caller]
        PUSH0                   ; [caller, 0]
        MSTORE                  ; mem[0..32] = caller
        PUSH1 0x20              ; [32]
        PUSH0                   ; [32, 0]
        RETURN
    ";
    let a = assemble(src).unwrap();
    assert_eq!(a.bytecode, vec![0x33, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);

    // And it survives the round trip.
    round_trip(&a.bytecode);

    // And it wraps into a valid deployer.
    let init = wrap_deployer(&a.bytecode).unwrap();
    assert_eq!(&init[13..], &a.bytecode[..]);
}

// ── Regressions from code review ──────────────────────────────────────────

#[test]
fn decimal_operands_span_a_full_word() {
    // 2^128: one past the old u128 limit.
    let a = asm("PUSH 340282366920938463463374607431768211456");
    assert_eq!(a[0], 0x70, "2^128 needs PUSH17");
    assert_eq!(a.len(), 18);
    assert_eq!(a[1], 0x01);
    assert!(a[2..].iter().all(|b| *b == 0));

    // 2^256 - 1: the largest word.
    let max = asm("PUSH 115792089237316195423570985008687907853269984665640564039457584007913129639935");
    assert_eq!(max[0], 0x7f);
    assert!(max[1..].iter().all(|b| *b == 0xff));

    // 2^256: one too many.
    assert!(errors_of("PUSH 115792089237316195423570985008687907853269984665640564039457584007913129639936")[0]
        .contains("exceeds 256 bits"));
}

#[test]
fn decimal_and_hex_agree() {
    assert_eq!(asm("PUSH 4660"), asm("PUSH 0x1234"));
    assert_eq!(asm("PUSH 0"), vec![0x60, 0x00]);
}

/// `PUSH2` then `STOP` used to assemble as `61 00`: the STOP became the
/// PUSH's immediate and vanished from the program.
#[test]
fn operandless_push_is_rejected_not_fused_with_the_next_line() {
    let errs = errors_of("PUSH2\nSTOP");
    assert!(errs[0].contains("requires a 2-byte operand"), "got {errs:?}");
}

/// Giving a label to RJUMP used to emit a PUSH2 in its place — a different
/// instruction, silently. In legacy bytecode RJUMP has no immediate at all,
/// so any operand is refused.
#[test]
fn rjump_takes_no_operand_in_legacy_code() {
    let errs = errors_of("here:\nRJUMP here");
    assert!(errs[0].contains("takes no operand"), "got {errs:?}");
    assert!(errors_of("RJUMP 0x0003")[0].contains("takes no operand"));
}

/// The assembler must decode immediates exactly as the disassembler does,
/// or it is the inverse of some other disassembler. Check every opcode.
#[test]
fn immediate_widths_match_the_disassembler() {
    for b in 0u8..=0xff {
        let op = lookup(b);
        if op.category == OpcodeCategory::Invalid {
            continue;
        }
        let dis = disassemble(&[b]);
        let decoded_imm = dis.instructions[0].imm.as_ref().map(|h| h.len() / 2).unwrap_or(0);
        // A lone opcode byte: the disassembler can only ever see 0 immediate
        // bytes, and must flag truncation exactly when the opcode wants some.
        assert_eq!(dis.instructions[0].truncated, push_size(b) > 0, "{}", op.mnemonic);
        assert_eq!(decoded_imm, 0);
        if push_size(b) == 0 {
            // Nullary mnemonics assemble to exactly their own byte.
            assert_eq!(assemble_unchecked(op.mnemonic).unwrap().bytecode, vec![b], "{}", op.mnemonic);
        }
    }
}

#[test]
fn push0_jump_target_is_validated() {
    assert!(errors_of("PUSH0\nJUMP")[0].contains("not a JUMPDEST"));
    assert!(assemble("JUMPDEST\nPUSH0\nJUMP").is_ok(), "offset 0 IS a JUMPDEST here");
}

/// A 0x5b byte inside PUSH data is not a JUMPDEST.
#[test]
fn jumpdests_come_from_instruction_boundaries() {
    let a = assemble("PUSH1 0x5b\nSTOP").unwrap();
    assert!(a.jumpdests.is_empty(), "got {:?}", a.jumpdests);

    let a = assemble("PUSH2 0x5b5b\nJUMPDEST\nSTOP").unwrap();
    assert_eq!(a.jumpdests, vec![3]);
}

#[test]
fn deployer_rejects_eip3541_prefix() {
    let e = wrap_deployer(&[0xef, 0x00]).unwrap_err();
    assert!(e.message.contains("EIP-3541"), "got: {}", e.message);
    // Anything else starting the code is fine.
    assert!(wrap_deployer(&[0xfe, 0xef]).is_ok());
}

/// Codex: PUSH9..PUSH32 immediates were never decoded, so a wide PUSH of a
/// small offset skipped jump-target validation.
#[test]
fn wide_push_jump_targets_are_validated() {
    let zero32 = format!("PUSH32 0x{}", "00".repeat(32));
    assert!(errors_of(&format!("{zero32}\nJUMP"))[0].contains("not a JUMPDEST"));
    assert!(assemble(&format!("JUMPDEST\n{zero32}\nJUMP")).is_ok());
}

#[test]
fn wide_immediates_decode_when_the_value_fits() {
    let five = disassemble(&hex::decode(format!("7f{}05", "00".repeat(31))).unwrap());
    assert_eq!(five.instructions[0].imm_u256, Some(5), "PUSH32 0x00…05 is 5");

    let big = disassemble(&hex::decode(format!("7f{}", "11".repeat(32))).unwrap());
    assert_eq!(big.instructions[0].imm_u256, None, "more than 64 significant bits");

    // Exactly 8 significant bytes in a 20-byte push still fits.
    let edge = disassemble(&hex::decode(format!("73{}{}", "00".repeat(12), "ff".repeat(8))).unwrap());
    assert_eq!(edge.instructions[0].imm_u256, Some(u64::MAX));
}

// ── Explicit PUSH widths on labels (tenth Codex review) ───────────────────

/// `PUSH1 label` names its width, like `PUSH1 0x1234`. A target past 0xff
/// used to be silently promoted to PUSH2, shifting all later code.
#[test]
fn explicit_push_width_is_not_widened_for_a_label() {
    let src = format!("PUSH1 far\nJUMP\n.byte 0x{}\nfar:\nJUMPDEST\nSTOP", "00".repeat(300));
    let errs = assemble(&src).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    let msg = errs[0].to_string();
    assert!(msg.contains("too wide for PUSH1") && msg.contains("0x12f"), "{msg}");
}

/// Control: an explicit width the target fits is kept exactly — wider than
/// needed included, as round-tripped bytecode requires.
#[test]
fn explicit_push_width_is_kept_when_the_target_fits() {
    assert_eq!(asm("PUSH2 target\nJUMP\ntarget:\nJUMPDEST"), vec![0x61, 0x00, 0x04, 0x56, 0x5b]);
}

/// Control: a bare PUSH still grows to fit.
#[test]
fn bare_push_label_still_grows() {
    let src = format!("PUSH far\nJUMP\n.byte 0x{}\nfar:\nJUMPDEST\nSTOP", "00".repeat(300));
    let out = asm(&src);
    assert_eq!(&out[..3], &[0x61, 0x01, 0x30]);
}
