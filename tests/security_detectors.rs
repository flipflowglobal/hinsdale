//! Regression tests for the security detectors.
//!
//! Two kinds of evidence:
//!
//!   * real solc 0.8.26 output for contracts whose flaw is known by
//!     construction (contracts/fixtures/DetectorFixtures.sol), and
//!   * hand-assembled programs that isolate one rule each, including the
//!     cases built to fool it.
//!
//! Before the dataflow rewrite, three of these fixtures were mis-reported:
//! ReentrantVault scored 0, UncheckedCall's flaw went unseen, and
//! TimestampGate reported a CREATE2 that existed only in its metadata hash.

use hinsdale::asm::{assemble, assemble_unchecked};
use hinsdale::security::{analyze_security, SecurityReport, Severity};
use hinsdale::disasm::disassemble;

fn report_hex(hex_text: &str) -> SecurityReport {
    let code = hex::decode(hex_text.trim()).expect("fixture must be hex");
    analyze_security(&disassemble(&code))
}

fn report_asm(src: &str) -> SecurityReport {
    let a = assemble(src).unwrap_or_else(|e| panic!("test program failed to assemble: {e:?}"));
    analyze_security(&disassemble(&a.bytecode))
}

fn patterns(r: &SecurityReport) -> Vec<&str> {
    r.findings.iter().map(|f| f.pattern.as_str()).collect()
}

fn has(r: &SecurityReport, pattern: &str) -> bool {
    r.findings.iter().any(|f| f.pattern == pattern)
}

fn severity_of(r: &SecurityReport, pattern: &str) -> Option<Severity> {
    r.findings.iter().find(|f| f.pattern == pattern).map(|f| f.severity.clone())
}

// ── Real compiler output ──────────────────────────────────────────────────

#[test]
fn reentrant_vault_is_flagged() {
    let r = report_hex(include_str!("fixtures/reentrant_vault.runtime.hex"));
    assert_eq!(severity_of(&r, "SSTORE_AFTER_CALL"), Some(Severity::High), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
    // require(ok) checks the call, so it must not also be reported unchecked.
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

#[test]
fn unchecked_call_is_flagged() {
    let r = report_hex(include_str!("fixtures/unchecked_call.runtime.hex"));
    assert_eq!(severity_of(&r, "UNCHECKED_CALL"), Some(Severity::Medium), "got {:?}", patterns(&r));
}

#[test]
fn metadata_bytes_are_not_reported_as_code() {
    let r = report_hex(include_str!("fixtures/timestamp_gate.runtime.hex"));
    assert!(!has(&r, "CREATE2"), "CREATE2 came from the metadata hash: {:?}", patterns(&r));
    assert!(!r.has_create2);
    assert!(r.metadata_start.is_some(), "solc metadata tail should be identified");
    // The real finding survives.
    assert!(has(&r, "TIMESTAMP_DEPENDENCY"));
}

#[test]
fn arbitrary_delegatecall_is_critical() {
    let r = report_hex(include_str!("fixtures/arbitrary_delegate.runtime.hex"));
    assert_eq!(severity_of(&r, "DELEGATECALL"), Some(Severity::Critical), "got {:?}", patterns(&r));
}

#[test]
fn tx_origin_and_selfdestruct_still_detected() {
    let r = report_hex(include_str!("fixtures/tx_origin_auth.runtime.hex"));
    assert!(has(&r, "TX_ORIGIN_AUTH"));
    let r = report_hex(include_str!("fixtures/destructible.runtime.hex"));
    assert_eq!(severity_of(&r, "SELFDESTRUCT"), Some(Severity::Critical));
}

/// The receiver writes storage after its external calls — the nonReentrant
/// modifier releases its lock — and must NOT be reported as reentrant.
#[test]
fn guarded_receiver_has_no_false_positives() {
    let r = report_hex(include_str!("fixtures/hinsdale_receiver.runtime.hex"));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "guard release misread as reentrancy: {:?}", patterns(&r));
    assert!(!has(&r, "UNCHECKED_CALL"), "every call is checked: {:?}", patterns(&r));
    assert!(!has(&r, "DATAFLOW_INCOMPLETE"), "full coverage expected: {:?}", patterns(&r));
    assert!(r.dataflow_complete);
    assert_eq!(r.unresolved_jumps, 0);
}

// ── Isolated rules, hand-assembled ────────────────────────────────────────

/// value-transfer CALL to msg.sender forwarding all gas: [success] on stack.
const CALL_ALL_GAS: &str = "
    PUSH0
    PUSH0
    PUSH0
    PUSH0
    PUSH1 0x01
    CALLER
    GAS
    CALL
";

const REQUIRE_SUCCESS: &str = "
    ISZERO
    PUSH fail
    JUMPI
";

const FAIL_BLOCK: &str = "
fail:
    JUMPDEST
    PUSH0
    PUSH0
    REVERT
";

#[test]
fn write_after_call_is_reentrancy() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0               ; value
        PUSH0
        CALLDATALOAD        ; key: a mapping-style computed slot
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

#[test]
fn write_before_call_is_not_reentrancy() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE              ; effect first ...
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        STOP                ; ... interaction last
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// The OpenZeppelin ReentrancyGuard shape: check the lock, take it, call,
/// release it with a different constant.
const TAKE_GUARD: &str = "
    PUSH1 0x02
    SLOAD               ; read the lock (slot 2) ...
    PUSH1 0x02
    EQ
    PUSH fail
    JUMPI               ; ... revert if already entered
    PUSH1 0x02
    PUSH1 0x02
    SSTORE              ; lock = 2 (entered)
";

#[test]
fn releasing_a_reentrancy_guard_is_not_reentrancy() {
    let r = report_asm(&format!("
        {TAKE_GUARD}
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; lock = 1 (released)
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "guard release flagged: {:?}", patterns(&r));
}

/// Codex: the exemption used to cover ANY constant slot written before and
/// after the call. An ordinary state variable at a fixed slot, updated with
/// computed values on both sides of the call, is a CEI violation.
#[test]
fn business_state_at_a_constant_slot_is_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x03
        SLOAD
        POP                 ; even with a read of slot 3 first ...
        CALLVALUE
        PUSH1 0x03
        SSTORE              ; ... totals = msg.value  (computed, not a constant)
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        CALLDATALOAD
        PUSH1 0x03
        SSTORE              ; totals = <calldata> after the call
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "post-call business write excused: {:?}", patterns(&r));
}

/// A guard is taken by writing a *constant*. A computed write before the
/// call followed by a constant one after (say, `status = msg.value` then
/// `status = 1`) is ordinary state, not a lock, and stays flagged.
#[test]
fn computed_pre_call_write_is_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x03
        SLOAD
        POP                 ; slot 3 is read ...
        CALLVALUE
        PUSH1 0x03
        SSTORE              ; ... then set to a computed value
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x03
        SSTORE              ; constant after the call: still a CEI violation
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "computed write treated as a lock: {:?}", patterns(&r));
}

/// A guard is only "released" by writing a different constant back.
/// Writing the same value again is not a release.
#[test]
fn rewriting_the_same_constant_is_not_a_guard_release() {
    let r = report_asm(&format!("
        {TAKE_GUARD}
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x02
        PUSH1 0x02
        SSTORE              ; lock = 2 again — not a release
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Without the entry check there is no evidence of a guard at all.
#[test]
fn constant_writes_without_a_check_are_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        PUSH1 0x02
        SSTORE              ; set, never read
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// A guard must not become a blanket excuse: writing any OTHER slot after the
/// call is still a CEI violation, even inside a guarded function.
#[test]
fn guard_does_not_excuse_other_writes() {
    let r = report_asm(&format!("
        PUSH1 0x02
        PUSH1 0x02
        SSTORE              ; lock taken
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        PUSH1 0x03
        SSTORE              ; a different slot, after the call
        PUSH1 0x01
        PUSH1 0x02
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "write to slot 3 should be flagged: {:?}", patterns(&r));
}

/// 2300 gas and a zero value: the callee gets exactly 2300, too little to
/// re-enter and write storage.
#[test]
fn stipend_call_cannot_reenter() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH0               ; value = 0: no stipend is added
        CALLER
        PUSH2 0x08fc        ; 2300 gas
        CALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "2300-gas call cannot re-enter: {:?}", patterns(&r));
}

/// solc compiles `payable(x).transfer(v)` with gas = iszero(v) * 2300. The
/// bound must survive that arithmetic.
#[test]
fn solc_transfer_gas_expression_is_a_stipend() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        CALLVALUE
        CALLER
        CALLVALUE
        ISZERO
        PUSH2 0x08fc
        MUL                 ; gas = iszero(value) * 2300  ≤ 2300
        CALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "transfer() pattern misread: {:?}", patterns(&r));
}

#[test]
fn popped_success_is_unchecked() {
    let r = report_asm(&format!("{CALL_ALL_GAS}\nPOP\nSTOP"));
    assert!(has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

#[test]
fn branched_on_success_is_checked() {
    let r = report_asm(&format!("{CALL_ALL_GAS} {REQUIRE_SUCCESS}\nSTOP\n{FAIL_BLOCK}"));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

#[test]
fn returned_success_is_checked() {
    // Handing the flag back to the caller is a use, not a discard.
    let r = report_asm(&format!("{CALL_ALL_GAS}\nPUSH0\nMSTORE\nPUSH1 0x20\nPUSH0\nRETURN"));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// The success flag survives DUP/SWAP shuffling: discarding one copy while
/// branching on another is still checked.
#[test]
fn checked_copy_counts_even_if_original_is_popped() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        DUP1
        POP                 ; drop a copy
        {REQUIRE_SUCCESS}   ; branch on the original
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Internal functions return through a jump whose target is a value on the
/// stack. The interpreter must track that return address and follow it;
/// otherwise every call inside a helper is invisible.
#[test]
fn follows_internal_function_return_jumps() {
    let src = "
        PUSH back           ; return address
        PUSH helper
        JUMP
    back:
        JUMPDEST            ; [success]
        POP                 ; discarded by the caller
        STOP
    helper:
        JUMPDEST            ; [ret]
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x01
        CALLER
        GAS
        CALL                ; [ret, success]
        SWAP1               ; [success, ret]
        JUMP                ; computed jump back to `back`
    ";
    let r = report_asm(src);
    assert!(has(&r, "UNCHECKED_CALL"), "return jump not followed: {:?}", patterns(&r));
    assert_eq!(r.unresolved_jumps, 0);
    assert!(!has(&r, "DATAFLOW_INCOMPLETE"));
}

/// A jump whose target genuinely cannot be known must be reported as a
/// coverage gap, and a flag still live at that point must not be flagged.
#[test]
fn unknown_jump_target_is_reported_not_guessed() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH0
        CALLDATALOAD        ; target chosen by the caller
        JUMP
    "));
    assert!(r.unresolved_jumps > 0);
    assert!(!has(&r, "UNCHECKED_CALL"),
        "flag escaped through an unknown jump; its fate is unknown: {:?}", patterns(&r));
}

/// Adversarial: hide a SELFDESTRUCT inside bytes shaped exactly like a solc
/// metadata tail, then jump into it. Blindly stripping the tail would hide
/// the opcode; the analyzer must notice that control flow enters the region.
#[test]
fn code_hidden_in_fake_metadata_is_still_analyzed() {
    let src = "
        PUSH hidden
        JUMP
        .byte 0xfe
        .byte 0xa264697066735822        ; map(2), \"ipfs\", bytes(34)
        .byte 0x1220                    ; multihash prefix
        .byte 0x00000000000000000000    ; hash bytes ...
    hidden:
        JUMPDEST                        ; ... with code planted inside
        CALLER
        SELFDESTRUCT
        .byte 0x00000000000000000000000000000000000000   ; rest of the 34
        .byte 0x64736f6c6343000808      ; \"solc\", bytes(3) 0.8.8
        .byte 0x0033                    ; metadata length
    ";
    let r = report_asm(src);
    assert!(r.metadata_start.is_none(), "region entered by a jump must not be stripped");
    assert!(has(&r, "SELFDESTRUCT"), "hidden SELFDESTRUCT missed: {:?}", patterns(&r));
}

/// Bytes after a terminator with no JUMPDEST can never execute.
#[test]
fn unreachable_bytes_are_ignored() {
    let r = report_asm("
        STOP
        CALLER
        SELFDESTRUCT        ; dead: nothing can reach it
    ");
    assert!(!has(&r, "SELFDESTRUCT"), "dead code reported: {:?}", patterns(&r));
}


// ── Regressions from the second Codex review ──────────────────────────────

/// Codex: one shared "used" bit meant checking the flag on one branch hid
/// ignoring it on another. Tracking is now per path.
#[test]
fn checked_on_one_path_does_not_hide_a_discard_on_another() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH0
        CALLDATALOAD
        PUSH skip
        JUMPI               ; caller-chosen branch
        {REQUIRE_SUCCESS}   ; this path checks the flag
        STOP
    skip:
        JUMPDEST
        POP                 ; this path throws it away
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "UNCHECKED_CALL"), "discard on one branch missed: {:?}", patterns(&r));
}

/// Ignoring the flag on a path that reverts anyway is harmless: the revert
/// undoes everything, failed call included.
#[test]
fn discarding_on_a_reverting_path_is_not_flagged() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        POP
        PUSH0
        PUSH0
        REVERT
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a SELFDESTRUCT inside a CBOR-shaped tail, reachable only through a
/// jump the interpreter cannot resolve, used to be stripped as metadata.
#[test]
fn computed_jump_keeps_a_fake_metadata_tail_visible() {
    let r = report_asm("
        PUSH0
        CALLDATALOAD
        JUMP                            ; target chosen by the caller
        .byte 0xfe
        .byte 0xa264697066735822        ; map(2), \"ipfs\", bytes(34)
        .byte 0x1220
        .byte 0x00000000000000000000
        JUMPDEST
        CALLER
        SELFDESTRUCT
        .byte 0x00000000000000000000000000000000000000
        .byte 0x64736f6c6343000808
        .byte 0x0033
    ");
    assert!(r.metadata_start.is_none(), "tail an unresolved jump may enter must not be stripped");
    assert!(has(&r, "SELFDESTRUCT"), "hidden SELFDESTRUCT missed: {:?}", patterns(&r));
}

/// Codex: an unresolved jump means unexplored paths even when every call
/// was reached, and must be reported as incomplete coverage.
#[test]
fn any_unresolved_jump_reports_incomplete_coverage() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        CALLDATALOAD
        JUMP
        {FAIL_BLOCK}
    "));
    assert!(r.unresolved_jumps > 0);
    assert!(has(&r, "DATAFLOW_INCOMPLETE"), "got {:?}", patterns(&r));
}

/// Codex: a JUMPDEST after a terminator used to revive its block even when
/// no jump in the contract could reach it.
#[test]
fn jumpdest_that_no_jump_reaches_stays_dead() {
    let r = report_asm("
        STOP
        JUMPDEST
        CALLER
        SELFDESTRUCT
    ");
    assert!(!has(&r, "SELFDESTRUCT"), "unreachable block reported: {:?}", patterns(&r));
}

/// ...but the same block IS live when a jump the interpreter cannot resolve
/// might land on it.
#[test]
fn jumpdest_behind_an_unresolved_jump_stays_live() {
    let r = report_asm("
        PUSH0
        CALLDATALOAD
        JUMP
        JUMPDEST
        CALLER
        SELFDESTRUCT
    ");
    assert!(has(&r, "SELFDESTRUCT"), "possibly-reachable block dropped: {:?}", patterns(&r));
}


// ── Regression from the third Codex finding: the value-transfer stipend ───

/// Codex: with a nonzero value the EVM adds a 2300 stipend on top of the gas
/// argument (EIP-150), so `gas: 2300` plus a value gives the callee up to
/// 4600 — enough to re-enter and write a warm slot. Not stipend-only.
#[test]
fn gas_limited_call_with_value_can_reenter() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x01          ; nonzero value: +2300 stipend
        CALLER
        PUSH2 0x08fc        ; gas 2300 → callee gets up to 4600
        CALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "4600-gas call treated as stipend-only: {:?}", patterns(&r));
}

/// Real solc 0.8.26: transfer() of a parameter, of msg.value, and of a
/// stored balance, each followed by a storage write. All safe.
#[test]
fn solc_transfer_then_write_is_not_reentrancy() {
    let r = report_hex(include_str!("fixtures/transfer_then_write.runtime.hex"));
    assert!(r.dataflow_complete);
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "transfer() misread as re-entrant: {:?}", patterns(&r));
}

/// Real solc 0.8.26: `call{value: amount, gas: 2300}` then a storage write.
#[test]
fn solc_gas_limited_value_call_is_reentrancy() {
    let r = report_hex(include_str!("fixtures/gas_limited_value_call.runtime.hex"));
    assert!(r.dataflow_complete);
    assert_eq!(severity_of(&r, "SSTORE_AFTER_CALL"), Some(Severity::High), "got {:?}", patterns(&r));
}

// ── Regressions from the third Codex review ───────────────────────────────

/// Codex: any opcode touching the flag used to count as checking it, so
/// `CALL; ISZERO; POP` passed. Transforming the flag is not a check.
#[test]
fn transformed_then_discarded_flag_is_unchecked() {
    let r = report_asm(&format!("{CALL_ALL_GAS}\nISZERO\nPOP\nSTOP"));
    assert!(has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Control: a transformed flag that reaches a branch IS a check.
#[test]
fn transformed_then_branched_flag_is_checked() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH1 0x01
        EQ                  ; ok == 1
        ISZERO
        PUSH fail
        JUMPI
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a calldata-supplied delegate target that passes through memory
/// lost its taint and was reported HIGH instead of CRITICAL.
#[test]
fn calldata_through_memory_taints_delegate_target() {
    let r = report_asm("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x04
        CALLDATALOAD        ; target from calldata ...
        PUSH1 0x80
        MSTORE              ; ... parked in memory ...
        PUSH1 0x80
        MLOAD               ; ... and read back
        GAS
        DELEGATECALL
        POP
        STOP
    ");
    assert_eq!(severity_of(&r, "DELEGATECALL"), Some(Severity::Critical), "got {:?}", patterns(&r));
}

#[test]
fn calldatacopy_taints_memory_reads() {
    let r = report_asm("
        CALLDATASIZE
        PUSH0
        PUSH1 0x80
        CALLDATACOPY        ; all of calldata into memory
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x84
        MLOAD
        GAS
        DELEGATECALL
        POP
        STOP
    ");
    assert_eq!(severity_of(&r, "DELEGATECALL"), Some(Severity::Critical), "got {:?}", patterns(&r));
}

/// Control: a target from storage, routed through memory, stays HIGH —
/// even after a calldata mapping key went through scratch space, which is
/// how solc hashes every mapping access.
#[test]
fn storage_target_through_memory_stays_high() {
    let r = report_asm("
        PUSH1 0x04
        CALLDATALOAD
        PUSH0
        MSTORE              ; mapping key in scratch: must not taint memory
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x01
        SLOAD               ; target from storage
        PUSH1 0x80
        MSTORE
        PUSH1 0x80
        MLOAD
        GAS
        DELEGATECALL
        POP
        STOP
    ");
    assert_eq!(severity_of(&r, "DELEGATECALL"), Some(Severity::High), "got {:?}", patterns(&r));
}

/// Codex: underflow used to fabricate stack items and keep going. The EVM
/// halts, so nothing after the underflow can execute.
#[test]
fn stack_underflow_halts_the_path() {
    let r = report_asm("
        ADD                 ; empty stack: halts here
        CALLER
        SELFDESTRUCT
    ");
    assert!(!has(&r, "SELFDESTRUCT"), "code after an underflow reported: {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Control: the same SELFDESTRUCT with a valid stack is reported.
#[test]
fn no_underflow_no_halt() {
    let r = report_asm("
        PUSH0
        PUSH0
        ADD
        CALLER
        SELFDESTRUCT
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

// ── Regressions from the fourth Codex review ──────────────────────────────

/// Codex: given creation bytecode, the runtime it deploys is data to the
/// constructor, so liveness skipped it — and a CRITICAL SELFDESTRUCT in the
/// deployed contract vanished while coverage still read complete. Real solc
/// init code must surface the runtime's findings.
#[test]
fn solc_init_code_reports_the_deployed_runtimes_findings() {
    let init = report_hex(include_str!("fixtures/destructible.init.hex"));
    let runtime = report_hex(include_str!("fixtures/destructible.runtime.hex"));
    assert_eq!(severity_of(&init, "SELFDESTRUCT"), Some(Severity::Critical), "got {:?}", patterns(&init));

    // Reported at its real offset within the init code, and labelled.
    let in_init = init.findings.iter().find(|f| f.pattern == "SELFDESTRUCT").unwrap();
    let in_rt = runtime.findings.iter().find(|f| f.pattern == "SELFDESTRUCT").unwrap();
    assert!(in_init.offset.unwrap() > in_rt.offset.unwrap(), "offset must be shifted into the init code");
    assert!(in_init.description.contains("deployed runtime"), "{}", in_init.description);

    let init = report_hex(include_str!("fixtures/reentrant_vault.init.hex"));
    assert!(has(&init, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&init));
}

/// The same holds for the assembler's own 13-byte deployer, for every
/// runtime fixture: wrapping must never hide a finding.
#[test]
fn wrapped_runtimes_keep_every_finding() {
    let fixtures = [
        include_str!("fixtures/reentrant_vault.runtime.hex"),
        include_str!("fixtures/unchecked_call.runtime.hex"),
        include_str!("fixtures/timestamp_gate.runtime.hex"),
        include_str!("fixtures/arbitrary_delegate.runtime.hex"),
        include_str!("fixtures/tx_origin_auth.runtime.hex"),
        include_str!("fixtures/destructible.runtime.hex"),
        include_str!("fixtures/hinsdale_receiver.runtime.hex"),
        include_str!("fixtures/gas_limited_value_call.runtime.hex"),
        include_str!("fixtures/transfer_then_write.runtime.hex"),
    ];
    for hex_text in fixtures {
        let runtime = hex::decode(hex_text.trim()).unwrap();
        let init = hinsdale::asm::wrap_deployer(&runtime).unwrap();
        let (ra, rb) = (analyze_security(&disassemble(&runtime)), analyze_security(&disassemble(&init)));
        let mut a = patterns(&ra);
        let mut b = patterns(&rb);
        a.sort();
        b.sort();
        assert_eq!(a, b, "wrapping changed the findings");
    }
}

/// Codex: DELEGATECALL runs foreign code that can call back in, so a write
/// after it is a write after an interaction.
#[test]
fn write_after_delegatecall_is_reentrancy() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH1 0x01
        SLOAD               ; implementation from storage
        GAS
        DELEGATECALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a write after a call on a path that then reverts is undone with
/// everything else, so it is not reported.
#[test]
fn write_after_call_on_a_reverting_path_is_not_reported() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        POP
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        PUSH0
        PUSH0
        REVERT              ; the write, and the call, are rolled back
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// But a path exploration loses might commit, so its write is reported:
/// for reentrancy, unknown must not read as safe.
#[test]
fn write_after_call_on_a_lost_path_is_reported() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        PUSH1 0x20
        CALLDATALOAD
        JUMP                ; unresolvable: the path's outcome is unknown
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

// ── Regressions from the fifth Codex review ───────────────────────────────

/// Codex: a write only on the branch where the call FAILED was reported, but
/// a failed call rolls back its callee and any re-entry through it.
#[test]
fn write_after_a_failed_call_is_not_reentrancy() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH ok
        JUMPI               ; jump when the call succeeded
        PUSH0               ; fallthrough: the call failed
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
    ok:
        JUMPDEST
        STOP
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "failure-only write flagged: {:?}", patterns(&r));
}

/// Control: the same write on the branch where the call SUCCEEDED is flagged.
#[test]
fn write_after_a_successful_call_is_reentrancy() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH ok
        JUMPI
        STOP                ; the call failed: nothing to do
    ok:
        JUMPDEST            ; the call succeeded
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: when the branch condition is some other function of the flag,
/// neither side's outcome is known, so both stay interactions.
#[test]
fn unknown_polarity_keeps_the_interaction() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH1 0x07
        ADD                 ; ok + 7: always nonzero, says nothing usable
        PUSH ok
        JUMPI
        STOP
    ok:
        JUMPDEST
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: one call failing does not excuse an earlier call that succeeded.
#[test]
fn a_failed_call_does_not_excuse_an_earlier_successful_one() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}      ; first call: succeeded
        {CALL_ALL_GAS}
        PUSH ok
        JUMPI
        PUSH0                                 ; second call failed ...
        PUSH0
        CALLDATALOAD
        SSTORE                                ; ... but the first still re-enters
        STOP
    ok:
        JUMPDEST
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: RJUMP / RJUMPI / RJUMPV are EOF-only. In legacy bytecode they are
/// undefined and halt like INVALID, so nothing after them runs.
#[test]
fn eof_only_opcodes_halt_legacy_code() {
    for op in [0xe0u8, 0xe1, 0xe2] {
        let r = analyze_security(&disassemble(&[0x33, op, 0xff]));   // CALLER; op; SELFDESTRUCT
        assert!(!has(&r, "SELFDESTRUCT"), "0x{op:02x} fell through: {:?}", patterns(&r));
    }
}

/// Codex: call ids were u16, so a 65,536th reachable call had none and
/// indexing it panicked — an abort under the release profile. It must
/// produce a report.
#[test]
fn more_than_65535_calls_do_not_panic() {
    let mut code = Vec::new();
    for _ in 0..65_537 {
        code.extend_from_slice(&[0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0xf1, 0x50]);
    }
    code.push(0x00);
    let r = analyze_security(&disassemble(&code));
    assert!(r.call_count >= 65_537);
    assert!(has(&r, "UNCHECKED_CALL"), "every flag here is popped");
}

/// A write between the call and the branch on its outcome is dropped on the
/// side where the call failed. Here only that side commits.
#[test]
fn write_before_the_branch_is_dropped_where_the_call_failed() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE              ; after the call, before its outcome is examined
        PUSH ok
        JUMPI
        STOP                ; call failed: commits, but nothing re-entered
    ok:
        JUMPDEST
        PUSH0
        PUSH0
        REVERT              ; call succeeded: reverts, undoing the write
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

// ── Regressions from the sixth Codex review ───────────────────────────────

/// Codex: an unresolved jump emitted DATAFLOW_INCOMPLETE while the boolean
/// still read `dataflow_complete: true`. The two must agree.
#[test]
fn incomplete_flag_agrees_with_the_finding() {
    let r = report_asm(&format!("{CALL_ALL_GAS}\nPOP\nPUSH0\nCALLDATALOAD\nJUMP"));
    assert!(r.unresolved_jumps > 0);
    assert!(has(&r, "DATAFLOW_INCOMPLETE"));
    assert!(!r.dataflow_complete, "flag says complete while the finding says incomplete");
}

/// The invariant, across every real fixture: the finding implies the flag.
#[test]
fn incomplete_finding_always_clears_the_flag() {
    for hex_text in [
        include_str!("fixtures/reentrant_vault.runtime.hex"),
        include_str!("fixtures/hinsdale_receiver.runtime.hex"),
        include_str!("fixtures/destructible.init.hex"),
        include_str!("fixtures/reentrant_vault.init.hex"),
        include_str!("fixtures/transfer_then_write.runtime.hex"),
    ] {
        let r = report_hex(hex_text);
        assert!(!has(&r, "DATAFLOW_INCOMPLETE") || !r.dataflow_complete);
    }
}

/// Codex: deployed regions were matched on length alone. Copying to memory
/// 0 and returning from 0x100 deploys other bytes, so the copied region —
/// here holding a SELFDESTRUCT — is not the deployed contract.
#[test]
fn copy_and_return_from_different_memory_is_not_deployed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH region
        PUSH0
        CODECOPY            ; region → memory 0
        PUSH1 0x02
        PUSH2 0x0100
        RETURN              ; but return memory 0x100
    region:
        .byte 0x33ff        ; CALLER SELFDESTRUCT
    ");
    assert!(!has(&r, "SELFDESTRUCT"), "undeployed bytes analysed: {:?}", patterns(&r));
}

/// Control: the same region returned from where it was copied IS deployed.
#[test]
fn copy_and_return_from_the_same_memory_is_deployed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH region
        PUSH0
        CODECOPY
        PUSH1 0x02
        PUSH0
        RETURN
    region:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

/// Control: solc's via-IR constructors copy to the free-memory pointer, a
/// non-constant offset. Lengths alone decide there; requiring a constant
/// match would drop the runtime's findings again.
#[test]
fn via_ir_constructor_shape_is_still_followed() {
    let r = report_asm("
        PUSH1 0x40
        MLOAD               ; p = free-memory pointer
        PUSH1 0x02
        PUSH region
        DUP3
        CODECOPY            ; region → memory p
        PUSH1 0x02
        SWAP1
        RETURN              ; return memory p
    region:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

// ── Regression from the seventh Codex review ──────────────────────────────

/// Codex: a runtime copied in two chunks matched no single CODECOPY, so it
/// was skipped while coverage read complete. Reconstructing arbitrary
/// chunked copies is out of scope; the gap must at least be reported.
#[test]
fn runtime_assembled_from_chunks_is_reported_unanalysed() {
    let r = report_asm("
        PUSH1 0x01
        PUSH lo
        PUSH0
        CODECOPY            ; byte 0 of the runtime
        PUSH1 0x01
        PUSH hi
        PUSH1 0x01
        CODECOPY            ; byte 1 of the runtime
        PUSH1 0x02
        PUSH0
        RETURN              ; return both: CALLER SELFDESTRUCT
    lo:
        .byte 0x33
    hi:
        .byte 0xff
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete, "an unanalysed runtime is incomplete coverage");
}

/// Control: an ordinary function return — memory written by MSTORE, no
/// CODECOPY — is not deployed code and must not trip the warning. Runtimes
/// read calldata before returning (the dispatcher checks CALLDATASIZE).
#[test]
fn ordinary_return_is_not_unanalysed_deployed_code() {
    let r = report_asm("
        CALLDATASIZE        ; dispatcher
        POP
        PUSH1 0x2a
        PUSH0
        MSTORE
        PUSH1 0x20
        PUSH0
        RETURN
    ");
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Control: a CODECOPY elsewhere in memory doesn't make an unrelated RETURN
/// "deployed code" — only a copy overlapping the returned interval does.
#[test]
fn codecopy_to_unrelated_memory_does_not_flag_a_return() {
    let r = report_asm("
        CALLDATASIZE        ; dispatcher
        POP
        PUSH1 0x02
        PUSH table
        PUSH2 0x0200
        CODECOPY            ; a data table → memory 0x200
        PUSH1 0x2a
        PUSH0
        MSTORE
        PUSH1 0x20
        PUSH0
        RETURN              ; returns memory 0..0x20: no overlap with 0x200
    table:
        .byte 0xaabb
    ");
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Codex: any transformed flag reaching a branch counted as a check, so
/// `if (ok | 1)` passed. `ok | 1` is 1 whether the call succeeded or not;
/// branching on it examines nothing.
#[test]
fn branching_on_a_constant_derived_from_the_flag_is_unchecked() {
    for (name, transform) in [
        ("ok | 1", "PUSH1 0x01\nOR"),
        ("ok + 5", "PUSH1 0x05\nADD"),
        ("ok * 0", "PUSH0\nMUL"),
        ("ok & 2", "PUSH1 0x02\nAND"),
        ("ok ^ 2", "PUSH1 0x02\nXOR"),
        ("ok == 7", "PUSH1 0x07\nEQ"),
        ("~ok", "NOT"),
        ("iszero(ok | 1)", "PUSH1 0x01\nOR\nISZERO"),
        ("(ok | 1) - 2", "PUSH1 0x01\nOR\nPUSH1 0x02\nSWAP1\nSUB"),
    ] {
        let r = report_asm(&format!("
            {CALL_ALL_GAS}
            {transform}
            PUSH fail
            JUMPI
            STOP
            {FAIL_BLOCK}
        "));
        assert!(has(&r, "UNCHECKED_CALL"), "{name}: got {:?}", patterns(&r));
    }
}

/// Storing or returning such a constant hands nobody the outcome either.
#[test]
fn storing_a_constant_derived_from_the_flag_is_unchecked() {
    let r = report_asm(&format!("{CALL_ALL_GAS}\nPUSH1 0x01\nOR\nPUSH0\nSSTORE\nSTOP"));
    assert!(has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Controls: transformations that keep the outcome still count as checks.
#[test]
fn outcome_preserving_transforms_are_checked() {
    for (name, transform) in [
        ("ok == 1", "PUSH1 0x01\nEQ\nISZERO"),
        ("ok == 0", "PUSH0\nEQ"),
        ("ok & 1", "PUSH1 0x01\nAND\nISZERO"),
        ("ok ^ 1", "PUSH1 0x01\nXOR"),
        ("ok | 0", "PUSH0\nOR\nISZERO"),
        ("ok * 3", "PUSH1 0x03\nMUL\nISZERO"),
        ("ok + 0", "PUSH0\nADD\nISZERO"),
    ] {
        let r = report_asm(&format!("
            {CALL_ALL_GAS}
            {transform}
            PUSH fail
            JUMPI
            STOP
            {FAIL_BLOCK}
        "));
        assert!(!has(&r, "UNCHECKED_CALL"), "{name}: got {:?}", patterns(&r));
    }
}

/// Control: an unrecognised transformation still counts as a check — the
/// detector must not guess that unusual but valid code ignores the result.
#[test]
fn unrecognised_transform_is_still_checked() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        CALLVALUE
        ADD                 ; ok + msg.value: not a constant
        ISZERO
        PUSH fail
        JUMPI
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Codex: reentrancy findings were grouped by searching the groups built so
/// far, quadratic in the number of written slots. Every write after the call
/// must still get exactly one finding.
#[test]
fn many_writes_after_a_call_each_get_one_finding() {
    let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x5a, 0xf1, 0x50]; // CALL(gas); POP
    const WRITES: usize = 20_000;
    for _ in 0..WRITES {
        code.extend_from_slice(&[0x5f, 0x5f, 0x55]); // SSTORE(0, 0)
    }
    code.push(0x00);
    let r = analyze_security(&disassemble(&code));
    let reports: Vec<_> = r.findings.iter().filter(|f| f.pattern == "SSTORE_AFTER_CALL").collect();
    assert_eq!(reports.len(), WRITES);
}

// ── Regressions from the ninth Codex review ───────────────────────────────

/// Codex: init code that builds its runtime with MSTORE and returns it had
/// no CODECOPY to match, so the runtime — here CALLER; SELFDESTRUCT — was
/// neither analysed nor reported, and coverage read complete.
#[test]
fn runtime_built_with_mstore_is_reported_unanalysed() {
    let r = report_asm("
        PUSH32 0x33ff000000000000000000000000000000000000000000000000000000000000
        PUSH0
        MSTORE
        PUSH1 0x02
        PUSH0
        RETURN
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete, "an unanalysed runtime is incomplete coverage");
}

/// Same gap when the runtime is fetched from another contract and returned
/// with a computed length — the metamorphic-contract shape.
#[test]
fn runtime_fetched_with_extcodecopy_is_reported_unanalysed() {
    let r = report_asm("
        CALLER
        EXTCODESIZE
        PUSH0
        PUSH0
        CALLER
        EXTCODECOPY
        CALLER
        EXTCODESIZE
        PUSH0
        RETURN
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Control: returning nothing deploys nothing.
#[test]
fn empty_return_is_not_unanalysed_deployed_code() {
    let r = report_asm("
        PUSH0
        PUSH0
        RETURN
    ");
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Control: real compiler output — every fixture, as runtime and as init
/// code — is fully explained: runtimes read calldata before returning, and
/// constructors return a single CODECOPY.
#[test]
fn compiled_fixtures_have_no_unanalysed_deploys() {
    for (name, hex_text) in [
        ("arbitrary_delegate.runtime", include_str!("fixtures/arbitrary_delegate.runtime.hex")),
        ("destructible.init", include_str!("fixtures/destructible.init.hex")),
        ("destructible.runtime", include_str!("fixtures/destructible.runtime.hex")),
        ("gas_limited_value_call.runtime", include_str!("fixtures/gas_limited_value_call.runtime.hex")),
        ("hinsdale_receiver.runtime", include_str!("fixtures/hinsdale_receiver.runtime.hex")),
        ("array_ctor_legacy.init", include_str!("fixtures/array_ctor_legacy.init.hex")),
        ("array_ctor_via_ir.init", include_str!("fixtures/array_ctor_via_ir.init.hex")),
        ("immutables_legacy.init", include_str!("fixtures/immutables_legacy.init.hex")),
        ("immutables_via_ir.init", include_str!("fixtures/immutables_via_ir.init.hex")),
        ("reentrant_vault.init", include_str!("fixtures/reentrant_vault.init.hex")),
        ("reentrant_vault.runtime", include_str!("fixtures/reentrant_vault.runtime.hex")),
        ("timestamp_gate.runtime", include_str!("fixtures/timestamp_gate.runtime.hex")),
        ("transfer_then_write.runtime", include_str!("fixtures/transfer_then_write.runtime.hex")),
        ("tx_origin_auth.runtime", include_str!("fixtures/tx_origin_auth.runtime.hex")),
        ("unchecked_call.runtime", include_str!("fixtures/unchecked_call.runtime.hex")),
    ] {
        let r = report_hex(hex_text);
        assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "{name}: got {:?}", patterns(&r));
    }
}

/// "Read calldata" is per path: a calldata read on one branch must not hide
/// a calldata-free path to the same RETURN. Both branch orders, since the
/// order paths are explored in decides which one reaches the join first.
#[test]
fn calldata_read_on_one_branch_does_not_cover_the_other() {
    for (name, read_when) in [("read on fall-through", "ISZERO"), ("read when jumping", "")] {
        let r = report_asm(&format!("
            CALLVALUE
            {read_when}
            PUSH join
            JUMPI
            CALLDATASIZE
            POP
        join:
            JUMPDEST
            PUSH1 0x2a
            PUSH0
            MSTORE
            PUSH1 0x20
            PUSH0
            RETURN
        "));
        assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "{name}: got {:?}", patterns(&r));
    }
}

/// A same-length CODECOPY to different memory doesn't explain a return:
/// the bytes handed back at 0 were built with MSTORE, not copied.
#[test]
fn same_length_copy_elsewhere_does_not_explain_a_return() {
    let r = report_asm("
        PUSH1 0x02
        PUSH table
        PUSH2 0x0200
        CODECOPY            ; 2 bytes → memory 0x200
        PUSH32 0x33ff000000000000000000000000000000000000000000000000000000000000
        PUSH0
        MSTORE
        PUSH1 0x02
        PUSH0
        RETURN              ; 2 bytes from memory 0, built by MSTORE
    table:
        .byte 0xaabb
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
}

// ── Regressions from the tenth Codex review ───────────────────────────────

/// Codex: CREATE and CREATE2 run the new contract's init code, which can
/// call back in before they return, but were not interactions — a write
/// after them was never reported.
#[test]
fn write_after_contract_creation_is_reentrancy() {
    for (name, create) in [("CREATE", "PUSH1 0x20\nPUSH0\nPUSH0\nCREATE"),
                           ("CREATE2", "PUSH0\nPUSH1 0x20\nPUSH0\nPUSH0\nCREATE2")] {
        let r = report_asm(&format!("
            PUSH0
            CALLDATALOAD        ; init code from the caller
            PUSH0
            MSTORE
            {create}
            PUSH0
            SSTORE              ; record the new address
            STOP
        "));
        assert!(has(&r, "SSTORE_AFTER_CALL"), "{name}: got {:?}", patterns(&r));
        let f = r.findings.iter().find(|f| f.pattern == "SSTORE_AFTER_CALL").unwrap();
        assert!(f.description.contains("contract creation"), "{}", f.description);
    }
}

/// Control: a write before the creation is not reentrancy, and the created
/// address is not a success flag to be "checked".
#[test]
fn write_before_contract_creation_is_not_reentrancy() {
    let r = report_asm("
        PUSH1 0x01
        PUSH0
        SSTORE
        PUSH1 0x20
        PUSH0
        PUSH0
        CREATE
        POP
        STOP
    ");
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Codex: call ids are per instruction, so in a loop a later iteration's
/// failure erased the earlier, successful iteration's interaction and the
/// write after it. Here iteration 1 succeeds and writes; iteration 2 fails
/// and the loop exits, committing.
#[test]
fn a_later_failed_iteration_does_not_erase_an_earlier_successful_one() {
    let r = report_asm(&format!("
    top:
        JUMPDEST
        {CALL_ALL_GAS}
        ISZERO
        PUSH done
        JUMPI               ; this iteration's call failed → exit
        PUSH1 0x01
        PUSH0
        SSTORE              ; write after a successful call
        PUSH top
        JUMP
    done:
        JUMPDEST
        STOP
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: copies and returns were matched across all paths, so a copy on
/// one constructor path explained a same-sized, MSTORE-built return on
/// another, and the latter went unreported.
#[test]
fn a_copy_on_one_path_does_not_explain_a_return_on_another() {
    let r = report_asm("
        CALLVALUE
        PUSH built
        JUMPI
        PUSH1 0x02
        PUSH runtime
        PUSH0
        CODECOPY            ; path A: copy a harmless runtime
        PUSH1 0x02
        PUSH0
        RETURN
    built:
        JUMPDEST
        PUSH32 0x33ff000000000000000000000000000000000000000000000000000000000000
        PUSH0
        MSTORE              ; path B: build CALLER; SELFDESTRUCT
        PUSH1 0x02
        PUSH0
        RETURN
    runtime:
        .byte 0x0000
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

// ── Regressions from the eleventh Codex review ────────────────────────────

/// Codex: call ids are per instruction, so in a loop the first iteration's
/// check marked the id used and a later iteration discarding its own result
/// went unreported. The marker on the stack makes iteration 1 check and
/// iteration 2 discard, deterministically.
#[test]
fn a_later_iteration_discarding_its_result_is_unchecked() {
    let r = report_asm(&format!("
        PUSH0               ; marker: 0 on the first iteration
    top:
        JUMPDEST
        {CALL_ALL_GAS}
        SWAP1               ; [ok, marker]
        PUSH later
        JUMPI               ; later iterations → discard
        ISZERO              ; first iteration: checked
        PUSH fail
        JUMPI
        PUSH1 0x01
        PUSH top
        JUMP
    later:
        JUMPDEST
        POP                 ; this iteration's result is discarded
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// The reverse: the first iteration discards, the second checks.
#[test]
fn an_earlier_iteration_discarding_its_result_is_unchecked() {
    let r = report_asm(&format!("
        PUSH0
    top:
        JUMPDEST
        {CALL_ALL_GAS}
        SWAP1
        PUSH later
        JUMPI
        POP                 ; first iteration: discarded
        PUSH1 0x01
        PUSH top
        JUMP
    later:
        JUMPDEST
        ISZERO              ; second iteration: checked
        PUSH fail
        JUMPI
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Control: every iteration checking its result is checked.
#[test]
fn every_iteration_checking_its_result_is_checked() {
    let r = report_asm(&format!("
        PUSH0
    top:
        JUMPDEST
        {CALL_ALL_GAS}
        SWAP1
        PUSH later
        JUMPI
        ISZERO
        PUSH fail
        JUMPI
        PUSH1 0x01
        PUSH top
        JUMP
    later:
        JUMPDEST
        ISZERO
        PUSH fail
        JUMPI
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a failed creation (address 0) rolled back its constructor and any
/// re-entry, but stayed an interaction, so a write on the failure branch was
/// reported as reentrancy.
#[test]
fn write_after_a_failed_creation_is_not_reentrancy() {
    let r = report_asm("
        PUSH1 0x20
        PUSH0
        PUSH0
        CREATE
        ISZERO
        PUSH failed
        JUMPI
        STOP
    failed:
        JUMPDEST
        PUSH1 0x01
        PUSH0
        SSTORE              ; only when the creation failed
        STOP
    ");
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: a write after a successful creation still is.
#[test]
fn write_after_a_successful_creation_is_reentrancy() {
    let r = report_asm("
        PUSH1 0x20
        PUSH0
        PUSH0
        CREATE
        DUP1
        ISZERO
        PUSH failed
        JUMPI
        PUSH0
        SSTORE              ; store the new address
        STOP
    failed:
        JUMPDEST
        PUSH0
        PUSH0
        REVERT
    ");
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: CODECOPY pads with zeros past the end of the code, but a copied
/// region running off the end was dropped, so its runtime — here CALLER;
/// SELFDESTRUCT then padding — went unanalysed while coverage read complete.
#[test]
fn copy_past_the_end_of_the_code_is_analysed_padded() {
    let r = report_asm("
        PUSH1 0x04
        PUSH runtime
        PUSH0
        CODECOPY            ; 2 bytes of code + 2 bytes of zero padding
        PUSH1 0x04
        PUSH0
        RETURN
    runtime:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// A padded region too long to rebuild is reported, not dropped.
#[test]
fn oversized_padded_copy_is_reported_unanalysed() {
    let r = report_asm("
        PUSH3 0x050000
        PUSH runtime
        PUSH0
        CODECOPY
        PUSH3 0x050000
        PUSH0
        RETURN
    runtime:
        .byte 0x33ff
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Control: an earlier iteration's result still on the stack when the call
/// runs again is not discarded yet — here both are checked after the loop.
#[test]
fn an_earlier_result_kept_on_the_stack_and_checked_later_is_checked() {
    let r = report_asm(&format!("
        PUSH0
    top:
        JUMPDEST
        {CALL_ALL_GAS}
        SWAP1
        PUSH later
        JUMPI
        PUSH1 0x01          ; first iteration: keep the result on the stack
        PUSH top
        JUMP
    later:
        JUMPDEST            ; [ok1, ok2]
        ISZERO
        PUSH fail
        JUMPI               ; check ok2
        ISZERO
        PUSH fail
        JUMPI               ; check ok1
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "UNCHECKED_CALL"), "got {:?}", patterns(&r));
}

// ── Regressions from the twelfth Codex review ─────────────────────────────

/// Codex: `ok % 1` is 0 whatever the call did, but fell outside the table of
/// known transforms and counted as a check. Transforms with a constant
/// operand are now evaluated on both outcomes, so every constant result is
/// caught, not only the listed ones.
#[test]
fn transforms_with_equal_results_on_both_outcomes_are_unchecked() {
    for (name, transform) in [
        ("ok % 1", "PUSH1 0x01\nSWAP1\nMOD"),
        ("ok / 2", "PUSH1 0x02\nSWAP1\nDIV"),
        ("ok >> 1", "PUSH1 0x01\nSHR"),
        ("ok < 5", "PUSH1 0x05\nSWAP1\nLT"),
        ("ok ** 0", "PUSH0\nSWAP1\nEXP"),
        ("byte(0, ok)", "PUSH0\nBYTE"),
        ("ok - 7", "PUSH1 0x07\nSWAP1\nSUB"),
    ] {
        let r = report_asm(&format!("
            {CALL_ALL_GAS}
            {transform}
            PUSH fail
            JUMPI
            STOP
            {FAIL_BLOCK}
        "));
        assert!(has(&r, "UNCHECKED_CALL"), "{name}: got {:?}", patterns(&r));
    }
}

/// Controls: transforms whose results differ by outcome are still checks,
/// whichever operand the flag is.
#[test]
fn evaluated_transforms_that_keep_the_outcome_are_checked() {
    for (name, transform) in [
        ("ok % 2", "PUSH1 0x02\nSWAP1\nMOD\nISZERO"),
        ("ok < 1", "PUSH1 0x01\nSWAP1\nLT"),
        ("1 - ok", "PUSH1 0x01\nSUB"),
        ("ok << 3", "PUSH1 0x03\nSHL\nISZERO"),
        ("byte(31, ok)", "PUSH1 0x1f\nBYTE\nISZERO"),
        ("2 ** ok", "PUSH1 0x02\nEXP\nPUSH1 0x01\nEQ"),
        ("ok * 3 == 0", "PUSH1 0x03\nMUL\nPUSH0\nEQ"),
    ] {
        let r = report_asm(&format!("
            {CALL_ALL_GAS}
            {transform}
            PUSH fail
            JUMPI
            STOP
            {FAIL_BLOCK}
        "));
        assert!(!has(&r, "UNCHECKED_CALL"), "{name}: got {:?}", patterns(&r));
    }
}

/// Codex: with two equal-length copies to the same memory, RETURN matched
/// the first remembered copy, not the one that overwrote it. Here the
/// harmless first copy is overwritten by CALLER; SELFDESTRUCT.
#[test]
fn the_last_copy_into_returned_memory_is_the_one_analysed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH harmless
        PUSH0
        CODECOPY
        PUSH1 0x02
        PUSH evil
        PUSH0
        CODECOPY            ; overwrites the first copy
        PUSH1 0x02
        PUSH0
        RETURN
    harmless:
        .byte 0x0000
    evil:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

/// An external bulk write over the copied runtime replaces it: what is
/// returned is no longer this code, so it is a gap, not the stale copy.
#[test]
fn a_copy_overwritten_by_external_data_is_not_analysed_as_deployed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH runtime
        PUSH0
        CODECOPY
        PUSH1 0x02
        PUSH0
        PUSH0
        CALLER
        EXTCODECOPY         ; overwrite it with another contract's code
        PUSH1 0x02
        PUSH0
        RETURN
    runtime:
        .byte 0x0000
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Codex: a copy from code offset 2^64 - 1 is a valid, zero-padded runtime,
/// but computing its end overflowed and aborted the analysis.
#[test]
fn copy_from_the_largest_offset_does_not_overflow() {
    let r = report_asm("
        PUSH1 0x01
        PUSH8 0xffffffffffffffff
        PUSH0
        CODECOPY
        PUSH1 0x01
        PUSH0
        RETURN
    ");
    assert!(r.dataflow_complete);
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
}

/// Codex: growing the stack past 1024 items is an exceptional halt that
/// reverts the frame, but it was treated as lost exploration, which commits
/// pending writes — here a write after a call, then 1024 pushes.
#[test]
fn stack_overflow_reverts_pending_writes() {
    let pushes = "PUSH0\n".repeat(1025);           // one past the limit
    let r = report_asm(&format!("
        {CALL_ALL_GAS}
        POP
        PUSH1 0x01
        PUSH0
        SSTORE              ; after the call
        {pushes}
        STOP
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete, "an overflow is a revert, not lost coverage");
}

/// Control: an overwritten copy is not analysed. Here the dangerous runtime
/// is copied first and then overwritten by a harmless one.
#[test]
fn an_overwritten_copy_is_not_analysed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH evil
        PUSH0
        CODECOPY
        PUSH1 0x02
        PUSH harmless
        PUSH0
        CODECOPY            ; overwrites CALLER; SELFDESTRUCT
        PUSH1 0x02
        PUSH0
        RETURN
    harmless:
        .byte 0x0000
    evil:
        .byte 0x33ff
    ");
    assert!(!has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

/// With memory offsets unknown (copies to the free-memory pointer), which
/// copy landed last cannot be told, so every candidate is analysed.
#[test]
fn every_copy_that_could_fill_an_unknown_interval_is_analysed() {
    let r = report_asm("
        PUSH1 0x02
        PUSH harmless
        PUSH1 0x40
        MLOAD
        CODECOPY            ; to the free-memory pointer
        PUSH1 0x02
        PUSH evil
        PUSH1 0x40
        MLOAD
        CODECOPY            ; to the free-memory pointer again
        PUSH1 0x02
        PUSH1 0x40
        MLOAD
        RETURN
    harmless:
        .byte 0x0000
    evil:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

// ── Regressions from the thirteenth Codex review ──────────────────────────

/// Codex: an MSTORE over a copied runtime was ignored, so copying STOP; STOP
/// and patching in CALLER; SELFDESTRUCT read as a complete analysis of the
/// harmless original.
#[test]
fn patching_opcodes_into_a_copied_runtime_is_reported() {
    let r = report_asm("
        PUSH1 0x02
        PUSH runtime
        PUSH0
        CODECOPY            ; STOP; STOP → memory 0
        PUSH32 0x33ff000000000000000000000000000000000000000000000000000000000000
        PUSH0
        MSTORE              ; overwrite both opcodes
        PUSH1 0x02
        PUSH0
        RETURN
    runtime:
        .byte 0x0000
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Control: solc fills an immutable by writing exactly over a PUSH32
/// operand of the copied runtime. Instructions are unchanged, so the copy
/// is still what is analysed, completely.
#[test]
fn filling_an_immutable_keeps_the_copy_analysed() {
    // runtime: PUSH32 <placeholder>; POP; STOP  — 35 bytes, operand at 1..33
    let r = report_asm(&format!("
        PUSH1 0x23
        PUSH runtime
        PUSH0
        CODECOPY
        CALLER
        PUSH1 0x01
        MSTORE              ; the immutable's value over the operand
        PUSH1 0x23
        PUSH0
        RETURN
    runtime:
        .byte 0x7f{}5000
    ", "00".repeat(32)));
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// An MSTORE8 onto an opcode byte changes an instruction.
#[test]
fn a_single_byte_written_onto_an_opcode_is_reported() {
    let r = report_asm(&format!("
        PUSH1 0x23
        PUSH runtime
        PUSH0
        CODECOPY
        PUSH1 0xff
        PUSH1 0x21
        MSTORE8             ; byte 0x21 is POP: now SELFDESTRUCT
        PUSH1 0x23
        PUSH0
        RETURN
    runtime:
        .byte 0x7f{}5000
    ", "00".repeat(32)));
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
}

/// Codex: a bulk write to an unknown place after the copy may have replaced
/// it, but the copy was still taken as the deployed runtime, completely.
#[test]
fn a_bulk_write_to_an_unknown_place_after_the_copy_is_reported() {
    let r = report_asm("
        PUSH1 0x02
        PUSH runtime
        PUSH0
        CODECOPY
        RETURNDATASIZE
        PUSH0
        PUSH1 0x40
        MLOAD
        RETURNDATACOPY      ; destination unknown
        PUSH1 0x02
        PUSH0
        RETURN
    runtime:
        .byte 0x0000
    ");
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Control: a copy to the free-memory pointer is not touched by writes to
/// the scratch space or the pointer below 0x80 — the via-IR shape.
#[test]
fn low_memory_writes_do_not_touch_a_free_pointer_copy() {
    let r = report_asm("
        PUSH1 0x02
        PUSH runtime
        PUSH1 0x40
        MLOAD
        CODECOPY            ; to the free-memory pointer
        PUSH1 0xa0
        PUSH1 0x40
        MSTORE              ; bump the pointer
        PUSH1 0x02
        PUSH1 0x40
        MLOAD
        RETURN
    runtime:
        .byte 0x0000
    ");
    assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Codex: TSTORE after an external call fell through the generic handler,
/// so a post-call transient update — visible to a re-entrant call for the
/// rest of the transaction — went unreported.
#[test]
fn transient_write_after_a_call_is_reentrancy() {
    let r = report_asm(&format!("
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        CALLDATALOAD
        PUSH0
        TSTORE
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
    let f = r.findings.iter().find(|f| f.pattern == "SSTORE_AFTER_CALL").unwrap();
    assert!(f.title.contains("TSTORE"), "{}", f.title);
}

/// Control: OpenZeppelin's ReentrancyGuardTransient — TLOAD the keccak slot,
/// require not entered, TSTORE 1, call, TSTORE 0 — is a guard release.
#[test]
fn releasing_a_transient_guard_is_not_reentrancy() {
    let slot = "0x9b779b17422d0df92223018b32b4d1fa46e071723d6817e2486d003becc55f00";
    let r = report_asm(&format!("
        PUSH32 {slot}
        TLOAD
        PUSH fail
        JUMPI               ; already entered → revert
        PUSH1 0x01
        PUSH32 {slot}
        TSTORE              ; entered
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        PUSH32 {slot}
        TSTORE              ; released
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Transient and persistent storage are separate: a TSTORE "guard" at slot 2
/// does not excuse an SSTORE to slot 2 after the call.
#[test]
fn a_transient_guard_does_not_excuse_a_storage_write_at_the_same_slot() {
    let r = report_asm(&format!("
        PUSH1 0x02
        TLOAD
        PUSH fail
        JUMPI
        PUSH1 0x01
        PUSH1 0x02
        TSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH0
        PUSH1 0x02
        SSTORE              ; storage slot 2, not the transient guard
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// A 2300-gas stipend rules out re-entry that writes storage, not re-entry
/// that writes transient storage (TSTORE costs 100). In code that uses
/// TSTORE, a stipend call is an interaction.
#[test]
fn stipend_call_can_reenter_when_the_code_uses_tstore() {
    let r = report_asm(&format!("
        CALLVALUE
        PUSH other
        JUMPI               ; a reachable path uses transient storage
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        CALLER
        PUSH2 0x08fc        ; 2300 gas
        CALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    other:
        JUMPDEST
        PUSH1 0x01
        PUSH0
        TSTORE              ; transient storage used elsewhere
        STOP
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Real solc 0.8.26 (optimizer on, 200 runs, cancun) init code, both
/// codegens, for contracts with immutables. Filling an immutable writes over
/// the copied runtime with MSTORE — legacy at `add(0, k)`, via-IR at
/// `add(p, k)` from the free-memory pointer — and must neither hide the
/// runtime's findings nor make coverage incomplete.
///
///   contract Imm {
///       address public immutable owner;
///       uint256 public immutable fee;
///       constructor(uint256 f) { owner = msg.sender; fee = f; }
///       function kill() external { require(msg.sender == owner); selfdestruct(payable(owner)); }
///   }
///
///   contract Arr {        // also ABI-decodes a dynamic array in a loop
///       address public immutable owner;
///       uint256[] public xs;
///       constructor(uint256[] memory a, string memory name) {
///           owner = msg.sender;
///           for (uint256 i = 0; i < a.length; i++) xs.push(a[i] * 2);
///           emit Named(name);
///       }
///       event Named(string);
///       function pay(address to) external {
///           (bool ok,) = to.call{value: 1}(""); require(ok); xs.push(1);
///       }
///   }
#[test]
fn solc_constructors_filling_immutables_stay_complete() {
    for (name, hex_text, expect) in [
        ("Imm legacy", include_str!("fixtures/immutables_legacy.init.hex"), "SELFDESTRUCT"),
        ("Imm via-IR", include_str!("fixtures/immutables_via_ir.init.hex"), "SELFDESTRUCT"),
        ("Arr legacy", include_str!("fixtures/array_ctor_legacy.init.hex"), "SSTORE_AFTER_CALL"),
        ("Arr via-IR", include_str!("fixtures/array_ctor_via_ir.init.hex"), "SSTORE_AFTER_CALL"),
    ] {
        let r = report_hex(hex_text);
        assert!(has(&r, expect), "{name}: runtime finding lost: {:?}", patterns(&r));
        assert!(!has(&r, "DEPLOYED_NOT_ANALYZED"), "{name}: got {:?}", patterns(&r));
        assert!(r.dataflow_complete, "{name}: coverage incomplete");
    }
}

// ── Regressions from the fourteenth Codex review ──────────────────────────

/// Codex: the stipend rule looked for TSTORE anywhere in the bytes, so an
/// unreachable TSTORE turned a 2300-gas call into a reentrancy finding.
#[test]
fn unreachable_tstore_does_not_affect_the_stipend_rule() {
    let r = report_asm(&format!("
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        PUSH0
        CALLER
        PUSH2 0x08fc        ; 2300 gas
        CALL
        {REQUIRE_SUCCESS}
        PUSH0
        PUSH0
        CALLDATALOAD
        SSTORE
        STOP
        {FAIL_BLOCK}
    unreachable:
        JUMPDEST            ; no jump reaches this
        PUSH1 0x01
        PUSH0
        TSTORE
        STOP
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a slot read and discarded (`SLOAD; POP`) counted as a guard's
/// entry check, so a different constant written to it after the call was
/// excused as a guard release. Nothing stops re-entry here.
#[test]
fn a_read_that_decides_nothing_is_not_a_guard_check() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        POP                 ; read, then ignored
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; not a guard release: nothing was checked
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: a read that decides a branch through a comparison and a mask —
/// as packed storage does — is the entry check.
#[test]
fn a_masked_and_compared_read_is_a_guard_check() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH1 0xff
        AND
        PUSH1 0x02
        EQ
        PUSH fail
        JUMPI               ; entered → revert
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; released
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: wide slot keys were compared by a 64-bit hash, so a collision
/// could pass one slot off as another. Distinct wide values must never be
/// the same slot, here even when they differ only in the last bit.
#[test]
fn nearly_equal_wide_slots_are_different_slots() {
    let a = format!("0x{}00", "ab".repeat(31));
    let b = format!("0x{}01", "ab".repeat(31));
    let r = report_asm(&format!("
        PUSH32 {a}
        SLOAD
        PUSH fail
        JUMPI
        PUSH1 0x02
        PUSH32 {a}
        SSTORE              ; guard on slot a
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH32 {b}
        SSTORE              ; slot b: not the guard
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Codex: a CALLDATACOPY over a copied runtime removed the copy, and since
/// CALLDATACOPY also reads calldata, the return then fell through every
/// check: neither analysed nor reported.
#[test]
fn a_calldatacopy_over_the_copy_is_reported() {
    let r = report_asm("
        PUSH1 0x02
        PUSH runtime
        PUSH0
        CODECOPY
        PUSH1 0x01
        PUSH0
        PUSH0
        CALLDATACOPY        ; overwrite byte 0 with calldata (or zero padding)
        PUSH1 0x02
        PUSH0
        RETURN
    runtime:
        .byte 0x33ff
    ");
    assert!(has(&r, "SELFDESTRUCT"), "still analysed as copied: {:?}", patterns(&r));
    assert!(has(&r, "DEPLOYED_NOT_ANALYZED"), "got {:?}", patterns(&r));
    assert!(!r.dataflow_complete);
}

/// Codex: a deployed region that init code also partly executes (a shared
/// helper) was skipped entirely, hiding its other blocks' findings.
#[test]
fn a_region_partly_run_by_init_code_is_still_analysed() {
    let r = report_asm("
        PUSH back
        PUSH helper
        JUMP                ; init calls a helper that lies in the runtime
    back:
        JUMPDEST
        PUSH1 0x05
        PUSH runtime
        PUSH0
        CODECOPY
        PUSH1 0x05
        PUSH0
        RETURN
    runtime:
        .byte 0x33ff        ; CALLER; SELFDESTRUCT — never run by init
    helper:
        JUMPDEST
        JUMP                ; returns to `back`
    ");
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

/// Code the constructor runs and also deploys is analysed in both roles,
/// but a finding at one place is reported once.
#[test]
fn a_shared_helper_finding_is_reported_once() {
    let r = report_asm("
        PUSH back
        PUSH helper
        JUMP
    back:
        JUMPDEST
        PUSH1 0x06
        PUSH helper
        PUSH0
        CODECOPY
        PUSH1 0x06
        PUSH0
        RETURN
    helper:
        JUMPDEST
        TIMESTAMP
        ISZERO              ; a timestamp comparison, run by both
        POP
        JUMP
        STOP
    ");
    let n = r.findings.iter().filter(|f| f.pattern == "TIMESTAMP_DEPENDENCY").count();
    assert_eq!(n, 1, "got {:?}", patterns(&r));
}

// ── Regressions from the fifteenth Codex review ───────────────────────────

/// Assemble without jump validation: for init code embedding a runtime
/// whose jumps are relative to the runtime, not to the init code.
fn report_asm_unchecked(src: &str) -> SecurityReport {
    let code = assemble_unchecked(src).expect("test program failed to assemble").bytecode;
    analyze_security(&disassemble(&code))
}

/// Runtime: PUSH32 <immutable> ; PUSH2 0x0026 ; JUMPI ; STOP ;
///          JUMPDEST ; CALLER ; SELFDESTRUCT          (41 bytes)
/// The branch to SELFDESTRUCT is taken only if the immutable is nonzero.
fn immutable_gated_selfdestruct(patch: &str) -> String {
    format!("
        PUSH1 0x29
        PUSH runtime
        PUSH0
        CODECOPY
        {patch}
        PUSH1 0x29
        PUSH0
        RETURN
    runtime:
        .byte 0x7f{}61002657005b33ff
    ", "00".repeat(32))
}

/// Codex: an immutable patched into a PUSH operand was analysed as its zero
/// placeholder, so a branch it controls was pruned — here hiding a
/// SELFDESTRUCT — while coverage read complete.
#[test]
fn a_branch_on_a_patched_immutable_is_explored_both_ways() {
    let r = report_asm_unchecked(&immutable_gated_selfdestruct("
        CALLER
        PUSH1 0x01
        MSTORE              ; fill the immutable (operand bytes 1..33)
    "));
    assert!(has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
    assert!(r.dataflow_complete);
}

/// Control: without the patch the operand really is zero, the branch is
/// never taken, and the SELFDESTRUCT is dead code.
#[test]
fn an_unpatched_zero_operand_still_prunes_its_branch() {
    let r = report_asm_unchecked(&immutable_gated_selfdestruct(""));
    assert!(!has(&r, "SELFDESTRUCT"), "got {:?}", patterns(&r));
}

/// Codex: comparing a slot's value with itself (`SLOAD; DUP1; EQ`) is
/// always true; branching on it checks nothing, so it must not make the slot
/// a guard and excuse the write after the call.
#[test]
fn a_tautological_check_is_not_a_guard_check() {
    for (name, check) in [
        ("x == x", "DUP1\nEQ\nISZERO"),
        ("x * 0", "PUSH0\nMUL"),
        ("x < 0", "PUSH0\nSWAP1\nLT"),
        ("x % 1", "PUSH1 0x01\nSWAP1\nMOD"),
    ] {
        let r = report_asm(&format!("
            PUSH1 0x02
            SLOAD
            {check}
            PUSH fail
            JUMPI           ; never taken: decides nothing
            PUSH1 0x02
            PUSH1 0x02
            SSTORE
            {CALL_ALL_GAS} {REQUIRE_SUCCESS}
            PUSH1 0x01
            PUSH1 0x02
            SSTORE          ; not a guard release
            STOP
            {FAIL_BLOCK}
        "));
        assert!(has(&r, "SSTORE_AFTER_CALL"), "{name}: got {:?}", patterns(&r));
    }
}

// ── Regressions from the sixteenth Codex review ───────────────────────────

/// Codex: a branch on the guard slot counted as the entry check even when
/// both sides rejoin before the call — nothing is blocked — so the write
/// after the call was excused as a guard release.
#[test]
fn a_check_whose_sides_rejoin_is_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH join
        JUMPI               ; both sides continue to `join`
    join:
        JUMPDEST
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; not a guard release
        STOP
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: a check whose failing side reverts through an internal helper
/// (as solc's error encoding does: call a helper, return, then REVERT)
/// still blocks re-entry, so the release is excused.
#[test]
fn a_check_that_reverts_through_a_helper_is_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH1 0x02
        EQ
        ISZERO
        PUSH ok
        JUMPI               ; not entered → continue
        PUSH back
        PUSH encode
        JUMP                ; entered: encode the error, then revert
    back:
        JUMPDEST
        PUSH0
        PUSH0
        REVERT
    encode:
        JUMPDEST
        JUMP                ; return to `back`
    ok:
        JUMPDEST
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; released
        STOP
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// A check whose blocking side makes an external call before reverting
/// does not stop anything: the callee runs regardless.
#[test]
fn a_check_whose_blocking_side_calls_out_is_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH entered
        JUMPI
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE
        STOP
    entered:
        JUMPDEST
        {CALL_ALL_GAS}
        POP
        STOP                ; 'entered' still gets somewhere
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// Control: `if (entered) return;` blocks re-entry too — the re-entrant
/// call does nothing — so it is a guard although its other side succeeds.
#[test]
fn an_early_return_check_is_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH1 0x02
        EQ
        PUSH entered
        JUMPI
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE              ; released
        STOP
    entered:
        JUMPDEST
        STOP                ; return early
        {FAIL_BLOCK}
    "));
    assert!(!has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}

/// If the blocking side leaves the analysis's sight (an unresolvable jump),
/// whether it reaches a call is unknown, so the check is not trusted.
#[test]
fn a_check_whose_blocking_side_is_lost_is_not_a_guard() {
    let r = report_asm(&format!("
        PUSH1 0x02
        SLOAD
        PUSH entered
        JUMPI
        PUSH1 0x02
        PUSH1 0x02
        SSTORE
        {CALL_ALL_GAS} {REQUIRE_SUCCESS}
        PUSH1 0x01
        PUSH1 0x02
        SSTORE
        STOP
    entered:
        JUMPDEST
        PUSH0
        CALLDATALOAD
        JUMP                ; unresolvable
        {FAIL_BLOCK}
    "));
    assert!(has(&r, "SSTORE_AFTER_CALL"), "got {:?}", patterns(&r));
}
