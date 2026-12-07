// src/dataflow.rs — Abstract interpretation for the security analyzer
//
// The pattern detectors in security.rs originally scanned instructions in file
// order with fixed look-back windows. Compiled code is not laid out in
// execution order, so those windows both missed real bugs (a textbook
// reentrancy scored risk 0) and invented fake ones (opcode bytes inside the
// CBOR metadata tail were reported as CREATE2). This module answers the two
// questions they actually needed:
//
//   1. Which bytes can execute at all?          → `live`
//   2. Where do values flow along real paths?   → `calls`, `reentrancy`, ...
//
// Abstract domain
// ---------------
// Each stack slot holds one of:
//   Const(n)   a PUSH immediate that fits in 64 bits — enough for every jump
//              target, so return addresses pushed before an internal call are
//              tracked and "computed" return jumps resolve
//   Le(n)      some value known to be ≤ n (comparison results, masks)
//   ZeroTest   the result of ISZERO: 0 or 1
//   TransferGas(c)  ZeroTest × c — solc's `transfer`/`send` gas, iszero(v) × 2300
//   Gas        the result of GAS — a call forwarding everything
//   Call(id)   the success flag pushed by external call `id`
//   Calldata   anything derived from CALLDATALOAD
//   Unknown
//
// Arithmetic on constants deliberately does NOT fold. A loop counter that
// folded would yield a new state every iteration and never converge; solc
// never computes jump targets arithmetically, so nothing is lost.
//
// Exploration starts at offset 0 with an empty stack and follows both arms of
// every JUMPI. States are deduplicated per instruction and capped, so the
// analysis always terminates; when a cap is hit or a jump target cannot be
// resolved, the result says so (`complete`, `unresolved_jumps`) instead of
// pretending to full coverage.

use crate::disasm::Disassembly;
use crate::opcodes::{lookup, OpcodeCategory};
use rustc_hash::{FxHashMap, FxHashSet};
use std::hash::{Hash, Hasher};

/// Distinct abstract states admitted per instruction before exploration of
/// that point stops. Internal helpers called from many sites need headroom:
/// each call site arrives with a different return address on the stack.
const MAX_STATES_PER_PC: usize = 256;
/// Hard ceiling on interpreted instructions across the whole run.
const MAX_STEPS: usize = 2_000_000;
/// EVM stack limit; deeper abstract stacks are not real executions.
const MAX_STACK: usize = 1024;
/// Gas at or below this cannot re-enter: the stipend is too small to SSTORE.
const STIPEND: u64 = 2300;
/// Constant-key slots remembered as written before a call (guard detection).
const MAX_PRE_SLOTS: usize = 8;

/// What a call's success flag has been turned into.
///
/// While both possible values are known — the flag is exactly 0 on failure
/// and 1 on success — a transformation with constant operands is evaluated
/// on each, so whether the result still distinguishes the outcomes is
/// computed, not looked up: `ok % 1` and `ok | 1` give one value either way,
/// `2 ** ok` gives 1 or 2. Anything that cannot be evaluated — a second
/// unknown operand, an op outside `eval_binary` — becomes `Any`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Pol {
    /// exactly (value if the call failed, value if it succeeded), in small
    /// 256-bit two's complement. The flag itself is `Vals(0, 1)`.
    Vals(i128, i128),
    /// nonzero exactly on success, magnitude unknown (a created contract's
    /// address). ISZERO turns it back into an exact pair.
    PosNz,
    /// some other function of the flag; it may or may not distinguish the
    /// outcomes, so reaching a sink still counts as handling the result —
    /// guessing "no" would flag unusual but valid checks
    Any,
    /// the same value whether the call succeeded or failed, value unknown
    /// (`(ok | 1) + calldata`). Examines nothing wherever it goes.
    Lost,
}

/// The raw success flag.
const POS: Pol = Pol::Vals(0, 1);

impl Pol {
    /// ISZERO: exact whatever the input's magnitude.
    fn iszero(self) -> Pol {
        match self {
            Pol::Vals(f, o) => Pol::Vals((f == 0) as i128, (o == 0) as i128),
            Pol::PosNz => Pol::Vals(1, 0),
            other => other,
        }
    }

    /// Some(true): nonzero exactly when the call succeeded; Some(false):
    /// exactly when it failed; None: truthiness says nothing definite.
    fn truthiness(self) -> Option<bool> {
        match self {
            Pol::Vals(f, o) if (f == 0) != (o == 0) => Some(o != 0),
            Pol::PosNz => Some(true),
            _ => None,
        }
    }

    /// Does branching on this examine the outcome? Unknown counts as yes.
    fn informs_branch(self) -> bool {
        match self {
            Pol::Vals(f, o) => (f == 0) != (o == 0),
            Pol::Lost => false,
            _ => true,
        }
    }

    /// Does storing, hashing or returning this hand on the outcome?
    fn informs_value(self) -> bool {
        match self {
            Pol::Vals(f, o) => f != o,
            Pol::Lost => false,
            _ => true,
        }
    }

    /// What `op` does to a value of this polarity. `args` are the op's
    /// operands, top of stack first; `flag_at` is which of them is the flag.
    fn through(self, op: u8, args: &[V], flag_at: usize) -> Pol {
        if op == 0x15 {
            return self.iszero();
        }
        let (on_fail, on_ok) = match self {
            Pol::Vals(f, o) => (f, o),
            Pol::Lost => return Pol::Lost,      // a function of a constant is constant
            Pol::Any => return Pol::Any,
            Pol::PosNz => {
                // Only comparing with zero is exact for an unknown magnitude.
                let other = args.iter().enumerate().find(|(i, _)| *i != flag_at).map(|(_, v)| *v);
                return if op == 0x14 && other == Some(V::Const(0)) { self.iszero() } else { Pol::Any };
            }
        };
        let eval = |x: i128| -> Option<i128> {
            let mut vals = [0i128; 2];
            for (i, v) in args.iter().enumerate() {
                if i >= 2 {
                    return None;                // ADDMOD, MULMOD: not evaluated
                }
                vals[i] = if i == flag_at {
                    x
                } else {
                    match v { V::Const(c) => *c as i128, _ => return None }
                };
            }
            if args.len() == 1 { eval_unary(op, vals[0]) } else { eval_binary(op, vals[0], vals[1]) }
        };
        match (eval(on_fail), eval(on_ok)) {
            (Some(f), Some(o)) => Pol::Vals(f, o),
            _ if on_fail == on_ok => Pol::Lost,
            _ => Pol::Any,
        }
    }
}

/// The result of `op` when it is the same for every value of the one
/// non-constant operand: absorbing elements and empty comparisons. `args`
/// are top of stack first.
fn absorbed(op: u8, args: &[V]) -> Option<u64> {
    let k = |i: usize| match args.get(i) { Some(V::Const(c)) => Some(*c), _ => None };
    let (a, b) = (k(0), k(1));
    match op {
        0x02 | 0x16 if a == Some(0) || b == Some(0) => Some(0),     // x * 0, x & 0
        0x04 | 0x05 if a == Some(0) || b == Some(0) => Some(0),     // 0 / x, x / 0
        0x06 | 0x07 if a == Some(0) || matches!(b, Some(0 | 1)) => Some(0),  // 0 % x, x % 0, x % 1
        0x10 if b == Some(0) => Some(0),                            // x < 0
        0x11 if a == Some(0) => Some(0),                            // 0 > x
        0x0a if b == Some(0) || a == Some(1) => Some(1),            // x ** 0, 1 ** x
        0x1a if a.is_some_and(|i| i >= 32) => Some(0),              // BYTE(i >= 32, x)
        0x1b | 0x1c if a.is_some_and(|s| s >= 256) => Some(0),      // x << 256, x >> 256
        _ => None,
    }
}

/// Small 256-bit values as i128 two's complement: exact for ADD, SUB, MUL,
/// AND, OR, XOR and NOT while magnitudes stay far below 2^127, which holds
/// for a 0/1 flag and a u64 constant. Results past 2^120 give up (None).
const EVAL_LIMIT: u128 = 1 << 120;

fn eval_unary(op: u8, a: i128) -> Option<i128> {
    let r = match op {
        0x19 => -1 - a,                                     // NOT
        _ => return None,
    };
    (r.unsigned_abs() < EVAL_LIMIT).then_some(r)
}

/// `a` is the top of the stack (the first operand), `b` the second.
fn eval_binary(op: u8, a: i128, b: i128) -> Option<i128> {
    let nonneg = a >= 0 && b >= 0;
    let r = match op {
        0x01 => a.checked_add(b)?,                          // ADD
        0x02 => a.checked_mul(b)?,                          // MUL
        0x03 => a.checked_sub(b)?,                          // SUB
        0x04 | 0x05 if nonneg => if b == 0 { 0 } else { a / b },   // DIV, SDIV
        0x06 | 0x07 if nonneg => if b == 0 { 0 } else { a % b },   // MOD, SMOD
        0x0a if nonneg => match (a, b) {                    // EXP a^b
            (_, 0) => 1,
            (0, _) => 0,
            (1, _) => 1,
            _ if b <= 64 => a.checked_pow(b as u32)?,
            _ => return None,
        },
        0x10 | 0x12 if nonneg => (a < b) as i128,           // LT, SLT
        0x11 | 0x13 if nonneg => (a > b) as i128,           // GT, SGT
        0x14 => (a == b) as i128,                           // EQ
        0x16 => a & b,                                      // AND
        0x17 => a | b,                                      // OR
        0x18 => a ^ b,                                      // XOR
        0x1a if nonneg => {                                 // BYTE(i, x): byte i, MSB first
            if a >= 32 { 0 } else {
                let shift = (31 - a) * 8;
                if shift >= 120 { 0 } else { (b >> shift) & 0xff }
            }
        }
        0x1b if nonneg => {                                 // SHL(shift, value)
            if a >= 256 || b == 0 { 0 } else if a >= 100 { return None } else { b.checked_shl(a as u32)? }
        }
        0x1c | 0x1d if nonneg => if a >= 127 { 0 } else { b >> a },   // SHR, SAR
        _ => return None,
    };
    (r.unsigned_abs() < EVAL_LIMIT).then_some(r)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum V {
    Const(u64),
    Le(u64),
    ZeroTest,
    TransferGas(u64),
    Gas,
    Call(u32, Pol),
    /// The address CREATE/CREATE2 `id` returned: zero exactly when the
    /// creation failed and its constructor — with any re-entry it made — was
    /// rolled back. Only ISZERO keeps the link (flipping the polarity);
    /// anything else yields Unknown. Not a call's success flag: using it or
    /// not is no "checked" question.
    Created(u32, Pol),
    /// A constant too wide for `Const` (PUSH9..PUSH32 above 2^64), known by
    /// an id interned per distinct value: equal ids are exactly equal values.
    /// Enough to tell one storage slot from another — ERC-7201 and
    /// OpenZeppelin transient-guard slots are keccak hashes — though not to
    /// compute with.
    Word(u32),
    /// The value SLOAD/TLOAD read from a constant slot, or anything computed
    /// from it alone. Branching on it is the entry check a reentrancy guard
    /// needs; reading the slot and discarding the value is not.
    Read(Slot),
    /// The free-memory pointer read by the MLOAD at instruction `.0`, plus a
    /// constant `.1`. Only on paths that never read calldata — init code —
    /// and only while it points into a region copied on the path, so a
    /// via-IR constructor's `codecopy(p, …)`, `mstore(add(p, k), immutable)`
    /// and `return(p, …)` can be related. Pointer arithmetic anywhere else
    /// (an ABI-decoding loop) stays Unknown and cannot multiply states.
    Ptr(u32, u64),
    Calldata,
    Unknown,
}

impl V {
    fn upper_bound(self) -> Option<u64> {
        match self {
            V::Const(n) | V::Le(n) | V::TransferGas(n) => Some(n),
            V::ZeroTest => Some(1),
            _ => None,
        }
    }
}

/// What the interpreter learned about one external call instruction.
#[derive(Debug, Clone)]
pub struct CallFact {
    pub offset:   usize,
    /// Index into the disassembly's instructions, so callers can look up
    /// liveness directly instead of scanning for the offset.
    pub index:    usize,
    pub opcode:   u8,
    /// The interpreter reached this instruction on at least one path.
    pub reached:  bool,
    /// Some complete path executed this call and ended successfully (STOP,
    /// RETURN, SELFDESTRUCT, or running off the end) without its success
    /// flag ever being consumed by anything but POP/DUP/SWAP. Tracked per
    /// path: a check on one branch does not excuse a discard on another.
    /// Reverting paths don't count — the revert undoes the ignored failure —
    /// and neither do paths exploration lost, whose ending is unknown.
    pub discarded: bool,
    /// Every reaching path passed at most the 2300-gas stipend.
    pub stipend_only: bool,
    /// The call target derives from calldata on some reaching path.
    pub target_from_calldata: bool,
}

/// A storage write that executes after an external call on the same path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReentrancyFact {
    pub call_offset:   usize,
    pub sstore_offset: usize,
}

#[derive(Debug, Clone)]
pub struct Facts {
    /// Per instruction index: can this instruction ever execute?
    pub live:             Vec<bool>,
    /// Byte offset where a CBOR metadata tail begins, when one was excluded.
    pub metadata_start:   Option<usize>,
    pub calls:            Vec<CallFact>,
    pub reentrancy:       Vec<ReentrancyFact>,
    /// Constant jump targets that do not land on a JUMPDEST, plus targets the
    /// interpreter could not resolve to a constant at all.
    pub unresolved_jumps: usize,
    /// False when a state cap or the step budget cut exploration short.
    pub complete:         bool,
    /// Code regions (offset, length) this bytecode deploys: copied out of
    /// its own code with CODECOPY and handed back with RETURN, as every
    /// constructor does. To the constructor they are data, so liveness
    /// excludes them; the security pass analyses each as its own contract.
    pub deployed:         Vec<(usize, usize)>,
    /// For a deployed region (offset, length): byte ranges, relative to it,
    /// of PUSH operands the constructor patched (immutables). Their values
    /// in the code are placeholders, so the region's analysis treats those
    /// pushes as unknown rather than as the constants in the bytes.
    pub patched_operands: FxHashMap<(usize, usize), Vec<(usize, usize)>>,
    /// Returned memory that may be deployed code but is not a copy of a
    /// region of this code, so its bytes are not reconstructed. Reported as
    /// unanalysed rather than silently skipped.
    pub unanalysed_deploys: Vec<UnanalysedDeploy>,
}

/// A RETURN whose bytes may be deployed code the analysis never saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnanalysedDeploy {
    /// Memory offset and length, where constant.
    pub mem: Option<usize>,
    pub len: Option<usize>,
    /// For `Oversized`: where the copied code region starts.
    pub code_offset: Option<usize>,
    pub reason: GapReason,
}

/// Why a RETURN counts as possible deployed code that was not analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapReason {
    /// CODECOPY writes into it but no single copy matches it, e.g. a runtime
    /// copied in several chunks.
    Chunked,
    /// No copy explains it and the path never read calldata, which is what
    /// init code looks like: a runtime built with MSTORE, or fetched with
    /// EXTCODECOPY / RETURNDATACOPY.
    NotCopied,
    /// A single copy explains it, but it runs past the end of the code by
    /// more than `MAX_DEPLOYED_LEN` allows reconstructing.
    Oversized,
    /// A copy explains it and was analysed, but the copied bytes were then
    /// written over — on an opcode rather than PUSH data, or at an unknown
    /// place — so what is deployed may differ from what was analysed.
    Modified,
}

/// Longest deployed region reconstructed for analysis, zero padding
/// included. Ten times EIP-170's 24 KiB limit: anything longer cannot be
/// deployed on a chain we know of, and padding it would only cost memory.
pub const MAX_DEPLOYED_LEN: usize = 0x40000;

impl Facts {
    /// The call fact for the instruction at `index`. Facts are stored in
    /// instruction order, so this is a binary search, not a scan.
    pub fn call_at(&self, index: usize) -> Option<&CallFact> {
        self.calls.binary_search_by_key(&index, |c| c.index).ok().map(|k| &self.calls[k])
    }
}

fn is_terminator(op: u8) -> bool {
    matches!(op, 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff)
        || lookup(op).category == OpcodeCategory::Invalid
        // RJUMP / RJUMPI / RJUMPV exist only inside EOF containers. In the
        // legacy bytecode analysed here they are undefined, and executing one
        // halts exactly like INVALID. The table files them under Flow.
        || matches!(op, 0xe0..=0xe2)
}

fn is_external_call(op: u8) -> bool {
    matches!(op, 0xf1 | 0xf2 | 0xf4 | 0xfa)
}

/// CREATE, CREATE2: run the new contract's init code before returning.
pub fn is_create(op: u8) -> bool {
    matches!(op, 0xf0 | 0xf5)
}

/// Rebuild the raw bytes from a disassembly. Exact, because the disassembler
/// accounts for every input byte — including partial PUSH immediates.
pub(crate) fn reconstruct(dis: &Disassembly) -> Vec<u8> {
    let mut out = Vec::with_capacity(dis.total_bytes);
    for ins in &dis.instructions {
        out.push(ins.opcode);
        if let Some(h) = &ins.imm {
            out.extend(hex::decode(h).unwrap_or_default());
        }
    }
    out
}

/// Locate a Solidity/Vyper CBOR metadata tail: the final two bytes give its
/// length, and it must parse as a CBOR map whose first key is one of the
/// strings compilers actually emit. Requiring the key keeps arbitrary
/// trailing code from being mistaken for metadata.
fn find_metadata(code: &[u8]) -> Option<usize> {
    let n = code.len();
    if n < 4 {
        return None;
    }
    let len = u16::from_be_bytes([code[n - 2], code[n - 1]]) as usize;
    if len < 6 || len + 2 > n {
        return None;
    }
    let start = n - 2 - len;
    let meta = &code[start..n - 2];

    // Map with 1..=5 entries.
    if !(0xa1..=0xa5).contains(&meta[0]) {
        return None;
    }
    // First key: short text string (major type 3, length ≤ 23).
    let key_hdr = meta[1];
    if !(0x60..=0x77).contains(&key_hdr) {
        return None;
    }
    let key_len = (key_hdr - 0x60) as usize;
    let key = meta.get(2..2 + key_len)?;
    match key {
        b"ipfs" | b"bzzr0" | b"bzzr1" | b"solc" | b"experimental" | b"vyper" => Some(start),
        _ => None,
    }
}

// ── Liveness ──────────────────────────────────────────────────────────────

/// Bytes after a terminator cannot execute until the next JUMPDEST: control
/// cannot fall through a terminator, and every jump must land on a JUMPDEST.
/// This is exact for the EVM, not a heuristic. The metadata tail is excluded
/// separately because hash bytes inside it can decode as 0x5b and "revive".
fn linear_live(dis: &Disassembly, metadata_start: Option<usize>) -> Vec<bool> {
    let mut live = Vec::with_capacity(dis.instructions.len());
    let mut reachable = true;
    for ins in &dis.instructions {
        if metadata_start.is_some_and(|m| ins.offset >= m) {
            live.push(false);
            continue;
        }
        if ins.opcode == 0x5b {
            reachable = true;
        }
        live.push(reachable);
        if is_terminator(ins.opcode) {
            reachable = false;
        }
    }
    live
}

// ── Interpreter ───────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Eq)]
struct State {
    pc:         usize,          // instruction index
    stack:      Vec<V>,
    /// Re-entrant calls on this path not known to have failed. A failed call
    /// rolls back the callee — and any re-entry into us — so writes after it
    /// cannot act on stale state.
    interactions: Vec<u32>,
    /// Guard candidates: (slot, value) constant writes made before any
    /// re-entrant call, to a constant slot this path had already read.
    pre_slots:  Vec<(Slot, u64, Check)>,
    /// Constant slots whose value decided a branch on this path (the
    /// guard's entry check: `require(status != ENTERED)`).
    sloaded:    Vec<(Slot, Check)>,
    /// External calls executed on this path, and those whose success flag
    /// this path consumed. Sorted, deduplicated.
    executed:   Vec<u32>,
    used:       Vec<u32>,
    /// Calldata-derived data has been written to memory on this path.
    mem_tainted: bool,
    /// This path executed CALLDATALOAD, CALLDATASIZE or CALLDATACOPY. Init
    /// code never does (constructor arguments are appended to the code);
    /// every compiler-generated runtime does before returning, since its
    /// dispatcher checks CALLDATASIZE first.
    read_calldata: bool,
    /// Storage writes after a call on this path: (call id, SSTORE offset).
    /// Reported only if the path commits; a revert undoes them.
    /// A write excused as a guard release carries the check it relies on;
    /// whether that check really blocks re-entry is only known once
    /// exploration is done (see `Interp::escaped`).
    pending:    Vec<(u32, usize, Option<Check>)>,
    /// Calls executed again — a loop — while an earlier execution was still
    /// a live interaction. Ids are per instruction, so a later iteration's
    /// failure cannot tell its own writes from the earlier, successful
    /// iteration's; for these ids, failure rolls nothing back.
    sticky:     Vec<u32>,
    /// CODECOPYs of a constant code region on this path: (memory destination
    /// if constant, code offset, length, modified since). `modified` means a
    /// later write may have changed the copied bytes in a way that matters —
    /// see `patch` and `overwrite`. A RETURN is explained as deployed
    /// code only by a copy on its own path.
    copies:     Vec<(Mem, u64, u64, bool)>,
    /// Calls executed again — a loop — whose earlier execution's flag was
    /// never used and is gone from the stack: that execution's result was
    /// discarded, whatever later iterations do with theirs.
    orphaned:   Vec<u32>,
}

/// A constant storage or transient-storage slot: (kind, key). Bit 0 of kind
/// is set for transient storage — a separate address space, so TSTORE to
/// slot 0 says nothing about SSTORE slot 0 — and bit 1 when the key is a
/// `V::Word` id rather than the value itself.
type Slot = (u8, u64);

/// One side of a JUMPI on a guard slot's value: (instruction index, jumped).
/// A guard's check is real only if the *other* side of its branch never
/// reaches an external call — in a `require` because it reverts, in
/// `if (entered) return;` because it returns.
type Check = (u32, bool);

fn slot_of(key: V, transient: bool) -> Option<Slot> {
    match key {
        V::Const(k) => Some((transient as u8, k)),
        V::Word(id) => Some((transient as u8 | 2, id as u64)),
        _ => None,
    }
}

/// Intern each wide PUSH value: one id per distinct value, compared by the
/// full hex digits (leading zeros dropped, so PUSH20 x and PUSH32 x agree).
/// Indexed by instruction; u32::MAX where there is none.
fn intern_words(dis: &Disassembly) -> Vec<u32> {
    let mut ids: FxHashMap<String, u32> = FxHashMap::default();
    dis.instructions.iter().map(|ins| match (&ins.imm, ins.imm_u256, ins.truncated) {
        (Some(hex), None, false) => {
            let key = hex.trim_start_matches("0x").trim_start_matches('0').to_ascii_lowercase();
            let next = ids.len() as u32;
            *ids.entry(key).or_insert(next)
        }
        _ => u32::MAX,
    }).collect()
}

/// Where a copy sits in memory: at a constant offset, at a constant offset
/// from a free-memory pointer (`V::Ptr`), or unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Mem {
    Abs(u64),
    Sym(u32, u64),
    Unknown,
}

fn mem_of(v: V) -> Mem {
    match v {
        V::Const(m) => Mem::Abs(m),
        V::Ptr(id, k) => Mem::Sym(id, k),
        _ => Mem::Unknown,
    }
}

impl Mem {
    /// `self - other` when both are in the same space, else None.
    fn minus(self, other: Mem) -> Option<i128> {
        match (self, other) {
            (Mem::Abs(a), Mem::Abs(b)) => Some(a as i128 - b as i128),
            (Mem::Sym(i, a), Mem::Sym(j, b)) if i == j => Some(a as i128 - b as i128),
            _ => None,
        }
    }

    /// A write of `width` bytes here cannot reach a copy at an unknown or
    /// pointer-relative place: it ends below FREE_MEMORY_START, where the
    /// pointer never points.
    fn below_free_memory(self, width: u64) -> bool {
        matches!(self, Mem::Abs(o) if o.saturating_add(width) <= FREE_MEMORY_START)
    }
}

/// Where solc's free memory starts. A copy to an unknown offset is taken to
/// be at or above it — copies go to the free-memory pointer — so writes to
/// the scratch space and the pointer itself below it cannot touch one.
const FREE_MEMORY_START: u64 = 0x80;

/// Distinct CODECOPYs remembered per path. Constructors make one; runtimes
/// rarely make any. Beyond this, further copies are not remembered, and a
/// return they would have explained is reported as unanalysed instead.
const MAX_COPIES_PER_PATH: usize = 16;

/// Hashes every field but `pc` (states are bucketed by pc already).
/// Equality is derived and exact: states are deduplicated by full
/// comparison, so a hash collision can cost time but never drop a path.
impl Hash for State {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.stack.hash(h);
        self.interactions.hash(h);
        self.pre_slots.hash(h);
        self.sloaded.hash(h);
        self.executed.hash(h);
        self.used.hash(h);
        self.mem_tainted.hash(h);
        self.read_calldata.hash(h);
        self.pending.hash(h);
        self.sticky.hash(h);
        self.copies.hash(h);
        self.orphaned.hash(h);
    }
}

impl State {
    #[cfg(test)]
    fn fingerprint(&self) -> u64 {
        let mut h = rustc_hash::FxHasher::default();
        self.hash(&mut h);
        h.finish()
    }

    fn pop(&mut self) -> V {
        self.stack.pop().unwrap_or(V::Unknown)
    }

    /// A value consumed by a sink — a branch, a store, a hash, a log, a call
    /// argument, a return. If it carries a call's success flag, that call's
    /// result was used on this path.
    fn consume(&mut self, v: V) {
        if let V::Call(id, pol) = v {
            // A value that is the same either way carries no outcome:
            // storing `ok * 0` or returning `ok | 1` hands on nothing.
            if pol.informs_value() {
                insert_sorted(&mut self.used, id);
            }
        }
    }

    /// The condition of a JUMPI. Branching examines the outcome only if the
    /// condition is zero on exactly one side: `ok + 5` (5 or 6) branches the
    /// same way either time.
    fn consume_branch(&mut self, v: V) {
        if let V::Call(id, pol) = v {
            if pol.informs_branch() {
                insert_sorted(&mut self.used, id);
            }
        }
    }

    /// The first call flag among `args`, if any.
    fn call_in(&mut self, args: &[V]) -> Option<V> {
        let mut found = None;
        for v in args {
            if let V::Call(..) = v {
                match found {
                    None => found = Some(*v),
                    // Two flags combined into one value: only one tag fits,
                    // so treat the other as used rather than risk flagging a
                    // call whose result really was examined.
                    Some(_) => self.consume(*v),
                }
            }
        }
        found
    }

    /// Result of a pure op. A success flag passes through transformations —
    /// `iszero(ok)` is still the flag, not a check of it. It only counts as
    /// used when it reaches a sink, so `CALL; ISZERO; POP` is unchecked.
    fn pure(&mut self, op: u8, args: &[V], otherwise: V) -> V {
        match self.call_in(args) {
            Some(V::Call(id, pol)) => {
                let at = args.iter().position(|v| matches!(v, V::Call(..))).unwrap_or(0);
                V::Call(id, pol.through(op, args, at))
            }
            // A comparison or mask of one slot's value with constants is still
            // that slot's check (`status == 2`, `slot & 0xff`).
            // Only with the read as the one unknown operand: comparing it
            // with itself (`SLOAD; DUP1; EQ`) decides nothing. And an op that
            // gives the same result for every value (`x * 0`, `x < 0`) is a
            // constant, not a check.
            _ => match args.iter().find(|v| matches!(v, V::Read(_))) {
                Some(r) if args.iter().filter(|v| matches!(v, V::Read(_))).count() == 1
                    && args.iter().all(|v| v == r || matches!(v, V::Const(_) | V::Word(_))) =>
                {
                    match absorbed(op, args) {
                        Some(c) => V::Const(c),
                        None => *r,
                    }
                }
                _ => otherwise,
            },
        }
    }

    /// An MSTORE/MSTORE8 of `width` bytes at `off`. Writing inside a copy is
    /// how solc fills in immutables: the 32 bytes land exactly on a PUSH32
    /// operand of the copied runtime, so instructions are unchanged and only
    /// a pushed constant differs. A write that touches any other byte — an
    /// opcode — changes the code itself; so may one at an unknown place.
    /// Either marks the copy modified (`is_operand` says, per byte of the
    /// copied region, whether it is PUSH data).
    ///
    /// Operand-only patches are returned as (code offset, length, first byte,
    /// end byte) of the copied region: the instructions survive, but the
    /// pushed values no longer are the bytes in the code, so the deployed
    /// analysis must not take them as constants.
    fn patch(
        &mut self, off: V, width: u64, is_operand: &mut impl FnMut(u64, u64, u64) -> bool,
    ) -> Vec<(u64, u64, u64, u64)> {
        let at = mem_of(off);
        let mut operand_patches = Vec::new();
        for c in &mut self.copies {
            if c.3 {
                continue;
            }
            let (dest, code_off, len) = (c.0, c.1, c.2);
            c.3 = match at.minus(dest) {
                Some(rel) => {
                    // Bytes [rel, rel + width) of the copy, clipped to it.
                    let lo = rel.max(0);
                    let hi = (rel + width as i128).min(len as i128);
                    if lo < hi && (lo..hi).all(|m| is_operand(code_off, len, m as u64)) {
                        operand_patches.push((code_off, len, lo as u64, hi as u64));
                    }
                    lo < hi && !(lo..hi).all(|m| is_operand(code_off, len, m as u64))
                }
                // Unrelated places: only a write below free memory provably
                // misses a copy that is not at a constant offset.
                None => !(!matches!(dest, Mem::Abs(_)) && at.below_free_memory(width)),
            };
        }
        operand_patches
    }

    /// A bulk write of `len` bytes to memory at `dest` (CODECOPY,
    /// CALLDATACOPY, EXTCODECOPY, RETURNDATACOPY, MCOPY). Remembered copies
    /// it overlaps no longer describe that memory. With an unknown length,
    /// everything from `dest` up may be overwritten. With an unknown `dest`
    /// nothing can be ruled out or in; copies stay, and a RETURN that matches
    /// several of them deploys each (see `record_return`). MSTORE is not a
    /// bulk write: solc patches immutables into the copied runtime with it.
    fn overwrite(&mut self, dest: V, len: V, replaces: bool) {
        if len == V::Const(0) {
            return;
        }
        let at = mem_of(dest);
        let width = match len { V::Const(l) => Some(l), _ => None };
        self.copies.retain_mut(|c| {
            match at.minus(c.0) {
                // Same address space: drop the copy if the write covers any
                // of it (everything from `at` up, when the length is unknown).
                Some(rel) => {
                    let end = width.map_or(i128::MAX, |w| rel + w as i128);
                    let missed = end <= 0 || rel >= c.2 as i128;
                    // A new CODECOPY there replaces it (and is remembered in
                    // its place). Anything else leaves it partly there but
                    // changed: still the best reading, reported as modified,
                    // never silently gone.
                    if !missed && !replaces {
                        c.3 = true;
                        return true;
                    }
                    missed
                }
                // Unrelated places: it may or may not have been hit.
                None => {
                    let clear = !matches!(c.0, Mem::Abs(_))
                        && width.is_some_and(|w| at.below_free_memory(w));
                    if !clear {
                        c.3 = true;
                    }
                    true
                }
            }
        });
    }

    /// On this path the call is known to have failed: its callee, and any
    /// re-entry through it, was rolled back. It is no longer an interaction,
    /// and writes already attributed to it are not reentrancy.
    fn call_failed(&mut self, id: u32) {
        if self.sticky.binary_search(&id).is_ok() {
            return;     // an earlier execution of this call may have succeeded
        }
        self.interactions.retain(|c| *c != id);
        self.pending.retain(|(c, _, _)| *c != id);
    }
}

/// Arithmetic, comparison and bitwise ops: no effects, one result.
fn is_pure(op: u8) -> bool {
    matches!(op, 0x01..=0x0b | 0x10..=0x1d)
}

/// Scratch space and the free-memory pointer (offsets below 0x60).
fn is_low_memory(offset: V) -> bool {
    matches!(offset, V::Const(o) if o < 0x60)
}

fn insert_sorted<T: Ord + Copy>(set: &mut Vec<T>, x: T) {
    if let Err(at) = set.binary_search(&x) {
        set.insert(at, x);
    }
}

struct Interp<'a> {
    dis:        &'a Disassembly,
    index_of:   FxHashMap<usize, usize>,   // byte offset → instruction index
    jumpdests:  FxHashSet<usize>,
    call_id:    FxHashMap<usize, u32>,     // instruction index → call id
    calls:      Vec<CallFact>,
    reentrancy: FxHashSet<ReentrancyFact>,
    /// Writes excused as guard releases, with the checks they rely on.
    releases:   FxHashMap<ReentrancyFact, Vec<Check>>,
    /// Guard-branch sides some path took and then got somewhere from.
    escaped:    FxHashSet<Check>,
    reached:    Vec<bool>,
    unresolved: usize,
    complete:   bool,
    /// Code regions (offset, length) some path copied with CODECOPY and then
    /// handed back with RETURN.
    deploys:    FxHashSet<(u64, u64)>,
    /// Per copied region (code offset, length): byte ranges of PUSH operands
    /// some path patched with MSTORE before returning (immutables).
    patched:    FxHashMap<(u64, u64), Vec<(u64, u64)>>,
    /// RETURNs no copy on their own path explains that may be deployed code:
    /// (memory offset, length) where constant → CODECOPY partly fills it.
    gaps:       FxHashMap<(Option<u64>, Option<u64>), GapReason>,
    /// The raw bytes, for checking what a memory write lands on in a copy.
    code:       Vec<u8>,
    /// A TSTORE can run, so a re-entrant frame on a 2300-gas stipend can
    /// still change state.
    has_tstore: bool,
    /// Per instruction: the interned id of a wide PUSH value (`V::Word`).
    word_ids:   Vec<u32>,
    /// Per copied region (code offset, length): which bytes are PUSH data.
    operand_masks: FxHashMap<(u64, u64), Vec<bool>>,
}

/// Which bytes of the code region (`off`, `len`), disassembled on its own as
/// deployed code is, are PUSH operands. Zero padding past the end of the code
/// is STOPs. Regions longer than MAX_DEPLOYED_LEN are not decoded: none of
/// their bytes count as operands, so any write marks the copy modified.
fn operand_mask<'m>(
    masks: &'m mut FxHashMap<(u64, u64), Vec<bool>>, code: &[u8], off: u64, len: u64,
) -> &'m Vec<bool> {
    masks.entry((off, len)).or_insert_with(|| {
        if len as usize > MAX_DEPLOYED_LEN {
            return Vec::new();
        }
        let start = (off as usize).min(code.len());
        let mut bytes = code[start..(off as usize).saturating_add(len as usize).min(code.len()).max(start)].to_vec();
        bytes.resize(len as usize, 0);
        let mut mask = vec![false; bytes.len()];
        for ins in &crate::disasm::disassemble(&bytes).instructions {
            let n = crate::opcodes::push_size(ins.opcode) as usize;
            for m in mask.iter_mut().skip(ins.offset + 1).take(n) {
                *m = true;
            }
        }
        mask
    })
}

impl<'a> Interp<'a> {
    /// A path ended successfully: any call it executed without using the
    /// result was, on this path, a silently ignored failure.
    fn finish_path(&mut self, st: &State) {
        for id in &st.executed {
            if st.used.binary_search(id).is_err() {
                self.calls[*id as usize].discarded = true;
            }
        }
        for id in &st.orphaned {
            self.calls[*id as usize].discarded = true;
        }
        self.commit_pending(st);
    }

    /// This path reached an external call or creation, or went out of
    /// sight: every guard-branch side it took escapes. A side that only
    /// returns (`if (entered) return;`) or reverts blocks re-entry.
    fn escape(&mut self, st: &State) {
        for (_, check) in &st.sloaded {
            self.escaped.insert(*check);
        }
    }

    /// Exploration lost this path (an unresolved jump, a budget cap). Whether
    /// it would have committed is unknown, so its storage-after-call writes
    /// are reported: for reentrancy, unknown must not read as safe. (Its
    /// unused call flags are not: their later use is equally unknown.)
    fn lose_path(&mut self, st: &State) {
        self.escape(st);
        self.commit_pending(st);
    }

    /// A non-empty RETURN on this path. Deployed code is a constant region
    /// copied out of this code and handed back from the same place in memory
    /// — the constructor shape solc emits (and asm::wrap_deployer builds) —
    /// by a copy on the *same* path: a copy on one constructor path says
    /// nothing about what another path returns. Memory offsets must agree
    /// when both are constant (a copy to 0 and a RETURN from 0x100 deploy
    /// different bytes); when either is not, as with via-IR constructors,
    /// which copy to the free-memory pointer, lengths alone decide.
    ///
    /// A return no copy on its path explains may still hand back code this
    /// analysis never saw. It is recorded as a gap when a copy on the path
    /// partly fills it (code assembled from chunks), or when the path never
    /// read calldata — the shape of init code, whose runtime may have been
    /// built with MSTORE or fetched from elsewhere. (A runtime that returns
    /// without reading calldata is recorded too: unusual, and only costs an
    /// Info finding.)
    fn record_return(&mut self, st: &State, mem_v: V, len: V) {
        let konst = |v: V| match v { V::Const(c) => Some(c), _ => None };
        let at = mem_of(mem_v);
        let (mem, len) = (konst(mem_v), konst(len));
        // Copies overwritten since are gone from `st.copies`; any left that
        // could fill this interval are each analysed — when memory offsets
        // are unknown, which one landed last cannot be told.
        let mut explained = false;
        if let Some(l) = len {
            for &(d, off, cl, modified) in &st.copies {
                // Same place, or places that cannot be related: length decides.
                if cl == l && at.minus(d).map_or(true, |rel| rel == 0) {
                    // Still analysed as copied — the best available reading —
                    // but a modified copy may not be what is deployed.
                    self.deploys.insert((off, l));
                    if modified {
                        let slot = self.gaps.entry((mem, len)).or_insert(GapReason::Modified);
                        *slot = (*slot).min(GapReason::Modified);
                    }
                    explained = true;
                }
            }
        }
        if explained {
            return;
        }
        let chunked = match (mem, len) {
            (Some(m), Some(l)) => st.copies.iter().any(|(d, _, cl, _)| match d {
                Mem::Abs(d) => *d < m.saturating_add(l) && m < d.saturating_add(*cl),
                _ => false,
            }),
            _ => false,
        };
        if chunked || !st.read_calldata {
            let reason = if chunked { GapReason::Chunked } else { GapReason::NotCopied };
            let slot = self.gaps.entry((mem, len)).or_insert(reason);
            *slot = (*slot).min(reason);          // Chunked is the more specific
        }
    }

    fn commit_pending(&mut self, st: &State) {
        for &(cid, sstore, release) in &st.pending {
            let fact = ReentrancyFact {
                call_offset:   self.calls[cid as usize].offset,
                sstore_offset: sstore,
            };
            match release {
                None => { self.reentrancy.insert(fact); }
                Some(check) => self.releases.entry(fact).or_default().push(check),
            }
        }
    }

    fn resolve(&self, target: V) -> Option<usize> {
        match target {
            V::Const(t) if self.jumpdests.contains(&(t as usize)) =>
                self.index_of.get(&(t as usize)).copied(),
            _ => None,
        }
    }

    fn run(&mut self) {
        let mut seen: FxHashMap<usize, FxHashSet<State>> = FxHashMap::default();
        let mut work: Vec<State> = vec![State {
            pc: 0, stack: Vec::new(), interactions: Vec::new(), pre_slots: Vec::new(),
            sloaded: Vec::new(), executed: Vec::new(), used: Vec::new(),
            mem_tainted: false, read_calldata: false, pending: Vec::new(),
            sticky: Vec::new(), copies: Vec::new(), orphaned: Vec::new(),
        }];
        let mut steps = 0usize;

        'paths: while let Some(mut st) = work.pop() {
            // Admit the state at its entry point, or drop it as already seen.
            let at = seen.entry(st.pc).or_default();
            if !at.insert(st.clone()) {
                continue;
            }
            if at.len() > MAX_STATES_PER_PC {
                self.complete = false;
                self.lose_path(&st);
                continue;
            }

            loop {
                if st.pc >= self.dis.instructions.len() {
                    self.finish_path(&st);           // ran off the end: STOP
                    continue 'paths;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    self.complete = false;
                    self.lose_path(&st);
                    continue 'paths;
                }

                let ins = &self.dis.instructions[st.pc];
                let op  = ins.opcode;

                // Exploration starts at offset 0 with an empty stack, so the
                // abstract stack depth is the real one. Too few items is an
                // exceptional halt: the instruction never executes, nothing
                // after it runs, and the halt reverts — so the path neither
                // reaches further code nor counts as completing.
                let (pops, pushes) = (lookup(op).stack_in.max(0) as usize, lookup(op).stack_out.max(0) as usize);
                if st.stack.len() < pops {
                    continue 'paths;
                }
                // Likewise growing past 1024 items: an exceptional halt that
                // reverts the frame, writes after a call included.
                if st.stack.len() - pops + pushes > MAX_STACK {
                    continue 'paths;
                }
                self.reached[st.pc] = true;
                if matches!(op, 0x35..=0x37) {        // CALLDATALOAD/SIZE/COPY
                    st.read_calldata = true;
                }

                match op {
                    // ── stack movement: never a "use" ───────────────────
                    0x5f => st.stack.push(V::Const(0)),
                    0x60..=0x7f => st.stack.push(match (ins.truncated, ins.imm_u256, &ins.imm) {
                        (false, Some(n), _)        => V::Const(n),
                        (false, None, Some(_))     => V::Word(self.word_ids[st.pc]),
                        _                          => V::Unknown,
                    }),
                    0x80..=0x8f => {
                        let n = (op - 0x7f) as usize;
                        let v = if st.stack.len() >= n {
                            st.stack[st.stack.len() - n]
                        } else {
                            V::Unknown
                        };
                        st.stack.push(v);
                    }
                    0x90..=0x9f => {
                        let n = (op - 0x8f) as usize;
                        while st.stack.len() < n + 1 {
                            st.stack.insert(0, V::Unknown);
                        }
                        let top = st.stack.len() - 1;
                        st.stack.swap(top, top - n);
                    }
                    0x50 => { st.pop(); }

                    // ── sources ─────────────────────────────────────────
                    0x5a => st.stack.push(V::Gas),
                    0x35 => {
                        let off = st.pop();
                        st.consume(off);
                        st.stack.push(V::Calldata);
                    }

                    // ── comparisons: result is 0 or 1 ───────────────────
                    0x15 if matches!(st.stack.last(), Some(V::Created(..))) => {
                        if let Some(V::Created(id, pol)) = st.stack.pop() {
                            st.stack.push(V::Created(id, pol.iszero()));  // ISZERO
                        }
                    }
                    0x10..=0x15 => {
                        let k = lookup(op).stack_in as usize;
                        let args: Vec<V> = (0..k).map(|_| st.pop()).collect();
                        let default = if op == 0x15 { V::ZeroTest } else { V::Le(1) };
                        let out = st.pure(op, &args, default);
                        st.stack.push(out);
                    }

                    // ── MUL / AND keep an upper bound when they can ─────
                    0x02 | 0x16 => {
                        let a = st.pop();
                        let b = st.pop();
                        let out = if let Some(V::Call(..)) = st.call_in(&[a, b]) {
                            st.pure(op, &[a, b], V::Unknown)
                        } else if matches!(a, V::Read(_)) || matches!(b, V::Read(_)) {
                            st.pure(op, &[a, b], V::Unknown)
                        } else if a == V::Calldata || b == V::Calldata {
                            V::Calldata
                        } else if op == 0x02 {
                            match (a, b) {
                                // iszero(x) × c: the gas solc emits for transfer/send.
                                (V::ZeroTest, V::Const(c)) | (V::Const(c), V::ZeroTest) =>
                                    V::TransferGas(c),
                                _ => match (a.upper_bound(), b.upper_bound()) {
                                    (Some(x), Some(y)) => V::Le(x.saturating_mul(y)),
                                    _ => V::Unknown,
                                },
                            }
                        } else {
                            match (a.upper_bound(), b.upper_bound()) {
                                (Some(x), Some(y)) => V::Le(x.min(y)),
                                (Some(x), None) | (None, Some(x)) => V::Le(x),
                                _ => V::Unknown,
                            }
                        };
                        st.stack.push(out);
                    }

                    // ── storage reads: remember constant slots checked ──
                    0x54 | 0x5c => {                                // SLOAD, TLOAD
                        let key = st.pop();
                        st.consume(key);
                        // The slot counts as checked only once its value
                        // decides a branch (see JUMPI).
                        st.stack.push(match slot_of(key, op == 0x5c) {
                            Some(k) => V::Read(k),
                            None => V::Unknown,
                        });
                    }

                    // ── storage writes ──────────────────────────────────
                    //
                    // TSTORE counts like SSTORE: transient storage lives for
                    // the whole transaction, so a re-entrant call sees a
                    // value written after the call as stale just the same.
                    0x55 | 0x5d => {
                        let transient = op == 0x5d;
                        let key = st.pop();
                        let val = st.pop();
                        st.consume(key);
                        st.consume(val);
                        match st.interactions.is_empty() {
                            true => {
                                // A guard candidate: a constant written to a
                                // constant slot this path already read — the
                                // `require(status != ENTERED); status = ENTERED`
                                // shape. Computed values (balances, totals)
                                // never qualify.
                                if let (Some(k), V::Const(v)) = (slot_of(key, transient), val) {
                                    if let Some(&(_, check)) = st.sloaded.iter().find(|(s, _)| *s == k) {
                                        st.pre_slots.retain(|(slot, _, _)| *slot != k);
                                        if st.pre_slots.len() < MAX_PRE_SLOTS {
                                            st.pre_slots.push((k, v, check));
                                            st.pre_slots.sort_unstable();
                                        }
                                    }
                                }
                            }
                            false => {
                                // A guard release writes a *different* constant
                                // back to a guard-candidate slot. Anything else
                                // after the call — a computed value, the same
                                // value again, an unchecked slot — is a state
                                // update after an interaction.
                                let guard_restore = match (slot_of(key, transient), val) {
                                    (Some(k), V::Const(v)) => st.pre_slots.iter()
                                        .find(|(slot, before, _)| *slot == k && *before != v)
                                        .map(|(_, _, check)| *check),
                                    _ => None,
                                };
                                // Held either way; a release is dropped at the
                                // end only if its check proved real.
                                for cid in st.interactions.clone() {
                                    insert_sorted(&mut st.pending, (cid, ins.offset, guard_restore));
                                }
                            }
                        }
                    }

                    // ── external calls ──────────────────────────────────
                    _ if is_external_call(op) => {
                        let id = self.call_id[&st.pc];
                        let argc = lookup(op).stack_in as usize;
                        let args: Vec<V> = (0..argc).map(|_| st.pop()).collect();
                        for v in &args {
                            st.consume(*v);
                        }
                        let (gas, to) = (args[0], args[1]);
                        // CALL and CALLCODE carry a value as their third argument.
                        let value = if matches!(op, 0xf1 | 0xf2) { Some(args[2]) } else { None };

                        let fact = &mut self.calls[id as usize];
                        if !fact.reached {
                            fact.reached = true;
                            fact.stipend_only = true;
                        }

                        // Gas the callee can actually spend. A nonzero value
                        // makes the EVM add a 2300 stipend on top of the gas
                        // argument (EIP-150), so `call{value: v, gas: 2300}`
                        // hands over up to 4600 — enough, with a warm slot, to
                        // re-enter and write storage. Only a provably zero value
                        // adds nothing.
                        //
                        // solc's transfer/send passes iszero(v) × 2300 with v as
                        // the value: 2300 when v is 0, and 0 + 2300 stipend
                        // otherwise — exactly 2300 either way. That reading
                        // assumes the ISZERO operand is the call's value, which
                        // holds for compiler output; the domain does not track
                        // value identity, because doing so would split abstract
                        // states at every branch.
                        let effective = match (gas, value) {
                            (V::TransferGas(c), Some(_)) => Some(c.max(STIPEND)),
                            (g, Some(V::Const(0))) | (g, None) => g.upper_bound(),
                            (g, Some(_)) => g.upper_bound().map(|b| b.saturating_add(STIPEND)),
                        };
                        let stipend = effective.is_some_and(|g| g <= STIPEND);
                        if !stipend {
                            fact.stipend_only = false;
                        }
                        if to == V::Calldata {
                            fact.target_from_calldata = true;
                        }

                        // CALL, CALLCODE and DELEGATECALL all run foreign code
                        // that can call back in before this frame's later
                        // writes land — delegated code included, since it can
                        // make external calls of its own. STATICCALL's callee
                        // can re-enter only read-only, so it cannot act on the
                        // stale state by writing.
                        // The stipend rules out re-entry that writes storage
                        // (SSTORE needs more than 2300 gas left) but not a
                        // TSTORE, which costs 100. In code that uses
                        // transient storage, a stipend call is an interaction.
                        if matches!(op, 0xf1 | 0xf2 | 0xf4) && (!stipend || self.has_tstore) {
                            if st.interactions.binary_search(&id).is_ok() {
                                insert_sorted(&mut st.sticky, id);
                            }
                            insert_sorted(&mut st.interactions, id);
                        }
                        // Executed again (a loop): ids are per instruction,
                        // so `used` still holds the earlier iteration's use.
                        // This execution's flag starts unused. If the earlier
                        // one was never used and its flag is gone from the
                        // stack, it was discarded — later iterations checking
                        // theirs do not excuse it. (A flag still on the stack
                        // may yet be used; ids alias it with this one.)
                        if st.executed.binary_search(&id).is_ok() {
                            let still_held = st.stack.iter()
                                .any(|v| matches!(v, V::Call(c, _) if *c == id));
                            if st.used.binary_search(&id).is_err() && !still_held {
                                insert_sorted(&mut st.orphaned, id);
                            }
                            st.used.retain(|c| *c != id);
                        }
                        insert_sorted(&mut st.executed, id);
                        self.escape(&st);                 // reached an external call
                        st.stack.push(V::Call(id, POS));
                    }

                    // ── control flow ────────────────────────────────────
                    0x56 => {
                        let target = st.pop();
                        match self.resolve(target) {
                            Some(next) => {
                                st.pc = next;
                                work.push(st);
                            }
                            None => {
                                self.unresolved += 1;
                                self.lose_path(&st);
                            }
                        }
                        continue 'paths;
                    }
                    0x57 => {
                        let target = st.pop();
                        let cond = st.pop();
                        st.consume_branch(cond);
                        // A branch on a guard slot's value: each side records
                        // which side it is. The check is a guard only if the
                        // other side never escapes (decided after exploration).
                        let guard_slot = match cond {
                            V::Read(k) if st.sloaded.len() < MAX_PRE_SLOTS => Some(k),
                            _ => None,
                        };

                        let take   = !matches!(cond, V::Const(0));
                        let fall   = !matches!(cond, V::Const(c) if c != 0);

                        // Branching on a success flag tells each side the
                        // outcome: the jump is taken when cond is nonzero.
                        let (failed_if_taken, failed_if_fall) = match cond {
                            V::Call(id, pol) | V::Created(id, pol) => match pol.truthiness() {
                                Some(true)  => (None, Some(id)),
                                Some(false) => (Some(id), None),
                                None        => (None, None),
                            },
                            _ => (None, None),
                        };

                        if take {
                            match self.resolve(target) {
                                Some(next) => {
                                    let mut branch = st.clone();
                                    if let Some(k) = guard_slot {
                                        insert_sorted(&mut branch.sloaded, (k, (branch.pc as u32, true)));
                                    }
                                    branch.pc = next;
                                    if let Some(id) = failed_if_taken {
                                        branch.call_failed(id);
                                    }
                                    work.push(branch);
                                }
                                None => {
                                    self.unresolved += 1;
                                    self.lose_path(&st);
                                }
                            }
                        }
                        if !fall {
                            continue 'paths;
                        }
                        if let Some(id) = failed_if_fall {
                            st.call_failed(id);
                        }
                        if let Some(k) = guard_slot {
                            insert_sorted(&mut st.sloaded, (k, (st.pc as u32, false)));
                        }
                        st.pc += 1;
                        work.push(st);
                        continue 'paths;
                    }

                    // ── terminators ─────────────────────────────────────
                    _ if is_terminator(op) => {
                        let k = lookup(op).stack_in.max(0) as usize;
                        let args: Vec<V> = (0..k).map(|_| st.pop()).collect();
                        for v in &args {
                            st.consume(*v);
                        }
                        if op == 0xf3 && args[1] != V::Const(0) {   // RETURN(offset, length)
                            self.record_return(&st, args[0], args[1]);
                        }
                        // STOP, RETURN and SELFDESTRUCT commit the path's
                        // effects; REVERT and invalid opcodes roll them back.
                        if matches!(op, 0x00 | 0xf3 | 0xff) {
                            self.finish_path(&st);
                        }
                        continue 'paths;
                    }

                    // ── memory: calldata taint survives a round trip ────
                    //
                    // One bit per path: has calldata-derived data been written
                    // to memory? Words below 0x60 — the scratch space solc
                    // hashes mapping keys in, and the free-memory pointer —
                    // neither set nor read the bit; otherwise every mapping
                    // access would taint every later MLOAD. So a value parked
                    // in scratch and read back loses its taint: a deliberate,
                    // narrow gap.
                    0x52 | 0x53 => {                                // MSTORE, MSTORE8
                        let off = st.pop();
                        let val = st.pop();
                        st.consume(off);
                        st.consume(val);
                        if val == V::Calldata && !is_low_memory(off) {
                            st.mem_tainted = true;
                        }
                        if !st.copies.is_empty() {
                            let width = if op == 0x52 { 32 } else { 1 };
                            let masks = &mut self.operand_masks;
                            let code = &self.code;
                            let patches = st.patch(off, width, &mut |code_off, len, at| {
                                operand_mask(masks, code, code_off, len)
                                    .get(at as usize).copied().unwrap_or(false)
                            });
                            for (code_off, len, lo, hi) in patches {
                                let ranges = self.patched.entry((code_off, len)).or_default();
                                if !ranges.contains(&(lo, hi)) {
                                    ranges.push((lo, hi));
                                }
                            }
                        }
                    }
                    0x39 => {                                       // CODECOPY
                        let dest = st.pop();
                        let src = st.pop();
                        let len = st.pop();
                        for v in [dest, src, len] {
                            st.consume(v);
                        }
                        st.overwrite(dest, len, true);
                        if let (V::Const(o), V::Const(l)) = (src, len) {
                            if st.copies.len() < MAX_COPIES_PER_PATH {
                                insert_sorted(&mut st.copies, (mem_of(dest), o, l, false));
                            }
                        }
                    }
                    0x37 => {                                       // CALLDATACOPY
                        let dest = st.pop();
                        let src = st.pop();
                        let len = st.pop();
                        for v in [dest, src, len] {
                            st.consume(v);
                        }
                        st.overwrite(dest, len, false);
                        if len != V::Const(0) {
                            st.mem_tainted = true;
                        }
                    }
                    0x3c | 0x3e | 0x5e => {         // EXTCODECOPY, RETURNDATACOPY, MCOPY
                        if op == 0x3c {
                            let addr = st.pop();
                            st.consume(addr);
                        }
                        let dest = st.pop();
                        let src = st.pop();
                        let len = st.pop();
                        for v in [dest, src, len] {
                            st.consume(v);
                        }
                        st.overwrite(dest, len, false);
                    }
                    0x51 => {                                       // MLOAD
                        let off = st.pop();
                        st.consume(off);
                        let out = if st.mem_tainted && !is_low_memory(off) {
                            V::Calldata
                        } else if off == V::Const(0x40) && !st.read_calldata {
                            V::Ptr(st.pc as u32, 0)          // the free-memory pointer
                        } else {
                            V::Unknown
                        };
                        st.stack.push(out);
                    }

                    // ── contract creation: runs foreign code ────────────
                    //
                    // CREATE and CREATE2 execute the new contract's init
                    // code, with all but 1/64 of the remaining gas, before
                    // they return; that code can call back into this one.
                    // So, like a call, it is an interaction. Its result is an
                    // address, not a success flag, so it is not tracked for
                    // unchecked-return purposes.
                    0xf0 | 0xf5 => {
                        let id = self.call_id[&st.pc];
                        let k = lookup(op).stack_in as usize;
                        let args: Vec<V> = (0..k).map(|_| st.pop()).collect();
                        for v in &args {
                            st.consume(*v);
                        }
                        self.calls[id as usize].reached = true;
                        if st.interactions.binary_search(&id).is_ok() {
                            insert_sorted(&mut st.sticky, id);
                        }
                        insert_sorted(&mut st.interactions, id);
                        self.escape(&st);                 // ran foreign init code
                        st.stack.push(V::Created(id, Pol::PosNz));   // an address, not 0/1
                    }

                    // ── everything else: generic effect ─────────────────
                    _ => {
                        let o = lookup(op);
                        let args: Vec<V> = (0..o.stack_in.max(0)).map(|_| st.pop()).collect();
                        let tainted = args.contains(&V::Calldata);
                        let fallback = if tainted { V::Calldata } else { V::Unknown };
                        // ADD keeps two things exact, neither able to mint an
                        // unbounded run of new values in a loop: x + 0 is x
                        // (legacy constructors address immutables as
                        // `add(0, k)`), and a free-memory pointer plus a
                        // constant stays symbolic while it lands inside a copy
                        // on this path (via-IR's `add(p, k)`).
                        if op == 0x01 {
                            let special = match (args[0], args[1]) {
                                (V::Const(0), x) | (x, V::Const(0)) if !matches!(x, V::Call(..)) => Some(x),
                                (V::Ptr(id, k), V::Const(c)) | (V::Const(c), V::Ptr(id, k)) => {
                                    let target = k.saturating_add(c);
                                    let inside = st.copies.iter().any(|(d, _, len, _)| matches!(d,
                                        Mem::Sym(j, base) if *j == id && target >= *base && target - base < *len));
                                    Some(if inside { V::Ptr(id, target) } else { V::Unknown })
                                }
                                _ => None,
                            };
                            if let Some(v) = special {
                                st.stack.push(v);
                                st.pc += 1;
                                if st.pc < self.dis.instructions.len() && self.dis.instructions[st.pc].opcode == 0x5b {
                                    work.push(st);
                                    continue 'paths;
                                }
                                continue;
                            }
                        }
                        // Pure arithmetic and bitwise ops carry a call's success
                        // flag through; anything else (a store, a hash, a log, a
                        // call argument) is where the flag gets used.
                        let out = if is_pure(op) {
                            st.pure(op, &args, fallback)
                        } else {
                            for v in &args {
                                st.consume(*v);
                            }
                            fallback
                        };
                        for _ in 0..o.stack_out.max(0) {
                            st.stack.push(out);
                        }
                    }
                }

                st.pc += 1;

                // Falling into a JUMPDEST is a join point: re-admit the state
                // so loops converge instead of unrolling.
                if st.pc < self.dis.instructions.len() && self.dis.instructions[st.pc].opcode == 0x5b {
                    work.push(st);
                    continue 'paths;
                }
            }
        }
    }
}

/// Run liveness and abstract interpretation over a disassembly.
pub fn analyze(dis: &Disassembly) -> Facts {
    let code = reconstruct(dis);
    let n_ins = dis.instructions.len();

    let mut index_of = FxHashMap::default();
    let mut call_id = FxHashMap::default();
    let mut calls = Vec::new();
    for (i, ins) in dis.instructions.iter().enumerate() {
        index_of.insert(ins.offset, i);
        if is_external_call(ins.opcode) || is_create(ins.opcode) {
            // u32: an input cannot hold 2^32 call opcodes, so every reachable
            // call has an id. (A u16 cap used to leave the 65,536th call
            // without one, and reaching it panicked — aborting the process
            // under the release profile's panic = "abort".)
            call_id.insert(i, calls.len() as u32);
            calls.push(CallFact {
                offset: ins.offset, index: i, opcode: ins.opcode, reached: false, discarded: false,
                stipend_only: false, target_from_calldata: false,
            });
        }
    }

    let word_ids = intern_words(dis);
    let build = |has_tstore: bool| Interp {
        dis,
        index_of: index_of.clone(),
        jumpdests: dis.jumpdests.iter().copied().collect(),
        call_id: call_id.clone(),
        calls: calls.clone(),
        reentrancy: FxHashSet::default(),
        releases: FxHashMap::default(),
        escaped: FxHashSet::default(),
        reached: vec![false; n_ins],
        unresolved: 0,
        complete: true,
        deploys: FxHashSet::default(),
        patched: FxHashMap::default(),
        gaps: FxHashMap::default(),
        code: code.clone(),
        has_tstore,
        word_ids: word_ids.clone(),
        operand_masks: FxHashMap::default(),
    };
    // Whether a stipend call can re-enter depends on whether a TSTORE can
    // run, which only exploration shows. Explore assuming not; if a TSTORE
    // was reached — or exploration was incomplete and the code has one at
    // all — explore again with stipend calls as interactions. Control flow
    // is the same either way; only which writes follow an interaction
    // changes.
    let mut it = build(false);
    if n_ins > 0 {
        it.run();
        let tstore = |i: &crate::disasm::Instruction| i.opcode == 0x5d;
        let reached = dis.instructions.iter().zip(&it.reached).any(|(i, r)| *r && tstore(i));
        let unsure = !(it.complete && it.unresolved == 0) && dis.instructions.iter().any(tstore);
        if reached || unsure {
            it = build(true);
            it.run();
        }
    }

    // When exploration finished with every jump resolved, the interpreter's
    // reached set IS the executable code under this abstraction: nothing can
    // enter a block no explored jump targets. Otherwise an unresolved jump
    // could land on any JUMPDEST, so fall back to the linear rule.
    let exact = it.complete && it.unresolved == 0;

    // Exclude a metadata tail only if control flow provably never enters it.
    // A contract could plant a JUMPDEST in fake "metadata" and jump there —
    // by a constant jump, or by a computed one the interpreter can't follow —
    // to hide code from a scanner that blindly drops the tail.
    let mut metadata_start = find_metadata(&code);
    if let Some(m) = metadata_start {
        let entered = dis.instructions.iter().zip(&it.reached)
            .any(|(ins, r)| *r && ins.offset >= m);
        let targeted = dis.instructions.windows(2).any(|w| {
            matches!(w[1].opcode, 0x56 | 0x57)
                && w[0].imm_u256.is_some_and(|t| t as usize >= m && (t as usize) < code.len())
        });
        let enterable = !exact && dis.jumpdests.iter().any(|d| *d >= m);
        if entered || targeted || enterable {
            metadata_start = None;
        }
    }

    // A guard release is excused only if, on every path that made it, the
    // check it relies on blocked re-entry: the other side of that branch
    // never escaped. A branch whose sides rejoin before the call is no guard.
    for (fact, checks) in &it.releases {
        if checks.iter().any(|&(site, side)| it.escaped.contains(&(site, !side))) {
            it.reentrancy.insert(fact.clone());
        }
    }
    let mut reentrancy: Vec<ReentrancyFact> = it.reentrancy.into_iter().collect();
    reentrancy.sort_by_key(|r| (r.sstore_offset, r.call_offset));

    // Deployed code: regions some path copied and then returned (see
    // `record_return`), provided they lie within the code and were never
    // themselves executed here.
    //
    // CODECOPY pads with zeros past the end of the code, so a region that
    // runs off the end deploys its bytes followed by zeros; the security pass
    // analyses it padded. Only a region too long to pad is reported instead.
    let mut unanalysed_deploys: Vec<UnanalysedDeploy> = Vec::new();
    let mut deployed: Vec<(usize, usize)> = Vec::new();
    for &(off, len) in &it.deploys {
        let (off, len) = (off as usize, len as usize);
        let end = off.saturating_add(len);
        if end > code.len() && len > MAX_DEPLOYED_LEN {
            unanalysed_deploys.push(UnanalysedDeploy {
                mem: None, len: Some(len), code_offset: Some(off), reason: GapReason::Oversized,
            });
            continue;
        }
        // Analysed even when init code also runs part of it (a shared
        // helper): what is returned is deployed, whatever else it is. A
        // constructor that returns itself is followed until the nesting
        // limit, which is reported.
        deployed.push((off, len));
    }
    deployed.sort_unstable();

    unanalysed_deploys.extend(it.gaps.iter().map(|(&(mem, len), &reason)| UnanalysedDeploy {
        mem: mem.map(|m| m as usize),
        len: len.map(|l| l as usize),
        code_offset: None,
        reason,
    }));
    unanalysed_deploys.sort_unstable();

    let patched_operands = it.patched.iter()
        .map(|(&(o, l), r)| ((o as usize, l as usize),
            r.iter().map(|&(a, b)| (a as usize, b as usize)).collect()))
        .collect();
    Facts {
        deployed,
        patched_operands,
        unanalysed_deploys,
        live: if exact { it.reached.clone() } else { linear_live(dis, metadata_start) },
        metadata_start,
        calls: it.calls,
        reentrancy,
        unresolved_jumps: it.unresolved,
        complete: it.complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// States at one pc are deduplicated by full equality, so the hash only
    /// buckets them — but a field left out of it would put states differing
    /// only there in one bucket, degrading the per-pc set to a linear scan.
    /// Every field but `pc` (states are already keyed by it) must move the
    /// hash. The exhaustive destructuring makes adding a field without
    /// listing it here a compile error.
    #[test]
    fn fingerprint_covers_every_field() {
        let base = State {
            pc: 0, stack: Vec::new(), interactions: Vec::new(), pre_slots: Vec::new(),
            sloaded: Vec::new(), executed: Vec::new(), used: Vec::new(),
            mem_tainted: false, read_calldata: false, pending: Vec::new(),
            sticky: Vec::new(), copies: Vec::new(), orphaned: Vec::new(),
        };
        let State {
            pc: _, stack: _, interactions: _, pre_slots: _, sloaded: _, executed: _, used: _,
            mem_tainted: _, read_calldata: _, pending: _, sticky: _, copies: _, orphaned: _,
        } = &base;

        let variants: Vec<(&str, fn(&mut State))> = vec![
            ("stack",         |s| s.stack.push(V::Unknown)),
            ("interactions",  |s| s.interactions.push(0)),
            ("pre_slots",     |s| s.pre_slots.push(((0, 0), 0, (0, false)))),
            ("sloaded",       |s| s.sloaded.push(((0, 0), (0, false)))),
            ("executed",      |s| s.executed.push(0)),
            ("used",          |s| s.used.push(0)),
            ("mem_tainted",   |s| s.mem_tainted = true),
            ("read_calldata", |s| s.read_calldata = true),
            ("pending",       |s| s.pending.push((0, 0, None))),
            ("sticky",        |s| s.sticky.push(0)),
            ("copies",        |s| s.copies.push((Mem::Unknown, 0, 0, false))),
            ("orphaned",      |s| s.orphaned.push(0)),
        ];
        for (name, change) in variants {
            let mut s = base.clone();
            change(&mut s);
            assert_ne!(s.fingerprint(), base.fingerprint(), "`{name}` is not in the fingerprint");
        }
    }
}
