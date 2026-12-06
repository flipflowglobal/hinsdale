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
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};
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

/// What a call's success flag has been turned into. ISZERO flips it; any
/// other transformation loses track of which way round it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Pol {
    /// nonzero ⇔ the call succeeded
    Pos,
    /// nonzero ⇔ the call failed (`iszero(ok)`)
    Neg,
    /// some other function of the flag; it may or may not distinguish the
    /// outcomes, so reaching a sink still counts as handling the result —
    /// guessing "no" would flag unusual but valid checks
    Any,
    /// a constant: the same value whether the call succeeded or failed
    /// (`ok | 1`, `ok * 0`). Branching on it, or storing it, examines nothing.
    Lost,
}

impl Pol {
    fn flip(self) -> Pol {
        match self {
            Pol::Pos => Pol::Neg,
            Pol::Neg => Pol::Pos,
            other => other,
        }
    }

    /// What `op` with one constant operand `c` does to a 0/1 success flag.
    /// Unary ops pass `c = None`.
    fn through(self, op: u8, c: Option<u64>) -> Pol {
        match (op, c) {
            (0x15, _)                        => self.flip(),  // ISZERO
            (0x19, _)                        => Pol::Lost,    // NOT: ~0, ~1 both nonzero
            (0x14, Some(1))                  => self,         // ok == 1
            (0x14, Some(0))                  => self.flip(),  // ok == 0
            (0x14, Some(_))                  => Pol::Lost,    // ok == c>1: always 0
            (0x01 | 0x17 | 0x18, Some(0))    => self,         // + 0, | 0, ^ 0
            (0x01 | 0x17, Some(_))           => Pol::Lost,    // + c, | c (c ≠ 0): always nonzero
            (0x18, Some(1))                  => self.flip(),  // ^ 1
            (0x18, Some(_))                  => Pol::Lost,    // ^ c (c > 1): always nonzero
            (0x02, Some(0))                  => Pol::Lost,    // * 0
            (0x02, Some(_))                  => self,         // * c: 0 or c
            (0x16, Some(c)) if c & 1 == 1    => self,         // & odd: keeps bit 0
            (0x16, Some(_))                  => Pol::Lost,    // & even: always 0
            _ if self == Pol::Lost           => Pol::Lost,
            _                                => Pol::Any,
        }
    }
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

#[derive(Clone)]
struct State {
    pc:         usize,          // instruction index
    stack:      Vec<V>,
    /// Re-entrant calls on this path not known to have failed. A failed call
    /// rolls back the callee — and any re-entry into us — so writes after it
    /// cannot act on stale state.
    interactions: Vec<u32>,
    /// Guard candidates: (slot, value) constant writes made before any
    /// re-entrant call, to a constant slot this path had already SLOADed.
    pre_slots:  Vec<(u64, u64)>,
    /// Constant slots SLOADed on this path (the guard's entry check).
    sloaded:    Vec<u64>,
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
    pending:    Vec<(u32, usize)>,
    /// Calls executed again — a loop — while an earlier execution was still
    /// a live interaction. Ids are per instruction, so a later iteration's
    /// failure cannot tell its own writes from the earlier, successful
    /// iteration's; for these ids, failure rolls nothing back.
    sticky:     Vec<u32>,
    /// CODECOPYs of a constant code region on this path: (memory destination
    /// if constant, code offset, length). A RETURN is explained as deployed
    /// code only by a copy on its own path.
    copies:     Vec<(Option<u64>, u64, u64)>,
    /// Calls executed again — a loop — whose earlier execution's flag was
    /// never used and is gone from the stack: that execution's result was
    /// discarded, whatever later iterations do with theirs.
    orphaned:   Vec<u32>,
}

/// Distinct CODECOPYs remembered per path. Constructors make one; runtimes
/// rarely make any. Beyond this, further copies are not remembered, and a
/// return they would have explained is reported as unanalysed instead.
const MAX_COPIES_PER_PATH: usize = 16;

impl State {
    fn fingerprint(&self) -> u64 {
        let mut h = FxHasher::default();
        self.stack.hash(&mut h);
        self.interactions.hash(&mut h);
        self.pre_slots.hash(&mut h);
        self.sloaded.hash(&mut h);
        self.executed.hash(&mut h);
        self.used.hash(&mut h);
        self.mem_tainted.hash(&mut h);
        self.read_calldata.hash(&mut h);
        self.pending.hash(&mut h);
        self.sticky.hash(&mut h);
        self.copies.hash(&mut h);
        self.orphaned.hash(&mut h);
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
            // A constant derived from the flag carries no outcome: branching
            // on `ok | 1` or storing `ok * 0` examines nothing.
            if pol != Pol::Lost {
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
                let c = args.iter().find_map(|v| match v { V::Const(c) => Some(*c), _ => None });
                let c = if args.len() == 1 { None } else { c };
                V::Call(id, pol.through(op, c))
            }
            _ => otherwise,
        }
    }

    /// On this path the call is known to have failed: its callee, and any
    /// re-entry through it, was rolled back. It is no longer an interaction,
    /// and writes already attributed to it are not reentrancy.
    fn call_failed(&mut self, id: u32) {
        if self.sticky.binary_search(&id).is_ok() {
            return;     // an earlier execution of this call may have succeeded
        }
        self.interactions.retain(|c| *c != id);
        self.pending.retain(|(c, _)| *c != id);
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
    reached:    Vec<bool>,
    unresolved: usize,
    complete:   bool,
    /// Code regions (offset, length) some path copied with CODECOPY and then
    /// handed back with RETURN.
    deploys:    FxHashSet<(u64, u64)>,
    /// RETURNs no copy on their own path explains that may be deployed code:
    /// (memory offset, length) where constant → CODECOPY partly fills it.
    gaps:       FxHashMap<(Option<u64>, Option<u64>), GapReason>,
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

    /// Exploration lost this path (an unresolved jump, a budget cap). Whether
    /// it would have committed is unknown, so its storage-after-call writes
    /// are reported: for reentrancy, unknown must not read as safe. (Its
    /// unused call flags are not: their later use is equally unknown.)
    fn lose_path(&mut self, st: &State) {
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
    fn record_return(&mut self, st: &State, mem: V, len: V) {
        let konst = |v: V| match v { V::Const(c) => Some(c), _ => None };
        let (mem, len) = (konst(mem), konst(len));
        let copy = len.and_then(|l| st.copies.iter().find(|(d, _, cl)| {
            *cl == l && match (*d, mem) { (Some(a), Some(b)) => a == b, _ => true }
        }));
        if let Some(&(_, off, l)) = copy {
            self.deploys.insert((off, l));
            return;
        }
        let chunked = match (mem, len) {
            (Some(m), Some(l)) => st.copies.iter().any(|(d, _, cl)| {
                d.is_some_and(|d| d < m.saturating_add(l) && m < d.saturating_add(*cl))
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
        for (cid, sstore) in &st.pending {
            self.reentrancy.insert(ReentrancyFact {
                call_offset:   self.calls[*cid as usize].offset,
                sstore_offset: *sstore,
            });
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
        let mut seen: FxHashMap<usize, FxHashSet<u64>> = FxHashMap::default();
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
            if !at.insert(st.fingerprint()) {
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
                if steps > MAX_STEPS || st.stack.len() > MAX_STACK {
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
                if st.stack.len() < lookup(op).stack_in.max(0) as usize {
                    continue 'paths;
                }
                self.reached[st.pc] = true;
                if matches!(op, 0x35..=0x37) {        // CALLDATALOAD/SIZE/COPY
                    st.read_calldata = true;
                }

                match op {
                    // ── stack movement: never a "use" ───────────────────
                    0x5f => st.stack.push(V::Const(0)),
                    0x60..=0x7f => st.stack.push(match (ins.truncated, ins.imm_u256) {
                        (false, Some(n)) => V::Const(n),
                        _                => V::Unknown,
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
                            st.stack.push(V::Created(id, pol.flip()));    // ISZERO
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
                    0x54 => {
                        let key = st.pop();
                        st.consume(key);
                        if let V::Const(k) = key {
                            if st.sloaded.len() < MAX_PRE_SLOTS {
                                insert_sorted(&mut st.sloaded, k);
                            }
                        }
                        st.stack.push(V::Unknown);
                    }

                    // ── storage writes ──────────────────────────────────
                    0x55 => {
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
                                if let (V::Const(k), V::Const(v)) = (key, val) {
                                    if st.sloaded.binary_search(&k).is_ok() {
                                        st.pre_slots.retain(|(slot, _)| *slot != k);
                                        if st.pre_slots.len() < MAX_PRE_SLOTS {
                                            st.pre_slots.push((k, v));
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
                                let guard_restore = match (key, val) {
                                    (V::Const(k), V::Const(v)) => st.pre_slots.iter()
                                        .any(|(slot, before)| *slot == k && *before != v),
                                    _ => false,
                                };
                                if !guard_restore {
                                    for cid in st.interactions.clone() {
                                        insert_sorted(&mut st.pending, (cid, ins.offset));
                                    }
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
                        if matches!(op, 0xf1 | 0xf2 | 0xf4) && !stipend {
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
                        st.stack.push(V::Call(id, Pol::Pos));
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
                        st.consume(cond);

                        let take   = !matches!(cond, V::Const(0));
                        let fall   = !matches!(cond, V::Const(c) if c != 0);

                        // Branching on a success flag tells each side the
                        // outcome: the jump is taken when cond is nonzero.
                        let (failed_if_taken, failed_if_fall) = match cond {
                            V::Call(id, Pol::Pos) | V::Created(id, Pol::Pos) => (None, Some(id)),
                            V::Call(id, Pol::Neg) | V::Created(id, Pol::Neg) => (Some(id), None),
                            _ => (None, None),
                        };

                        if take {
                            match self.resolve(target) {
                                Some(next) => {
                                    let mut branch = st.clone();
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
                    }
                    0x39 => {                                       // CODECOPY
                        let dest = st.pop();
                        let src = st.pop();
                        let len = st.pop();
                        for v in [dest, src, len] {
                            st.consume(v);
                        }
                        if let (V::Const(o), V::Const(l)) = (src, len) {
                            let mem = match dest { V::Const(m) => Some(m), _ => None };
                            if st.copies.len() < MAX_COPIES_PER_PATH {
                                insert_sorted(&mut st.copies, (mem, o, l));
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
                        if len != V::Const(0) {
                            st.mem_tainted = true;
                        }
                    }
                    0x51 => {                                       // MLOAD
                        let off = st.pop();
                        st.consume(off);
                        let out = if st.mem_tainted && !is_low_memory(off) {
                            V::Calldata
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
                        st.stack.push(V::Created(id, Pol::Pos));
                    }

                    // ── everything else: generic effect ─────────────────
                    _ => {
                        let o = lookup(op);
                        let args: Vec<V> = (0..o.stack_in.max(0)).map(|_| st.pop()).collect();
                        let tainted = args.contains(&V::Calldata);
                        let fallback = if tainted { V::Calldata } else { V::Unknown };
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

    let mut it = Interp {
        dis,
        index_of,
        jumpdests: dis.jumpdests.iter().copied().collect(),
        call_id,
        calls,
        reentrancy: FxHashSet::default(),
        reached: vec![false; n_ins],
        unresolved: 0,
        complete: true,
        deploys: FxHashSet::default(),
        gaps: FxHashMap::default(),
    };
    if n_ins > 0 {
        it.run();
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
        let executed_here = dis.instructions.iter().zip(&it.reached)
            .any(|(ins, r)| *r && ins.offset >= off && ins.offset < end);
        if !executed_here {
            deployed.push((off, len));
        }
    }
    deployed.sort_unstable();

    unanalysed_deploys.extend(it.gaps.iter().map(|(&(mem, len), &reason)| UnanalysedDeploy {
        mem: mem.map(|m| m as usize),
        len: len.map(|l| l as usize),
        code_offset: None,
        reason,
    }));
    unanalysed_deploys.sort_unstable();

    Facts {
        deployed,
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

    /// States at one pc are merged by fingerprint, so a field that changes
    /// what a path does later but is left out of it lets one path silently
    /// stand in for another. Every field but `pc` (states are already keyed
    /// by it) must move the fingerprint. The exhaustive destructuring makes
    /// adding a field without listing it here a compile error.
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
            ("pre_slots",     |s| s.pre_slots.push((0, 0))),
            ("sloaded",       |s| s.sloaded.push(0)),
            ("executed",      |s| s.executed.push(0)),
            ("used",          |s| s.used.push(0)),
            ("mem_tainted",   |s| s.mem_tainted = true),
            ("read_calldata", |s| s.read_calldata = true),
            ("pending",       |s| s.pending.push((0, 0))),
            ("sticky",        |s| s.sticky.push(0)),
            ("copies",        |s| s.copies.push((None, 0, 0))),
            ("orphaned",      |s| s.orphaned.push(0)),
        ];
        for (name, change) in variants {
            let mut s = base.clone();
            change(&mut s);
            assert_ne!(s.fingerprint(), base.fingerprint(), "`{name}` is not in the fingerprint");
        }
    }
}
