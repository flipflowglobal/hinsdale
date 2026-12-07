// src/asm.rs — EVM assembler: mnemonics + labels → deployable bytecode
//
// The inverse of `disasm`. Together the two give a round-trip invariant that
// fuzzes both directions against real bytecode:
//
//     assemble(to_asm_source(disassemble(x))) == x
//
// Source syntax
// -------------
//   ; comment                  both `;` and `//` run to end of line
//   loop:                      label definition (own line, or before an instr)
//   PUSH1 0x20                 explicit width, operand left-padded
//   PUSH 0x20                  width inferred from the operand
//   PUSH loop                  operand is a label; width settled during layout
//   JUMPI                      no operand
//   .byte 0xfe                 raw bytes, any length — used for invalid
//                              opcodes, trailing CBOR metadata and truncated
//                              PUSH tails, so any input can round-trip
//
// Operands accept `0x`-prefixed hex, bare decimal, or a label name.
//
// What this does NOT do: no expressions, no macros, no stack-balance checking.
// Stack balance is not statically decidable across computed jumps, and a
// heuristic check would reject correct hand-written code, so it is left out
// rather than shipped unsound. JUMPDEST validity, which IS decidable for
// constant targets, is enforced — see `validate_jumpdests`.

use crate::disasm::Disassembly;
use crate::opcodes::{from_mnemonic, is_push, lookup, push_size, OpcodeCategory};
use serde::{Deserialize, Serialize};
use rustc_hash::{FxHashMap, FxHashSet};

/// EIP-170: deployed runtime code may not exceed 24576 bytes.
pub const MAX_RUNTIME_SIZE: usize = 24576;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmError {
    /// 1-based source line, or 0 for errors not tied to a line.
    pub line:    usize,
    pub message: String,
}

impl std::fmt::Display for AsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

fn err(line: usize, message: impl Into<String>) -> AsmError {
    AsmError { line, message: message.into() }
}

/// Successful assembly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assembled {
    pub bytecode:   Vec<u8>,
    /// label name → byte offset
    pub labels:     FxHashMap<String, usize>,
    /// Offsets of every JUMPDEST in the output.
    pub jumpdests:  Vec<usize>,
    /// Layout iterations needed to settle PUSH widths (see `layout`).
    pub passes:     usize,
}

impl Assembled {
    pub fn hex(&self) -> String { hex::encode(&self.bytecode) }
    pub fn len(&self) -> usize { self.bytecode.len() }
    pub fn is_empty(&self) -> bool { self.bytecode.is_empty() }
}

// ── Intermediate representation ───────────────────────────────────────────

#[derive(Debug, Clone)]
enum Item {
    /// Literal bytes: an opcode with its immediate already resolved, or `.byte`.
    Bytes(Vec<u8>),
    /// A PUSH whose immediate is a label address. A bare `PUSH label` starts
    /// at one byte and grows during layout; an explicit `PUSHn label` is
    /// `fixed` at n bytes, and a target that does not fit is an error.
    LabelPush { label: String, width: u8, fixed: bool, line: usize },
    /// A label definition — occupies no space.
    Label { name: String },
}

impl Item {
    fn size(&self) -> usize {
        match self {
            Item::Bytes(b)                 => b.len(),
            Item::LabelPush { width, .. }  => 1 + *width as usize,
            Item::Label { .. }             => 0,
        }
    }
}

/// Minimum bytes needed to represent `value` (never zero — PUSH0 is a distinct
/// opcode and is not produced by label references).
fn width_for(value: usize) -> u8 {
    let mut w = 1u8;
    while w < 32 && value >= 1usize << (8 * w as u32) {
        w += 1;
    }
    w
}

fn encode_be(value: usize, width: u8) -> Vec<u8> {
    let w = width as usize;
    let full = value.to_be_bytes();
    let mut out = vec![0u8; w];
    let take = w.min(full.len());
    out[w - take..].copy_from_slice(&full[full.len() - take..]);
    out
}

// ── Operand parsing ───────────────────────────────────────────────────────

enum Operand {
    Number(Vec<u8>),   // big-endian, minimal length (at least 1 byte)
    Label(String),
}

fn parse_operand(tok: &str, line: usize) -> Result<Operand, AsmError> {
    let t = tok.trim();
    if t.is_empty() {
        return Err(err(line, "empty operand"));
    }

    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        let clean: String = h.chars().filter(|c| *c != '_').collect();
        if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(err(line, format!("malformed hex operand `{t}`")));
        }
        // Pad to an even number of nibbles so hex::decode accepts it.
        let padded = if clean.len() % 2 == 1 { format!("0{clean}") } else { clean };
        let bytes = hex::decode(&padded)
            .map_err(|e| err(line, format!("malformed hex operand `{t}`: {e}")))?;
        if bytes.len() > 32 {
            return Err(err(line, format!("operand `{t}` exceeds 32 bytes")));
        }
        return Ok(Operand::Number(bytes));
    }

    if t.chars().all(|c| c.is_ascii_digit()) {
        let be = decimal_to_word(t)
            .ok_or_else(|| err(line, format!("decimal operand `{t}` exceeds 256 bits")))?;
        let first = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
        return Ok(Operand::Number(be[first..].to_vec()));
    }

    if is_label_name(t) {
        return Ok(Operand::Label(t.to_string()));
    }

    Err(err(line, format!("operand `{t}` is neither a number nor a valid label name")))
}

/// Parse a decimal string into a big-endian 256-bit word, or None if it
/// overflows. PUSH32 takes a full word, so decimal operands must too.
fn decimal_to_word(digits: &str) -> Option<[u8; 32]> {
    let mut word = [0u8; 32];
    for d in digits.bytes() {
        // word = word * 10 + d, carried byte by byte from the low end.
        let mut carry = (d - b'0') as u32;
        for byte in word.iter_mut().rev() {
            let v = *byte as u32 * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(word)
}

fn is_label_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_' || c == '.').unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}

fn strip_comment(line: &str) -> &str {
    let semi = line.find(';');
    let slash = line.find("//");
    let cut = match (semi, slash) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None)    => Some(a),
        (None, Some(b))    => Some(b),
        (None, None)       => None,
    };
    match cut {
        Some(i) => &line[..i],
        None    => line,
    }
}

// ── Pass 1: parse source into items ───────────────────────────────────────

fn parse(src: &str) -> Result<Vec<Item>, Vec<AsmError>> {
    let mut items: Vec<Item> = Vec::new();
    let mut errors: Vec<AsmError> = Vec::new();
    let mut seen: FxHashSet<String> = FxHashSet::default();

    for (idx, raw) in src.lines().enumerate() {
        let line = idx + 1;
        let mut rest = strip_comment(raw).trim();

        // Leading label definitions, possibly several, possibly followed by code.
        while let Some(colon) = rest.find(':') {
            let (head, tail) = rest.split_at(colon);
            let name = head.trim();
            if name.is_empty() || !is_label_name(name) {
                errors.push(err(line, format!("invalid label name `{name}`")));
                rest = tail[1..].trim();
                continue;
            }
            if !seen.insert(name.to_string()) {
                errors.push(err(line, format!("duplicate label `{name}`")));
            }
            items.push(Item::Label { name: name.to_string() });
            rest = tail[1..].trim();
        }

        if rest.is_empty() {
            continue;
        }

        let mut toks = rest.split_whitespace();
        let head = toks.next().unwrap();
        let operand_tok = toks.next();
        if let Some(extra) = toks.next() {
            errors.push(err(line, format!("unexpected trailing token `{extra}`")));
            continue;
        }

        // `.byte` / `.bytes` — raw data, any length.
        if head.eq_ignore_ascii_case(".byte") || head.eq_ignore_ascii_case(".bytes") {
            match operand_tok {
                None => errors.push(err(line, format!("`{head}` requires a hex operand"))),
                Some(t) => {
                    let h = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
                    let clean: String = h.chars().filter(|c| *c != '_').collect();
                    if clean.is_empty() || clean.len() % 2 != 0
                        || !clean.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        errors.push(err(line,
                            format!("`{head}` needs an even-length hex string, got `{t}`")));
                    } else {
                        match hex::decode(&clean) {
                            Ok(b)  => items.push(Item::Bytes(b)),
                            Err(e) => errors.push(err(line, format!("{head}: {e}"))),
                        }
                    }
                }
            }
            continue;
        }

        // Bare `PUSH` — width inferred from the operand.
        if head.eq_ignore_ascii_case("PUSH") {
            let Some(t) = operand_tok else {
                errors.push(err(line, "PUSH requires an operand (use PUSH0 for a literal zero)"));
                continue;
            };
            match parse_operand(t, line) {
                Err(e) => errors.push(e),
                Ok(Operand::Label(name)) =>
                    items.push(Item::LabelPush { label: name, width: 1, fixed: false, line }),
                Ok(Operand::Number(bytes)) => {
                    let w = bytes.len().max(1) as u8;
                    let mut out = vec![0x5f + w];        // PUSH1..PUSH32
                    out.extend_from_slice(&bytes);
                    items.push(Item::Bytes(out));
                }
            }
            continue;
        }

        let Some(code) = from_mnemonic(head) else {
            errors.push(err(line, format!("unknown mnemonic `{head}`")));
            continue;
        };

        // Immediates follow the same rule as the disassembler and the EVM's
        // own JUMPDEST analysis for legacy code: only PUSH1..PUSH32 have one.
        // The opcode table also records EOF immediates (RJUMP, RJUMPI,
        // RJUMPV), but those exist only inside EOF containers; in legacy
        // bytecode 0xe0..0xe2 are single-byte invalid opcodes. Using the EOF
        // widths here made the assembler the inverse of a different
        // disassembler, and let a label on RJUMP turn into a PUSH.
        let imm = push_size(code) as usize;

        if imm == 0 {
            if let Some(t) = operand_tok {
                errors.push(err(line, format!("`{head}` takes no operand, got `{t}`")));
                continue;
            }
            items.push(Item::Bytes(vec![code]));
            continue;
        }

        // PUSH1..PUSH32 with an explicit width.
        let Some(t) = operand_tok else {
            // Emitting the bare opcode here would turn whatever follows into
            // its immediate: `PUSH2` then `STOP` would assemble as one PUSH2
            // and the STOP would vanish. A truncated PUSH at end of code is
            // written as `.byte`, which is what to_asm_source emits for it.
            errors.push(err(line, format!(
                "`{head}` requires a {imm}-byte operand (write a PUSH truncated by end of code as `.byte`)"
            )));
            continue;
        };

        match parse_operand(t, line) {
            Err(e) => errors.push(e),
            Ok(Operand::Label(name)) => {
                items.push(Item::LabelPush { label: name, width: imm as u8, fixed: true, line });
            }
            Ok(Operand::Number(bytes)) => {
                if bytes.len() > imm {
                    errors.push(err(line, format!(
                        "operand `{t}` is {} bytes, too wide for {head} ({imm} bytes)",
                        bytes.len()
                    )));
                    continue;
                }
                let mut out = vec![code];
                out.extend(std::iter::repeat(0u8).take(imm - bytes.len()));
                out.extend_from_slice(&bytes);
                items.push(Item::Bytes(out));
            }
        }
    }

    if errors.is_empty() { Ok(items) } else { Err(errors) }
}

// ── Pass 2: layout — settle label offsets and PUSH widths ─────────────────
//
// A label-referencing PUSH is only as wide as its target offset demands, but
// widening one PUSH shifts every later label, which can push another target
// over a byte boundary and force it wider too. So widths are iterated to a
// fixed point. Widths only ever grow and are capped at 32, so this terminates;
// in practice it settles in two or three passes.
//
// Only bare `PUSH label` is sized this way. `PUSH1 label` names its width,
// as `PUSH1 0x1234` does; a target that outgrows it is an error, like the
// too-wide number, rather than a silent PUSH2 that shifts all later code.
// Offsets only grow from pass to pass, so a target that does not fit now
// never will.

fn layout(items: &mut [Item]) -> Result<(FxHashMap<String, usize>, usize), Vec<AsmError>> {
    let mut passes = 0usize;

    loop {
        passes += 1;

        // Assign offsets with the current widths.
        let mut labels: FxHashMap<String, usize> = FxHashMap::default();
        let mut offset = 0usize;
        for item in items.iter() {
            if let Item::Label { name, .. } = item {
                labels.insert(name.clone(), offset);
            }
            offset += item.size();
        }

        // Any reference whose target no longer fits must grow.
        let mut grew = false;
        let mut errors: Vec<AsmError> = Vec::new();
        for item in items.iter_mut() {
            if let Item::LabelPush { label, width, fixed, line } = item {
                let Some(&target) = labels.get(label.as_str()) else {
                    errors.push(err(*line, format!("undefined label `{label}`")));
                    continue;
                };
                let needed = width_for(target);
                if needed > *width && *fixed {
                    errors.push(err(*line, format!(
                        "label `{label}` is at 0x{target:x}, which needs {needed} bytes — too wide for \
                         PUSH{width} (write PUSH{needed}, or a bare PUSH to size it automatically)"
                    )));
                } else if needed > *width {
                    *width = needed;
                    grew = true;
                }
            }
        }

        if !errors.is_empty() {
            return Err(errors);
        }
        if !grew {
            return Ok((labels, passes));
        }
        if passes > 64 {
            return Err(vec![err(0, "label layout failed to converge")]);
        }
    }
}

// ── Pass 3: emit ──────────────────────────────────────────────────────────

fn emit(items: &[Item], labels: &FxHashMap<String, usize>) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        match item {
            Item::Bytes(b) => out.extend_from_slice(b),
            Item::Label { .. } => {}
            Item::LabelPush { label, width, .. } => {
                let target = labels[label.as_str()];
                out.push(0x5f + *width);                 // PUSH<width>
                out.extend_from_slice(&encode_be(target, *width));
            }
        }
    }
    out
}

// ── Validation: constant jump targets must be JUMPDESTs ───────────────────

/// For every JUMP/JUMPI immediately preceded by a constant PUSH, require that
/// the pushed value is a JUMPDEST offset. This is the same resolution rule the
/// CFG builder uses, and it catches the dominant hand-assembly error: a jump
/// landing mid-instruction or one byte off a JUMPDEST.
///
/// Computed targets (a jump fed by arithmetic or a stack value) are not checked
/// because they are not statically known — this is a soundness floor, not a
/// completeness claim.
pub fn validate_jumpdests(bytecode: &[u8]) -> Vec<AsmError> {
    let dis = crate::disasm::disassemble(bytecode);
    let dests: FxHashSet<usize> = dis.jumpdests.iter().copied().collect();
    let mut errors = Vec::new();

    for (i, instr) in dis.instructions.iter().enumerate() {
        if instr.opcode != 0x56 && instr.opcode != 0x57 {
            continue;
        }
        let Some(prev) = i.checked_sub(1).and_then(|p| dis.instructions.get(p)) else { continue };
        // PUSH0 is a constant zero; is_push only covers PUSH1..PUSH32.
        let target = if prev.opcode == 0x5f {
            0usize
        } else if is_push(prev.opcode) && !prev.truncated {
            let Some(t) = prev.imm_u256 else { continue };    // >8 bytes: not a real offset
            t as usize
        } else {
            continue;
        };

        if !dests.contains(&target) {
            let what = if target >= bytecode.len() {
                format!("past the end of {} bytes of code", bytecode.len())
            } else {
                format!("byte 0x{:02x} ({})", bytecode[target], lookup(bytecode[target]).mnemonic)
            };
            errors.push(err(0, format!(
                "{} at offset 0x{:04x} targets 0x{:04x}, which is not a JUMPDEST — it is {}",
                instr.mnemonic, instr.offset, target, what
            )));
        }
    }
    errors
}

/// Valid jump destinations: 0x5b *opcodes*, found by the same linear sweep
/// the EVM uses. A 0x5b byte inside a PUSH immediate is data, not a JUMPDEST.
fn jumpdests_of(bytecode: &[u8]) -> Vec<usize> {
    crate::disasm::disassemble(bytecode).jumpdests
}

// ── Public entry points ───────────────────────────────────────────────────

/// Assemble source into runtime bytecode. Jump targets are validated.
pub fn assemble(src: &str) -> Result<Assembled, Vec<AsmError>> {
    let mut items = parse(src)?;
    let (labels, passes) = layout(&mut items)?;
    let bytecode = emit(&items, &labels);

    let jump_errors = validate_jumpdests(&bytecode);
    if !jump_errors.is_empty() {
        return Err(jump_errors);
    }

    let jumpdests = jumpdests_of(&bytecode);

    Ok(Assembled { bytecode, labels, jumpdests, passes })
}

/// Assemble without validating jump targets.
///
/// Needed for round-tripping arbitrary on-chain bytecode: real contracts are
/// full of constant PUSHes that are not jump targets at all but happen to sit
/// before a JUMP, and trailing CBOR metadata decodes as nonsense. Reassembly
/// must reproduce those bytes exactly rather than reject them.
pub fn assemble_unchecked(src: &str) -> Result<Assembled, Vec<AsmError>> {
    let mut items = parse(src)?;
    let (labels, passes) = layout(&mut items)?;
    let bytecode = emit(&items, &labels);
    let jumpdests = jumpdests_of(&bytecode);
    Ok(Assembled { bytecode, labels, jumpdests, passes })
}

/// Wrap runtime bytecode in the 13-byte constructor that deploys it.
///
///   PUSH2 <len>     ; [len]
///   DUP1            ; [len, len]
///   PUSH2 <offset>  ; [len, len, offset]        offset of runtime in init code
///   PUSH1 0x00      ; [len, len, offset, 0]
///   CODECOPY        ; copies code[offset..offset+len] → mem[0..len]; [len]
///   PUSH1 0x00      ; [len, 0]
///   RETURN          ; returns mem[0..len]
///
/// PUSH2 is always sufficient: EIP-170 caps runtime code at 24576 bytes.
pub fn wrap_deployer(runtime: &[u8]) -> Result<Vec<u8>, AsmError> {
    if runtime.is_empty() {
        return Err(err(0, "cannot deploy empty runtime code"));
    }
    if runtime[0] == 0xef {
        return Err(err(0,
            "runtime code starts with 0xEF; since London, EIP-3541 rejects contract \
             creation for such code, so deployment would fail"));
    }
    if runtime.len() > MAX_RUNTIME_SIZE {
        return Err(err(0, format!(
            "runtime code is {} bytes, over the EIP-170 limit of {MAX_RUNTIME_SIZE}; \
             deployment would revert",
            runtime.len()
        )));
    }

    const PRELUDE_LEN: usize = 13;
    let len = runtime.len() as u16;
    let off = PRELUDE_LEN as u16;

    let mut out = Vec::with_capacity(PRELUDE_LEN + runtime.len());
    out.push(0x61); out.extend_from_slice(&len.to_be_bytes());   // PUSH2 len
    out.push(0x80);                                              // DUP1
    out.push(0x61); out.extend_from_slice(&off.to_be_bytes());   // PUSH2 offset
    out.push(0x60); out.push(0x00);                              // PUSH1 0
    out.push(0x39);                                              // CODECOPY
    out.push(0x60); out.push(0x00);                              // PUSH1 0
    out.push(0xf3);                                              // RETURN
    debug_assert_eq!(out.len(), PRELUDE_LEN);

    out.extend_from_slice(runtime);
    Ok(out)
}

// ── Disassembly → assembler source ────────────────────────────────────────

/// Render a disassembly as assembler source that reassembles to the same bytes.
///
/// Anything that cannot be expressed as a mnemonic — invalid opcodes, and a
/// trailing PUSH whose immediate is truncated by end of code — is emitted as
/// `.byte`, so every input round-trips.
pub fn to_asm_source(dis: &Disassembly, with_offsets: bool) -> String {
    let mut out = String::new();
    for instr in &dis.instructions {
        let op = lookup(instr.opcode);
        let prefix = if with_offsets {
            format!("{:#06x}  ", instr.offset)
        } else {
            String::new()
        };

        if op.category == OpcodeCategory::Invalid {
            out.push_str(&format!("{prefix}.byte 0x{:02x}\n", instr.opcode));
            continue;
        }

        // A PUSH whose immediate is cut short by the end of the code cannot be
        // written as a mnemonic without inventing the missing bytes, so the
        // opcode and whatever immediate bytes exist are emitted as raw data.
        if instr.truncated {
            let partial = instr.imm.as_deref().unwrap_or("");
            out.push_str(&format!("{prefix}.byte 0x{:02x}{}\n", instr.opcode, partial));
            continue;
        }

        match &instr.imm {
            Some(hex_imm) => out.push_str(&format!("{prefix}{} 0x{}\n", op.mnemonic, hex_imm)),
            None          => out.push_str(&format!("{prefix}{}\n", op.mnemonic)),
        }
    }
    out
}

#[cfg(test)]
mod tests;
