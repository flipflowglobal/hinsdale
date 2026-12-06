// src/disasm.rs — Linear-sweep disassembler with JUMPDEST map

use crate::opcodes::{lookup, is_push, push_size};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

/// A single decoded instruction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    pub offset:   usize,
    pub opcode:   u8,
    pub mnemonic: String,
    pub imm:      Option<String>,    // hex immediate if PUSH
    pub imm_u256: Option<u64>,       // numeric value if fits in u64
    pub category: String,
    pub stack_in: i8,
    pub stack_out:i8,
    /// True when a PUSH's immediate runs past the end of the code. `imm` then
    /// holds the bytes that *are* present (possibly none) and `imm_u256` is
    /// None, because a partial immediate is not a value.
    pub truncated: bool,
}

/// Full disassembly result.
#[derive(Debug, Serialize, Deserialize)]
pub struct Disassembly {
    pub instructions:  Vec<Instruction>,
    pub jumpdests:     Vec<usize>,       // all valid JUMPDEST offsets
    pub total_bytes:   usize,
    pub instruction_count: usize,
}

/// Disassemble raw bytes in a single linear sweep. Accounts for every input
/// byte, including a PUSH immediate cut short by the end of the code.
pub fn disassemble(bytecode: &[u8]) -> Disassembly {
    let mut instructions = Vec::with_capacity(bytecode.len() / 2);
    let mut jumpdests: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < bytecode.len() {
        let byte = bytecode[i];
        let op   = lookup(byte);
        let imm_len = push_size(byte) as usize;

        // Bytes of immediate actually available. Code can end mid-instruction —
        // in real contracts the trailing CBOR metadata routinely decodes as a
        // PUSH whose immediate overruns the end. Those bytes must still be
        // accounted for, or the disassembly silently loses input.
        let avail = (bytecode.len() - i - 1).min(imm_len);
        let truncated = imm_len > 0 && avail < imm_len;

        let (imm_hex, imm_u64) = if imm_len == 0 {
            (None, None)
        } else {
            let raw = &bytecode[i + 1 .. i + 1 + avail];
            let hex = if raw.is_empty() { None } else { Some(hex::encode(raw)) };
            // A partial immediate has no numeric value; only a complete one does.
            // Any width counts as long as the value fits in 64 bits: PUSH32
            // 0x00…05 is the number 5, and missing it let a jump to it skip
            // target validation. Leading zero bytes don't change the value.
            let num: Option<u64> = if truncated {
                None
            } else {
                let significant = &raw[raw.iter().position(|b| *b != 0).unwrap_or(raw.len())..];
                (significant.len() <= 8).then(|| {
                    let mut buf = [0u8; 8];
                    buf[8 - significant.len()..].copy_from_slice(significant);
                    u64::from_be_bytes(buf)
                })
            };
            (hex, num)
        };

        if byte == 0x5b {
            jumpdests.push(i);
        }

        instructions.push(Instruction {
            offset:    i,
            opcode:    byte,
            mnemonic:  op.mnemonic.to_string(),
            imm:       imm_hex,
            imm_u256:  imm_u64,
            category:  op.category.to_string(),
            stack_in:  op.stack_in,
            stack_out: op.stack_out,
            truncated,
        });

        i += 1 + avail;
    }

    let count = instructions.len();
    Disassembly {
        instructions,
        jumpdests,
        total_bytes: bytecode.len(),
        instruction_count: count,
    }
}

/// Build a fast set of valid jump destinations for CFG analysis.
pub fn jumpdest_set(disasm: &Disassembly) -> FxHashSet<usize> {
    disasm.jumpdests.iter().copied().collect()
}
