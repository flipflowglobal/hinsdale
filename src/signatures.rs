// src/signatures.rs — Function dispatcher pattern recovery
//
// Solidity compiler emits a dispatcher at the top of runtime bytecode:
//   CALLDATASIZE >= 4 check
//   CALLDATALOAD(0) >> 224  → 4-byte selector
//   EQ selector_constant → JUMPI  (repeated per function)
//
// We scan for PUSH4 values that appear in (EQ → JUMPI) sequences
// and look up the selector in BUILTIN_SELECTORS: a small hand-curated table
// of common ERC / DeFi signatures — not a 4byte.directory mirror. Every entry
// is checked against keccak256 of its signature by tests/selectors.rs, so a
// mislabelled selector fails the build instead of misnaming functions.

use crate::disasm::Disassembly;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

/// A recovered function signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSig {
    pub selector:       String,    // "0xaabbccdd"
    pub selector_u32:   u32,
    pub known_name:     Option<String>,
    pub jump_target:    Option<usize>,  // JUMPDEST offset this dispatch leads to
    pub is_view:        bool,      // heuristic from staticcall context
}

/// All recovered signatures plus event topics.
#[derive(Debug, Serialize, Deserialize)]
pub struct SignatureReport {
    pub functions:    Vec<FunctionSig>,
    pub event_topics: Vec<String>,   // PUSH32 values near LOG opcodes
    pub has_dispatcher: bool,
    pub fallback_offset: Option<usize>,
}

// ── Built-in 4-byte selector table (common ERC / DeFi signatures) ─────────
//
// Data rather than a `match`, so tests/selectors.rs can recompute every
// selector from its signature. Eight entries of the original hand-written
// match were wrong — labels shifted onto neighbouring selectors, plus a
// placeholder — and each one made the analyzer confidently misname a function.
pub const BUILTIN_SELECTORS: &[(u32, &str)] = &[
    // ── Built-in 4-byte selector lookup table (common DeFi / ERC patterns) ────
    (0x06fdde03, "name()"),
    (0x095ea7b3, "approve(address,uint256)"),
    (0x18160ddd, "totalSupply()"),
    (0x23b872dd, "transferFrom(address,address,uint256)"),
    (0x313ce567, "decimals()"),
    (0x39509351, "increaseAllowance(address,uint256)"),
    (0x40c10f19, "mint(address,uint256)"),
    (0x42966c68, "burn(uint256)"),
    (0x42b0b77c, "flashLoanSimple(address,address,uint256,bytes,uint16)"),
    (0x4e71d92d, "claim()"),
    (0x70a08231, "balanceOf(address)"),
    (0x715018a6, "renounceOwnership()"),
    (0x79cc6790, "burnFrom(address,uint256)"),
    (0x8da5cb5b, "owner()"),
    (0x8456cb59, "pause()"),
    (0x95d89b41, "symbol()"),
    (0xa0712d68, "mint(uint256)"),
    (0xa217fddf, "DEFAULT_ADMIN_ROLE()"),
    (0xa22cb465, "setApprovalForAll(address,bool)"),
    (0xa9059cbb, "transfer(address,uint256)"),
    (0xb88d4fde, "safeTransferFrom(address,address,uint256,bytes)"),
    (0xc87b56dd, "tokenURI(uint256)"),
    (0xd0e30db0, "deposit()"),
    (0xd547741f, "revokeRole(bytes32,address)"),
    (0xdd62ed3e, "allowance(address,address)"),
    (0xe63d38ed, "disperseEther(address[],uint256[])"),
    (0xf2fde38b, "transferOwnership(address)"),
    (0xf851a440, "admin()"),
    (0x2e1a7d4d, "withdraw(uint256)"),
    (0x3ccfd60b, "withdraw()"),
    (0x4782f779, "withdrawETH(address,uint256)"),
    (0x205c2878, "withdrawTo(address,uint256)"),
    (0x839006f2, "rescue(address)"),
    (0x0b187dd3, "flash(address,uint256)"),
    (0x1b11d0ff, "executeOperation(address,uint256,uint256,address,bytes)"),
    (0x2301d775, "profitWallet()"),
    (0x5c975abb, "paused()"),
    (0x3f4ba83a, "unpause()"),
    (0x4f1ef286, "upgradeToAndCall(address,bytes)"),
    (0x52d1902d, "proxiableUUID()"),
    (0x3659cfe6, "upgradeTo(address)"),
    // Aave V3
    (0xe8eda9df, "deposit(address,uint256,address,uint16)"),     // Aave V2 LendingPool
    (0x69328dec, "withdraw(address,uint256,address)"),
    (0x573ade81, "repay(address,uint256,uint256,address)"),
    (0x617ba037, "supply(address,uint256,address,uint16)"),
    (0xa415bcad, "borrow(address,uint256,uint256,uint16,address)"),
    // Uniswap V3 pool (getReserves is a V2 pair)
    (0x128acb08, "swap(address,bool,int256,uint160,bytes)"),
    (0x1a686502, "liquidity()"),
    (0x514ea4bf, "positions(bytes32)"),
    (0xf30dba93, "ticks(int24)"),
    (0x3850c7bd, "slot0()"),
    (0x0902f1ac, "getReserves()"),
    // ERC-1155
    (0xf242432a, "safeTransferFrom(address,address,uint256,uint256,bytes)"),
    (0x2eb2c2d6, "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"),
];

fn builtin_4byte(sel: u32) -> Option<&'static str> {
    BUILTIN_SELECTORS.iter().find(|(s, _)| *s == sel).map(|(_, name)| *name)
}

/// Recover function selectors from the bytecode dispatcher pattern.
pub fn recover_signatures(disasm: &Disassembly) -> SignatureReport {
    let instrs = &disasm.instructions;
    let mut functions: Vec<FunctionSig> = Vec::new();
    let mut event_topics: Vec<String> = Vec::new();
    let mut has_dispatcher = false;
    let mut fallback_offset: Option<usize> = None;
    let mut seen_selectors: FxHashMap<u32, usize> = FxHashMap::default(); // selector -> idx

    // Slide a window looking for (PUSH4 selector)(EQ)(JUMPI) pattern
    // and also (PUSH4 selector)(EQ)(PUSH ...)(JUMPI) — solc sometimes
    // inserts a dup before jumpi.
    let n = instrs.len();

    for i in 0..n.saturating_sub(2) {
        let ins = &instrs[i];

        // PUSH4 → likely a selector
        if ins.opcode == 0x63 {
            if let Some(val) = ins.imm_u256 {
                let sel = val as u32;

                // Look ahead up to 5 instructions for EQ + JUMPI
                let window_end = (i + 6).min(n);
                let window     = &instrs[i + 1..window_end];

                let has_eq   = window.iter().any(|x| x.opcode == 0x14);
                let has_jumpi = window.iter().any(|x| x.opcode == 0x57);

                if has_eq && has_jumpi {
                    has_dispatcher = true;

                    // Resolve jump target: look for PUSH before JUMPI
                    let jump_target = window.iter()
                        .rev()
                        .find(|x| x.opcode == 0x57)
                        .and_then(|_| {
                            // the push right before jumpi
                            window.windows(2)
                                .find(|w| w[1].opcode == 0x57 && (0x60..=0x7f).contains(&w[0].opcode))
                                .and_then(|w| w[0].imm_u256)
                                .map(|v| v as usize)
                        });

                    if !seen_selectors.contains_key(&sel) {
                        seen_selectors.insert(sel, functions.len());
                        functions.push(FunctionSig {
                            selector:     format!("0x{:08x}", sel),
                            selector_u32: sel,
                            known_name:   builtin_4byte(sel).map(str::to_string),
                            jump_target,
                            is_view:      false,
                        });
                    }
                }
            }
        }

        // Detect event topics: PUSH32 near a LOG opcode
        if ins.opcode == 0x7f {
            let nearby_log = instrs[i..]
                .iter()
                .take(6)
                .any(|x| (0xa0..=0xa4).contains(&x.opcode));
            if nearby_log {
                if let Some(ref hex) = ins.imm {
                    if !event_topics.contains(hex) {
                        event_topics.push(format!("0x{}", hex));
                    }
                }
            }
        }
    }

    // Detect fallback: CALLDATASIZE == 0 path or last JUMPI fallthrough
    if let Some(last_jumpi) = instrs.iter().rev().find(|x| x.opcode == 0x57) {
        fallback_offset = Some(last_jumpi.offset);
    }

    SignatureReport { functions, event_topics, has_dispatcher, fallback_offset }
}
