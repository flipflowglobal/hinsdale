// src/security.rs — Bytecode-level security pattern detector

use crate::dataflow;
use crate::disasm::Disassembly;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Critical => "CRITICAL",
            Self::High     => "HIGH",
            Self::Medium   => "MEDIUM",
            Self::Low      => "LOW",
            Self::Info     => "INFO",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity:    Severity,
    pub title:       String,
    pub description: String,
    pub offset:      Option<usize>,
    pub pattern:     String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityReport {
    pub findings:          Vec<Finding>,
    pub has_selfdestruct:  bool,
    pub has_delegatecall:  bool,
    pub has_create2:       bool,
    pub has_staticcall:    bool,
    pub sstore_count:      usize,
    pub sload_count:       usize,
    pub call_count:        usize,
    pub risk_score:        u32,    // 0-100
    /// Byte offset where a compiler metadata tail starts, when one was found
    /// and excluded from analysis.
    pub metadata_start:    Option<usize>,
    /// False when any path went unexplored — a jump whose target could not
    /// be resolved, or a state or step budget hit — so path-based findings
    /// (reentrancy, unchecked returns) may be incomplete. Always false when a
    /// DATAFLOW_INCOMPLETE finding is reported.
    pub dataflow_complete: bool,
    /// Jumps whose target could not be resolved to a JUMPDEST.
    pub unresolved_jumps:  usize,
}

fn finding(sev: Severity, title: &str, desc: &str, offset: Option<usize>, pattern: &str) -> Finding {
    Finding {
        severity: sev,
        title: title.to_string(),
        description: desc.to_string(),
        offset,
        pattern: pattern.to_string(),
    }
}

/// How deep deployed code is followed: a factory's constructor deploying a
/// contract that itself deploys one. Beyond this, regions are not analysed.
const MAX_DEPLOY_DEPTH: usize = 3;

pub fn analyze_security(disasm: &Disassembly) -> SecurityReport {
    analyze_at_depth(disasm, 0)
}

fn analyze_at_depth(disasm: &Disassembly, depth: usize) -> SecurityReport {
    let instrs = &disasm.instructions;
    let facts  = dataflow::analyze(disasm);
    let mut findings: Vec<Finding> = Vec::new();

    let mut has_selfdestruct  = false;
    let mut has_delegatecall  = false;
    let mut has_create2       = false;
    let mut has_staticcall    = false;
    let mut sstore_count      = 0usize;
    let mut sload_count       = 0usize;
    let mut call_count        = 0usize;

    let n = instrs.len();

    for (i, ins) in instrs.iter().enumerate() {
        // Bytes that cannot execute are data — compiler metadata, or anything
        // stranded after a terminator with no JUMPDEST to enter it. Scanning
        // them is how an IPFS hash byte got reported as CREATE2.
        if !facts.live[i] {
            continue;
        }

        match ins.opcode {
            // ── SELFDESTRUCT ─────────────────────────────────────────────
            0xff => {
                has_selfdestruct = true;
                // Check if preceded by owner check (look for caller-based JUMPI in window)
                let protected = instrs[..i].iter().rev().take(30)
                    .any(|x| x.opcode == 0x33 || x.mnemonic.contains("owner"));
                let sev = if protected { Severity::Medium } else { Severity::Critical };
                findings.push(finding(
                    sev,
                    "SELFDESTRUCT present",
                    if protected {
                        "Contract contains SELFDESTRUCT with apparent access control upstream"
                    } else {
                        "Contract contains SELFDESTRUCT with no visible access control — funds at risk"
                    },
                    Some(ins.offset),
                    "SELFDESTRUCT",
                ));
            }

            // ── DELEGATECALL ─────────────────────────────────────────────
            0xf4 => {
                has_delegatecall = true;
                // Prefer the dataflow answer: does the target derive from
                // calldata on any path that reaches this call? Fall back to
                // the look-back window only when the interpreter never got here.
                let addr_from_calldata = match facts.call_at(i) {
                    Some(c) if c.reached => c.target_from_calldata,
                    _ => instrs[..i].iter().rev().take(10)
                        .any(|x| x.opcode == 0x35 || x.opcode == 0x36),
                };
                let sev = if addr_from_calldata { Severity::Critical } else { Severity::High };
                findings.push(finding(
                    sev,
                    "DELEGATECALL detected",
                    if addr_from_calldata {
                        "DELEGATECALL with address derived from calldata — potential arbitrary code execution"
                    } else {
                        "DELEGATECALL present (proxy pattern or library call — verify target trust)"
                    },
                    Some(ins.offset),
                    "DELEGATECALL",
                ));
            }

            // ── CREATE2 ──────────────────────────────────────────────────
            0xf5 => {
                has_create2 = true;
                findings.push(finding(
                    Severity::Info,
                    "CREATE2 detected",
                    "Deterministic deployment — salt manipulation attacks possible if salt is user-controlled",
                    Some(ins.offset),
                    "CREATE2",
                ));
            }

            // ── STATICCALL ───────────────────────────────────────────────
            0xfa => { has_staticcall = true; }

            // ── SSTORE / SLOAD ───────────────────────────────────────────
            // Reentrancy is decided by the dataflow pass below, on paths,
            // not by proximity in the file.
            0x55 => { sstore_count += 1; }
            0x54 => { sload_count += 1; }

            // ── CALL ─────────────────────────────────────────────────────
            0xf1 => {
                call_count += 1;
                // ETH transfer: check if callvalue is non-zero
                let sends_eth = instrs[..i].iter().rev().take(10)
                    .any(|x| x.opcode == 0x34 || x.imm_u256.map(|v| v > 0).unwrap_or(false));
                if sends_eth {
                    findings.push(finding(
                        Severity::Low,
                        "ETH transfer via CALL",
                        "Contract sends ETH — verify recipient is not a contract that re-enters",
                        Some(ins.offset),
                        "ETH_TRANSFER",
                    ));
                }
            }

            // ── TX.ORIGIN ────────────────────────────────────────────────
            0x32 => {
                // ORIGIN used in comparison (phishing attack vector)
                if i + 2 < n && (instrs[i+1].opcode == 0x14 || instrs[i+2].opcode == 0x14) {
                    findings.push(finding(
                        Severity::High,
                        "tx.origin used for auth",
                        "ORIGIN (tx.origin) used in equality check — phishing attack vector",
                        Some(ins.offset),
                        "TX_ORIGIN_AUTH",
                    ));
                }
            }

            // ── TIMESTAMP ────────────────────────────────────────────────
            0x42 => {
                // Timestamp used in comparison
                let next_is_cmp = i + 1 < n && matches!(
                    instrs[i+1].opcode, 0x10|0x11|0x12|0x13|0x14|0x15
                );
                if next_is_cmp {
                    findings.push(finding(
                        Severity::Low,
                        "Block timestamp dependency",
                        "TIMESTAMP used in conditional — miners can manipulate ±15s",
                        Some(ins.offset),
                        "TIMESTAMP_DEPENDENCY",
                    ));
                }
            }

            // ── Hardcoded ETH transfer ────────────────────────────────────
            // PUSH20 (address) + ... + CALL pattern
            0x73 => {
                if let Some(hex) = &ins.imm {
                    // Non-zero, non-contract-self address pushed
                    let is_zero = hex.chars().all(|c| c == '0');
                    if !is_zero {
                        let near_call = instrs[i..].iter().take(10)
                            .any(|x| x.opcode == 0xf1 || x.opcode == 0xa9059cbb_u32 as u8);
                        if near_call {
                            findings.push(finding(
                                Severity::Info,
                                "Hardcoded address",
                                &format!("Hardcoded address 0x{hex} — verify it matches deployment intent"),
                                Some(ins.offset),
                                "HARDCODED_ADDRESS",
                            ));
                        }
                    }
                }
            }

            _ => {}
        }
    }

    // ── Reentrancy: a state write after an external call, on one path ─────
    //
    // The dataflow pass already discards writes that merely release a
    // reentrancy guard (a constant slot written before the call and again
    // after it), and calls limited to the 2300-gas stipend, which cannot
    // re-enter far enough to write storage.
    // Facts arrive sorted by (SSTORE offset, call offset), so each write's
    // calls are one contiguous run. Grouping by searching the groups built so
    // far was quadratic in the number of writes.
    let mut by_sstore: Vec<(usize, Vec<usize>)> = Vec::new();
    for r in &facts.reentrancy {
        match by_sstore.last_mut() {
            Some((s, calls)) if *s == r.sstore_offset => calls.push(r.call_offset),
            _ => by_sstore.push((r.sstore_offset, vec![r.call_offset])),
        }
    }
    // CREATE/CREATE2 count too: they run the new contract's init code, which
    // can call back in before they return.
    let creates: Vec<usize> = facts.calls.iter()
        .filter(|c| dataflow::is_create(c.opcode))
        .map(|c| c.offset)
        .collect();
    for (sstore, calls) in by_sstore {
        let list = calls.iter().map(|c| format!("0x{c:04x}")).collect::<Vec<_>>().join(", ");
        let what = if calls.iter().any(|c| creates.contains(c)) {
            "external call or contract creation"
        } else {
            "external call"
        };
        // TSTORE is reported under the same pattern: transient state is just
        // as visible to a re-entrant call for the rest of the transaction.
        let transient = disasm.instructions
            .binary_search_by_key(&sstore, |i| i.offset)
            .is_ok_and(|i| disasm.instructions[i].opcode == 0x5d);
        let (title, write) = if transient {
            ("Potential reentrancy: TSTORE after CALL", "Transient storage write")
        } else {
            ("Potential reentrancy: SSTORE after CALL", "Storage write")
        };
        findings.push(finding(
            Severity::High,
            title,
            &format!(
                "{write} at 0x{sstore:04x} executes after the {what} at {list} on the same \
                 path, with enough gas forwarded to re-enter — state is updated after control has left \
                 the contract (violates checks-effects-interactions)"
            ),
            Some(sstore),
            "SSTORE_AFTER_CALL",
        ));
    }

    // ── Unchecked return value ───────────────────────────────────────────
    //
    // Flagged when some complete path executes the call and ends successfully
    // without its success flag ever reaching a branch, a store or a return
    // in a form that still tells success from failure (`ok | 1` does not).
    // Per path: checking the flag on one branch does not excuse
    // ignoring it on another. Reverting paths and paths exploration lost are
    // not counted — the first is harmless, the second unknown.
    for c in &facts.calls {
        if facts.live[c.index] && c.reached && c.discarded {
            let mnemonic = crate::opcodes::lookup(c.opcode).mnemonic;
            findings.push(finding(
                Severity::Medium,
                "Unchecked CALL return value",
                &format!(
                    "Success flag of {mnemonic} at 0x{:04x} is discarded on at least one path that \
                     completes successfully — a failed call is silently ignored there",
                    c.offset
                ),
                Some(c.offset),
                "UNCHECKED_CALL",
            ));
        }
    }

    // ── Coverage honesty ─────────────────────────────────────────────────
    //
    // Path-based findings can only be as complete as the paths explored. Say
    // so, rather than let an absence of findings read as a clean result.
    let unreached: Vec<usize> = facts.calls.iter()
        .filter(|c| !c.reached)
        .filter(|c| facts.live[c.index])
        .map(|c| c.offset)
        .collect();
    // Any unresolved jump means some paths went unexplored, even when every
    // call was reached on another path.
    if !unreached.is_empty() || !facts.complete || facts.unresolved_jumps > 0 {
        let mut why = Vec::new();
        if !unreached.is_empty() {
            why.push(format!(
                "{} external call(s) or contract creation(s) never reached by path exploration",
                unreached.len()
            ));
        }
        if !facts.complete {
            why.push("exploration stopped at its state or step budget".to_string());
        }
        if facts.unresolved_jumps > 0 {
            why.push(format!("{} jump(s) with unresolvable targets", facts.unresolved_jumps));
        }
        findings.push(finding(
            Severity::Info,
            "Dataflow coverage incomplete",
            &format!(
                "{} — reentrancy and unchecked-return checks may have missed code; treat their absence \
                 as unknown, not clean",
                why.join("; ")
            ),
            unreached.first().copied(),
            "DATAFLOW_INCOMPLETE",
        ));
    }

    // ── Global checks ──────────────────────────────────────────────────────
    if sstore_count == 0 && call_count > 0 {
        findings.push(finding(
            Severity::Info,
            "Stateless contract",
            "No SSTORE instructions — contract holds no state (pure computation or proxy)",
            None,
            "STATELESS",
        ));
    }

    if disasm.jumpdests.is_empty() && disasm.total_bytes > 100 {
        findings.push(finding(
            Severity::Info,
            "No JUMPDEST — linear execution only",
            "No jump destinations found — contract may be a library or minimal proxy",
            None,
            "NO_JUMPDEST",
        ));
    }

    // ── Deployed code ──────────────────────────────────────────────────────
    //
    // Given creation bytecode, the constructor copies the runtime out of its
    // own code and returns it. To the constructor that runtime is data —
    // liveness rightly excludes it — but it is the contract that will
    // actually run, so each deployed region is analysed as its own contract
    // and its findings reported at their offsets within this input.
    let mut unresolved_jumps = facts.unresolved_jumps;
    // An unresolved jump is unexplored paths too, not only a hit budget; the
    // flag must agree with the DATAFLOW_INCOMPLETE finding.
    let mut dataflow_complete = facts.complete && facts.unresolved_jumps == 0;
    for gap in &facts.unanalysed_deploys {
        let len = gap.len.map_or("a computed number of".into(), |l| l.to_string());
        let mem = gap.mem.map_or("a computed offset".into(), |m| format!("0x{m:x}"));
        let why = match gap.reason {
            dataflow::GapReason::Chunked =>
                "that CODECOPY only partly fills (no single copy matches) — the returned code was \
                 assembled from several pieces".to_string(),
            dataflow::GapReason::NotCopied =>
                "on a path that never reads calldata, as init code does, and no copy of this code \
                 explains it — if this is a constructor, the runtime was built in memory or fetched \
                 from elsewhere".to_string(),
            dataflow::GapReason::Modified =>
                "copied from this code but then written over in memory — on an opcode rather \
                 than PUSH data, or at a position that could not be resolved — before being \
                 returned; it was analysed as copied, which may not be the code deployed".to_string(),
            dataflow::GapReason::Oversized => format!(
                "copied from code offset 0x{:x}, running past the end of the code: too long to \
                 rebuild with its zero padding (over {} bytes)",
                gap.code_offset.unwrap_or(0), dataflow::MAX_DEPLOYED_LEN
            ),
        };
        findings.push(finding(
            Severity::Info,
            "Deployed code not analysed",
            &format!(
                "RETURN hands back {len} bytes from memory at {mem} {why}; those bytes were not \
                 reconstructed or analysed"
            ),
            None,
            "DEPLOYED_NOT_ANALYZED",
        ));
        dataflow_complete = false;
    }
    if !facts.deployed.is_empty() {
        let code = dataflow::reconstruct(disasm);
        for &(off, len) in &facts.deployed {
            if depth + 1 >= MAX_DEPLOY_DEPTH {
                findings.push(finding(
                    Severity::Info,
                    "Deployed code not analysed",
                    &format!(
                        "Code deployed from 0x{off:04x} ({len} bytes) is nested {MAX_DEPLOY_DEPTH} \
                         constructors deep and was not analysed"
                    ),
                    Some(off),
                    "DEPLOYED_NOT_ANALYZED",
                ));
                dataflow_complete = false;
                continue;
            }
            // CODECOPY pads with zeros past the end of the code; so does this.
            // `off` comes from a constant in the code and can sit anywhere up to
            // 2^64 - 1, so the end is saturated rather than added.
            let start = off.min(code.len());
            let mut bytes = code[start..off.saturating_add(len).min(code.len()).max(start)].to_vec();
            let padded = bytes.len() < len;
            bytes.resize(len, 0);
            // Immutables: operands the constructor patched hold values that
            // are not in these bytes. Push them as unknown, so a branch on
            // one is explored both ways instead of pruned by the placeholder.
            let mut sub_dis = crate::disasm::disassemble(&bytes);
            if let Some(ranges) = facts.patched_operands.get(&(off, len)) {
                for ins in &mut sub_dis.instructions {
                    let n = crate::opcodes::push_size(ins.opcode) as usize;
                    let (lo, hi) = (ins.offset + 1, ins.offset + 1 + n);
                    if n > 0 && ranges.iter().any(|&(a, b)| a < hi && lo < b) {
                        ins.imm = None;
                        ins.imm_u256 = None;
                    }
                }
            }
            let sub = analyze_at_depth(&sub_dis, depth + 1);
            for mut f in sub.findings {
                f.offset = f.offset.map(|o| o.saturating_add(off));
                // Code the constructor also runs is analysed in both roles;
                // report a finding at one place once.
                if f.offset.is_some()
                    && findings.iter().any(|g| g.pattern == f.pattern && g.offset == f.offset) {
                    continue;
                }
                f.description = format!(
                    "{} [in the deployed runtime: {len} bytes at 0x{off:04x}{}]",
                    f.description,
                    if padded { ", zero-padded past the end of the code" } else { "" }
                );
                findings.push(f);
            }
            has_selfdestruct |= sub.has_selfdestruct;
            has_delegatecall |= sub.has_delegatecall;
            has_create2      |= sub.has_create2;
            has_staticcall   |= sub.has_staticcall;
            sstore_count     += sub.sstore_count;
            sload_count      += sub.sload_count;
            call_count       += sub.call_count;
            unresolved_jumps += sub.unresolved_jumps;
            dataflow_complete &= sub.dataflow_complete;
        }
    }

    // ── Risk score ─────────────────────────────────────────────────────────
    let mut risk: u32 = 0;
    for f in &findings {
        risk += match f.severity {
            Severity::Critical => 30,
            Severity::High     => 15,
            Severity::Medium   => 8,
            Severity::Low      => 3,
            Severity::Info     => 1,
        };
    }
    let risk_score = risk.min(100);

    SecurityReport {
        findings,
        has_selfdestruct,
        has_delegatecall,
        has_create2,
        has_staticcall,
        sstore_count,
        sload_count,
        call_count,
        risk_score,
        metadata_start:    facts.metadata_start,
        dataflow_complete,
        unresolved_jumps,
    }
}
