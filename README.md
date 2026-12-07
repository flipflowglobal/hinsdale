# HINSDALE EVM DECOMPILER
**Rust core • Python FFI • Termux aarch64 optimized**

Built from the Aureon compiler stack — deciphers EVM bytecode at extreme length and difficulty.

---

## Architecture

```
bytecode (hex / bytes)
      │
      ▼
 ┌─────────────────────────────────────────────────────┐
 │              RUST CORE (hinsdale-cli)               │
 │                                                     │
 │  opcodes.rs  ──  complete EVM table (Cancun)        │
 │  disasm.rs   ──  linear sweep + JUMPDEST map        │
 │  cfg.rs      ──  basic block CFG + edge resolution  │
 │  signatures.rs── dispatcher pattern → selectors     │
 │  dataflow.rs ──  liveness + abstract interpretation │
 │  security.rs ──  detectors over dataflow facts      │
 │  decompiler.rs── symbolic stack → pseudo-Solidity   │
 │  asm.rs      ──  assembler: source → bytecode       │
 │  lib.rs      ──  full pipeline + JSON output        │
 └─────────────────────────────────────────────────────┘
      │  JSON (subprocess pipe)
      ▼
 ┌─────────────────────────────────────────────────────┐
 │          PYTHON WRAPPER (hinsdale.py)               │
 │                                                     │
 │  HinsdaleReport dataclass with convenience props   │
 │  Pure-Python fallback (disasm + sigs, NO security)  │
 │  CLI with --json / --disasm-only / --sigs-only      │
 └─────────────────────────────────────────────────────┘
```

---

## Termux Install (one command)

```bash
# Clone or copy hinsdale/ to Termux
cd ~/hinsdale
bash install_hinsdale.sh
```

The script:
1. `pkg install rust python` (if not present)
2. `cargo build --release` with aarch64 flags
3. Copies `hinsdale-cli` binary to Termux PATH
4. Installs Python wrapper as `hinsdale` CLI

### Manual build (if you prefer)

```bash
# In Termux
pkg install rust python python-pip

cd ~/hinsdale
export ANDROID_API_LEVEL=24
cargo build --release --bin hinsdale-cli

# Test
./target/release/hinsdale-cli --summary 6080604052...
```

---

## CLI Usage

```bash
# Full report
hinsdale-cli <hex_bytecode>

# JSON output (pipe to jq)
hinsdale-cli --json <hex> | jq .security.risk_score

# Disassembly only (fastest — no CFG overhead)
hinsdale-cli --disasm-only <hex>

# Function signatures only
hinsdale-cli --sigs-only <hex>

# Security audit only
hinsdale-cli --security-only <hex>

# One-liner summary
hinsdale-cli --summary <hex>

# From file
hinsdale-cli --file contract.bin
hinsdale-cli --hex-file contract.hex

# From stdin
cat bytecode.hex | hinsdale-cli
xxd -p contract.bin | tr -d '\n' | hinsdale-cli
```

---

## Python Usage

```python
from hinsdale import Hinsdale

h = Hinsdale()

# Analyze hex bytecode
r = h.analyze("608060405234801561000f...")

# Summary line
print(r.summary())
# HINSDALE │ 2422 bytes │ 489 instrs │ 67 blocks │ 4 fns │ 2 findings │ risk=18 │ 3.1ms

# Pseudo-Solidity source
print(r.pseudo_source)

# Function signatures
for fn in r.functions:
    print(fn.selector, fn.known_name)
# 0x0b187dd3  flash(address,uint256)
# 0x1b11d0ff  executeOperation(address,uint256,uint256,address,bytes)

# Security findings
for f in r.findings:
    print(f.severity, f.title)

# Risk score: 0-100, or None if security analysis did not run
print(r.risk_score)
print(r.analyzed)    # False on the Python fallback
print(r.security.dataflow_complete)  # False if any path went unexplored

# Refuse the fallback anywhere an absence of findings will be trusted
h = Hinsdale(strict=True)       # raises if hinsdale-cli cannot be found

# Raw disassembly
for ins in r.disassembly.instructions[:10]:
    print(ins)

# Analyze from file
r = h.analyze_file("contract.bin")
r = h.analyze_file("contract.hex")
```

---

## What Hinsdale Detects

### Opcodes
- Complete EVM coverage: Frontier → Cancun (EIP-4844, EIP-3855, EIP-1153, EIP-5656)
- All PUSH1–PUSH32, DUP1–DUP16, SWAP1–SWAP16
- EOF EIP-3540 RJUMP/RJUMPI placeholders

### Function Signatures
- Dispatcher pattern: `PUSH4 selector → EQ → JUMPI`
- 54 built-in selectors (ERC-20/721/1155, Ownable, UUPS, Aave V2/V3, Uniswap V2/V3) —
  a small curated table, not a 4byte.directory mirror. Unknown selectors are
  reported as unknown. Every entry is checked against keccak256 of its
  signature by `tests/selectors.rs`.
- Event topic recovery from `PUSH32 → LOG` patterns
- Jump target resolution

### Security Analysis

Path-based checks run on an abstract interpreter (`src/dataflow.rs`) that
explores from offset 0, follows both arms of every branch, and tracks return
addresses on the stack so internal-function returns resolve:

- **Reentrancy** — a storage write (`SSTORE`, or `TSTORE`: transient state
  is just as visible to a re-entrant call for the rest of the transaction)
  that executes after a gas-forwarding
  `CALL`, `CALLCODE` or `DELEGATECALL` (delegated code can make calls of its
  own), or after `CREATE`/`CREATE2` (the new contract's constructor runs, and
  can call back, before it returns; a branch on its address being zero —
  failed, rolled back — drops it like a failed call), *on the same path*, reported only if that path commits or exploration
  lost it — a path that reverts undoes the write. A branch on the call's
  success flag tells each side the outcome: where the call is known to have
  failed, its callee and any re-entry through it were rolled back, so writes
  there are not reported. Other calls on the path still count, and so does an
  earlier iteration of the same call in a loop: a later iteration failing
  does not undo one that succeeded. Not flagged: calls whose callee gets at
  most 2300 gas, and the release of a proven
  reentrancy guard — a constant slot that was read, then set to a constant
  before the call, and set to a *different* constant after it. Anything else
  written after the call is flagged: a computed value, the same constant again,
  or any slot without that check-then-set evidence.

  "At most 2300 gas" counts the value-transfer stipend: a nonzero value makes
  the EVM add 2300 on top of the gas argument, so `call{value: v, gas: 2300}`
  hands the callee up to 4600 and *is* flagged. solc's `transfer`/`send`
  encode gas as `iszero(v) * 2300`, which is exactly 2300 in total either way,
  and is recognised as safe. That recognition assumes the `iszero` operand is
  the call's value, as it always is in compiler output; value identity isn't
  tracked, because it would split abstract states at every branch. The
  stipend only rules out re-entry that writes *storage*: a `TSTORE` costs
  100 gas, so in code that uses transient storage, stipend calls count too.

  Guards are recognised in either kind of storage, each its own address
  space, and at 32-byte slots such as OpenZeppelin's ERC-7201 and
  transient-guard slots, compared by their full value. The entry check must
  be real: the slot's value has to decide a branch (`SLOAD; POP` is not a
  check), compared with constants rather than with itself, by an op whose
  result depends on it (`x * 0` and `x < 0` decide nothing), and its other
  side must never reach an external call — it reverts (even through a
  helper) or returns early. Sides that rejoin before the call block
  nothing; that is decided after exploration, from where each side went. The stipend rule applies to `TSTORE`s that can actually run.
- **Unchecked call return** — some path executes the call and ends
  successfully without the success flag ever reaching a branch, store, hash,
  log, call argument or return. Transforming the flag (`iszero(ok)`,
  `ok == 1`) carries it along rather than counting as a check, so
  `CALL; ISZERO; POP` is unchecked. With constant operands, a transformation
  is evaluated on both outcomes: if the result is the same either way
  (`ok | 1`, `ok % 1`), it examines nothing; a branch counts only if the
  condition is zero on exactly one side. Tracked per path, so checking the flag on
  one branch does not hide ignoring it on another — and per execution, so in
  a loop one iteration's check does not excuse another's discard. Paths that revert don't
  count: the revert undoes the ignored failure.
- **Calldata-controlled `DELEGATECALL`** — the target derives from calldata,
  directly or through memory (`MSTORE`/`MLOAD`, `CALLDATACOPY`). Memory is
  modelled as one bit per path. Words below `0x60` (scratch space and the
  free-memory pointer) are excluded, because solc hashes every mapping key
  there; so a target parked in scratch space and read back loses its taint, a
  deliberate, narrow gap.
- **Creation bytecode is followed into the code it deploys.** A constructor
  copies its runtime out of its own code with `CODECOPY` and hands it back
  with `RETURN` from the same memory, on the same path — the offsets must
  agree when both are constant; via-IR constructors copy to the free-memory
  pointer, so there length alone decides. Writing over the copy with
  `MSTORE` only inside PUSH operands — how solc fills immutables, at
  `add(0, k)` or `add(p, k)` from the free-memory pointer — keeps it the
  analysed runtime, with those PUSHes taken as unknown values rather than
  their zero placeholders, so a branch on an immutable is explored both ways; a write onto an opcode, or one whose place cannot be
  related to the copy, gets it analysed anyway but reported as
  `DEPLOYED_NOT_ANALYZED` (modified), and so does one partly overwritten by
  `CALLDATACOPY`, `EXTCODECOPY`, `RETURNDATACOPY` or `MCOPY`. A region the
  constructor also runs part of is still analysed as deployed code; a
  finding at one place is reported once. A copy replaced by a later
  `CODECOPY` is forgotten; when memory offsets are unknown and several
  copies could fill the returned interval, each is analysed. A copy that runs past the end of
  the code is zero-padded, as `CODECOPY` does, and analysed padded. Returned bytes no single copy explains are not
  reconstructed — a runtime assembled from several copies, or one built
  with `MSTORE` or fetched with `EXTCODECOPY` on a path that never reads
  calldata (init code never does; compiled runtimes always do before
  returning) — and are reported as `DEPLOYED_NOT_ANALYZED`, which clears
  `dataflow_complete`, rather than silently skipped. To the constructor
  that runtime is data. Each deployed
  region is analysed as its own contract and its findings reported at their
  offsets within the input, so init code and runtime report the same issues.
- **States are compared exactly.** Paths are deduplicated per instruction
  by full state equality, not by a hash, so a collision can never drop one.
- **Stack underflow and overflow halt the path**, as they do in the EVM, so
  code after them is never treated as reachable, and writes before them are
  rolled back with the frame. So do `RJUMP`/`RJUMPI`/`RJUMPV`,
  which exist only inside EOF containers and are undefined in legacy code.
- **Coverage is reported, not assumed.** Any unresolvable jump or exhausted
  state budget produces a `DATAFLOW_INCOMPLETE` finding and
  `dataflow_complete: false`. An absence of findings is only meaningful when
  coverage is complete.

Only bytes that can execute are analyzed. When exploration is complete with
every jump resolved, that is exactly the set of instructions the interpreter
reached, so a block no jump can enter stays dead even if it starts with a
JUMPDEST. Otherwise any JUMPDEST might be a computed jump's target, and the
analysis falls back to "code after a terminator is dead until the next
JUMPDEST". The compiler's CBOR metadata tail is excluded only when control flow
provably never enters it — so code hidden in fake "metadata", whether reached
by a constant jump or a computed one, is still seen.

Pattern checks over executable bytes:

- SELFDESTRUCT with/without access control
- DELEGATECALL with calldata-derived address (arbitrary code exec)
- tx.origin used for authentication
- Block timestamp dependency
- Hardcoded addresses
- Proxy detection

### Decompiler
- Symbolic stack simulation per basic block
- Reconstructs: if/goto, storage reads/writes, CALL/DELEGATECALL, LOG, arithmetic
- Storage slot map (slot number → read/write accesses)
- Pseudo-Solidity output

---

## Performance

On Termux aarch64 (Snapdragon):
- 10KB bytecode: ~2–5ms
- 100KB bytecode: ~15–40ms  
- 1MB bytecode: ~150–400ms

The Rust binary runs in a single linear pass for disassembly (O(n) in bytecode size). CFG and decompilation are O(n·k) where k is average block size.

---

## Assembler — bytecode out, not just in

Hinsdale reads bytecode; `src/asm.rs` writes it. The two share `opcodes.rs`,
which makes them exact inverses and gives a round-trip invariant that fuzzes
both directions at once:

```
assemble(to_asm_source(disassemble(x))) == x     for any bytes x
```

```bash
# source -> runtime hex (jump targets validated)
hinsdale-cli --asm examples/minimal_proxy.evm

# source -> deployable init code (13-byte constructor + runtime)
hinsdale-cli --asm examples/minimal_proxy.evm --deploy

# ... and the resolved label table
hinsdale-cli --asm examples/minimal_proxy.evm --asm-labels

# bytecode -> assembler source
hinsdale-cli --to-asm 6080604052...
hinsdale-cli --to-asm --annotate <hex>     # with offsets, for reading only

# reassemble --to-asm output byte-for-byte
hinsdale-cli --to-asm <hex> > c.evm && hinsdale-cli --asm c.evm --unchecked
```

Assembly goes to stdout and the summary to stderr, so the hex pipes straight
into a transaction without filtering.

### Syntax

```
; comment                   both `;` and `//` run to end of line
loop:                       label; may sit on its own line or before an instr
PUSH1 0x20                  explicit width, operand left-padded
PUSH 0x20                   width inferred from the operand
PUSH loop                   operand is a label, width settled during layout
PUSH2 loop                  explicit width kept; an error if the label outgrows it
JUMPI                       no operand
.byte 0xfe                  raw bytes of any length
```

Operands take `0x` hex, decimal up to a full 256-bit word, or a label name.

Only `PUSH1`–`PUSH32` take an operand, and a `PUSHn` without one is an error
rather than silently swallowing the next instruction as its immediate. This is
the legacy-EVM rule the disassembler and the EVM's own JUMPDEST analysis use:
`RJUMP`/`RJUMPI`/`RJUMPV` carry immediates only inside EOF containers, and in
legacy bytecode they are single-byte invalid opcodes. A PUSH cut short by the
end of the code is written as `.byte`, which is how `--to-asm` emits it.

### What it guarantees

- **Label layout reaches a fixed point.** Widening one label-referencing PUSH
  shifts every later label, which can force another PUSH wider in turn, so
  widths are iterated until stable rather than assigned in one pass. Widths
  only grow and cap at 32, so it terminates; `--asm-labels` reports how many
  passes it took. Only bare `PUSH label` is sized this way: `PUSH1 label`
  names its width, like `PUSH1 0x20`, and a target that outgrows it is an
  error rather than a silent `PUSH2` that shifts everything after it.
- **Constant jump targets must be JUMPDESTs.** Every JUMP/JUMPI preceded by a
  constant PUSH is checked, using the same resolution rule as the CFG builder.
  The error names what is actually at the target:
  `JUMP at offset 0x0002 targets 0x0003, which is not a JUMPDEST — it is byte
  0x00 (STOP)`. Computed targets are not checked, because they are not
  statically known — a floor on soundness, not a completeness claim.
  Disassembled real bytecode can legitimately break this rule (a branch that
  is never taken, data that happens to precede a JUMP), so `--to-asm` output
  is reassembled with `--unchecked`, which skips the check and reproduces the
  input byte-for-byte.
- **Deployable output.** `--deploy` refuses runtime over the EIP-170 size
  limit and runtime starting with `0xEF` (rejected at creation by EIP-3541),
  instead of emitting init code that would revert.
- **Every input byte round-trips.** Invalid opcodes, trailing CBOR metadata and
  a PUSH whose immediate is cut off by the end of the code all come back out
  as `.byte`.

Non-goals: no expressions, no macros, and no stack-balance checking. Stack
depth is not statically decidable across computed jumps, and a heuristic check
would reject correct hand-written code, so it is left out rather than shipped
unsound.

### Verification

```bash
cargo test                                        # see Testing below
node contracts/scripts/verify-asm.mjs             # deploy it in a real EVM
```

The unit tests are exhaustive where exhaustion is cheap — every one of the 256
opcodes, all 65536 two-byte programs, every PUSH width both complete and
truncated — plus 2000 seeded-random cases. The integration tests use real
artifacts: `examples/minimal_proxy.evm` must assemble to the canonical EIP-1167
minimal proxy byte for byte, and solc 0.8.26 runtime output must round-trip.

`verify-asm.mjs` goes further and runs the init code in a Cancun EVM: a
deployer prelude with a wrong length or offset assembles cleanly and still
bricks the deployment, so the only real check is deploying it. For the proxy
example it then proves the deployed code relays calls, return data and reverts.

### Scope

This is an assembler, not a compiler. For contracts with real control flow, use
solc — see `contracts/` — and use Hinsdale to audit what it produced. Hand-written
bytecode earns its place for the few things solc compiles badly: EIP-1167 clones,
CREATE2 factory stubs, and gas-critical paths where the Solidity prologue is pure
overhead.

## Integration with Aureon

```python
# Drop into aureon project
from compiler import CONTRACTS
from hinsdale import Hinsdale

h = Hinsdale()

# Decompile the embedded bytecode from compiler.py
bytecode = "608060405234801561000f575f80fd..."  # from _SEPOLIA_BYTECODE
r = h.analyze(bytecode)

print(r.summary())
for fn in r.functions:
    print(fn.selector, "→", fn.known_name)
```

---

## Testing

```bash
cargo test                          # Rust: assembler, detectors, selectors (173)
python3 python/test_hinsdale.py     # Python wrapper (11)
node contracts/scripts/verify-asm.mjs     # assembler output in a real EVM
node contracts/scripts/verify-local.mjs   # receiver contract in a real EVM
```

Run `cargo test` in the default dev profile, **not** `--release`. The release
profile sets `panic = "abort"` — deliberately, since unwinding across the C
FFI boundary is undefined behaviour — and the test harness needs `unwind`.
Under `--release` the two can link against each other depending on what is
cached, and the build fails before any test runs. A failing build reports no
failing tests, so it can pass for a green run if you only read the summary.

The detector tests were mutation-checked: each dataflow rule was broken on
purpose and confirmed to fail the test written for it.

## Files

```
hinsdale/
├── Cargo.toml                    # Rust project
├── install_hinsdale.sh           # One-shot Termux installer
├── src/
│   ├── lib.rs                    # Public API + pipeline
│   ├── main.rs                   # CLI binary
│   ├── opcodes.rs                # Complete EVM opcode table
│   ├── disasm.rs                 # Linear sweep disassembler
│   ├── cfg.rs                    # Control-flow graph builder
│   ├── signatures.rs             # Selector recovery + verified selector table
│   ├── dataflow.rs               # Liveness + abstract interpretation
│   ├── security.rs               # Detectors over dataflow facts
│   ├── symbolic.rs, types.rs     # Symbolic executor used by the decompiler
│   ├── decompiler.rs             # Pseudo-Solidity output
│   ├── asm.rs                    # Assembler (tests in asm/tests.rs)
│   └── ffi.rs                    # C ABI for the Cython binding
├── python/
│   ├── hinsdale.py               # Python wrapper + CLI + fallback
│   ├── hinsdale_cy.py            # Cython-first wrapper
│   └── test_hinsdale.py          # Wrapper tests
├── cython/_hinsdale.pyx          # Cython binding over ffi.rs
├── tests/
│   ├── asm_real_bytecode.rs      # Assembler vs canonical EIP-1167 and solc output
│   ├── security_detectors.rs     # Detectors vs fixtures + hand-assembled cases
│   ├── selectors.rs              # Selector table vs keccak256
│   └── fixtures/                 # Real solc 0.8.26 runtime bytecode
├── examples/minimal_proxy.evm    # EIP-1167 clone, assembles byte-exact
└── contracts/                    # Solidity sources, deploy + verify scripts
```
