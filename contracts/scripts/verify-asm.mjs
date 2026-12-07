#!/usr/bin/env node
// Deploy the assembler's output into a real EVM and check it behaves.
//
//   node contracts/scripts/verify-asm.mjs [path/to/source.evm]
//
// Assembling to the right bytes is necessary but not sufficient: a deployer
// prelude with a wrong length or offset still assembles cleanly and still
// bricks the deployment. This executes the init code in a Cancun EVM, compares
// the deployed runtime against the assembler's own output, and — for the
// EIP-1167 example — proves the proxy relays calls, return data and reverts.
import { Common, Chain, Hardfork } from "@ethereumjs/common";
import { EVM } from "@ethereumjs/evm";
import { DefaultStateManager } from "@ethereumjs/statemanager";
import { Account, Address, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, basename } from "node:path";
import { ROOT } from "./lib.mjs";

const CLI = join(ROOT, "target", "release", "hinsdale-cli");
const source = process.argv[2] ?? join(ROOT, "examples", "minimal_proxy.evm");

if (!existsSync(CLI)) {
  console.error(`hinsdale-cli not found at ${CLI}`);
  console.error("build it first:  cargo build --release --bin hinsdale-cli");
  process.exit(2);
}
if (!existsSync(source)) {
  console.error(`assembly source not found: ${source}`);
  process.exit(2);
}

const assemble = (...extra) =>
  "0x" + execFileSync(CLI, ["--asm", source, ...extra], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();

const runtime  = assemble();
const initCode = assemble("--deploy");

const DEPLOYER = "0x00000000000000000000000000000000000000D4";
const common = new Common({ chain: Chain.Mainnet, hardfork: Hardfork.Cancun });
const sm = new DefaultStateManager();
const evm = await EVM.create({ common, stateManager: sm });
const addr = (h) => new Address(hexToBytes(h));
await sm.putAccount(addr(DEPLOYER), new Account(0n, 10n ** 18n));

let failures = 0;
const check = (label, ok, detail = "") => {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  ${detail}` : ""}`);
  if (!ok) failures++;
};

console.log(`${basename(source)} — real-EVM deployment check (Cancun)\n`);

const create = await evm.runCall({
  caller: addr(DEPLOYER), origin: addr(DEPLOYER),
  data: hexToBytes(initCode), gasLimit: 10_000_000n,
});
const err = create.execResult.exceptionError;
check("init code executes without reverting", err === undefined,
      err ? String(err.error) : `gas ${create.execResult.executionGasUsed}`);

const deployedAt = create.createdAddress;
check("a contract was created", deployedAt !== undefined, deployedAt?.toString() ?? "");
if (!deployedAt) {
  console.log("\ncannot continue without a deployed contract");
  process.exit(1);
}

const onChain = bytesToHex(await sm.getContractCode(deployedAt));
check("deployed runtime matches the assembler's output",
      onChain.toLowerCase() === runtime.toLowerCase(),
      `${(onChain.length - 2) / 2} bytes`);

// Behavioural checks for an EIP-1167 minimal proxy: the implementation
// address is baked into the runtime, so plant code at it and call through.
// Only for that exact shape — any other contract would have arbitrary bytes
// at offsets 10..30 misread as an address, and valid code would "fail".
const EIP1167 = /^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/i;
const proxyMatch = runtime.match(EIP1167);
if (!proxyMatch) {
  console.log("  (not an EIP-1167 minimal proxy — proxy behaviour checks skipped)");
}
const IMPL = proxyMatch ? "0x" + proxyMatch[1] : null;
if (IMPL && BigInt(IMPL) !== 0n) {
  await sm.putAccount(addr(IMPL), new Account(0n, 0n));

  // PUSH1 0x2a PUSH0 MSTORE PUSH1 0x20 PUSH0 RETURN  → returns 42
  await sm.putContractCode(addr(IMPL), hexToBytes("0x602a5f5260205ff3"));
  const ok = await evm.runCall({
    caller: addr(DEPLOYER), origin: addr(DEPLOYER), to: deployedAt,
    data: hexToBytes("0xdeadbeef"), gasLimit: 1_000_000n,
  });
  check("call through the proxy succeeds", ok.execResult.exceptionError === undefined);
  const ret = bytesToHex(ok.execResult.returnValue);
  check("proxy relays the implementation's return data",
        ret.length > 2 && BigInt(ret) === 42n, `returned ${ret.length > 2 ? BigInt(ret) : "nothing"}`);

  // PUSH0 PUSH0 REVERT → must not be swallowed
  await sm.putContractCode(addr(IMPL), hexToBytes("0x5f5ffd"));
  const rev = await evm.runCall({
    caller: addr(DEPLOYER), origin: addr(DEPLOYER), to: deployedAt,
    data: hexToBytes("0xdeadbeef"), gasLimit: 1_000_000n,
  });
  check("proxy bubbles implementation reverts", rev.execResult.exceptionError !== undefined,
        String(rev.execResult.exceptionError?.error ?? "call succeeded — revert was swallowed"));
}

console.log(`\n${failures === 0 ? "all checks passed" : `${failures} check(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
