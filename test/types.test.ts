import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { lintFiles, typeReport } from "../src/node.js";

// --types: the type checker rules out values that only look like secrets by name.
describe("type information (--types)", () => {
  const dir = mkdtempSync(join(tmpdir(), "ms-types-"));
  writeFileSync(
    join(dir, "wallet.ts"),
    [
      "declare const logger: { info(m: string): void };",
      "declare function fetch(u: string): Promise<unknown>;",
      "type CoinPublicKey = string & { readonly __brand: 'CoinPublicKey' };",
      "const seedWords = 24;",
      "export async function f(seed: string, hasSeed: boolean, privateKeyBits: number, secretKeyVersion: 2 | 3, keys: { coinPublicKey: CoinPublicKey }) {",
      "  logger.info(`seed has ${seedWords} words, set: ${hasSeed}`);",
      "  logger.info(`private key bits ${privateKeyBits}`);",
      "  await fetch(`/api/keys?secretKeyVersion=${secretKeyVersion}`);",
      "  logger.info(`seed=${seed}`);",
      "}",
    ].join("\n"),
  );
  const lines = (types: boolean) => lintFiles([join(dir, "wallet.ts")], { types, minSeverity: "low" }, dir).filter((f) => f.ruleId.startsWith("MS1")).map((f) => f.line);

  it("keeps a string seed in a log, drops numbers, flags and literal versions", () => {
    assert.deepEqual(lines(false), [6, 7, 8, 9]);
    assert.deepEqual(lines(true), [9]);
    assert.equal(typeReport.dropped.length, 3);
    assert.match(typeReport.dropped.map((d) => d.reason).join(" "), /'hasSeed' is boolean/);
  });

  it("changes nothing without the option", () => {
    lintFiles([join(dir, "wallet.ts")], { minSeverity: "low" }, dir);
    assert.deepEqual(lines(false), [6, 7, 8, 9]);
  });
});
