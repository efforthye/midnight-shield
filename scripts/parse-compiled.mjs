// Differential parse check: every Compact file the real compiler accepted must also
// parse with Midnight Shield's own parser (no MS000). Catches new syntax early.
//
//   node scripts/parse-compiled.mjs <file listing compiled paths, one per line>
import { readFileSync, appendFileSync } from "node:fs";
import { lintFiles } from "../dist/src/node.js";

const list = readFileSync(process.argv[2] ?? "compiled.txt", "utf8").split("\n").filter(Boolean);
let failed = 0;
const rows = [];
for (const f of list) {
  const errors = lintFiles([f]).filter((x) => x.ruleId === "MS000");
  if (errors.length) {
    failed++;
    rows.push(`| \`${f}\` | **no**: ${errors[0].message.replace(/\|/g, "\\|").slice(0, 120)} (line ${errors[0].line}) |`);
    console.log(`::error file=${f},line=${errors[0].line}::the compiler accepts this file but the parser does not: ${errors[0].message}`);
  }
}
const summary = [`**Parser vs compiler:** ${list.length - failed} of ${list.length} compiled files parse.`, ...(rows.length ? ["", "| File | Parses |", "| --- | --- |", ...rows] : [])].join("\n");
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + "\n");
process.exitCode = failed ? 1 : 0;
