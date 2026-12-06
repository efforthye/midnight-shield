// Keeps the numbers in the docs in step with the code, and checks that every
// rule is documented the same way everywhere.
//
//   node scripts/sync-docs.mjs          rewrite the generated numbers in README.md
//   node scripts/sync-docs.mjs --check  fail if README.md is out of date or a rule's docs disagree
//
// Generated: the rule-count badge, and the regression-suite counts (from bench/RESULTS.md,
// written by `npm run bench -- --write`). Checked: every rule has exactly one row in the
// README rule tables with its name, severity and confidence, and one docs/rules/<id>.md whose
// header names the same severity and confidence; no row or page for a rule that does not exist.
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { RULES } from "../dist/src/rules.js";

const check = process.argv.includes("--check");
const problems = [];
const LABEL = { critical: "🟣 Critical", high: "🔴 High", medium: "🟡 Medium", low: "🔵 Low", info: "⚪ Info" };
const rules = RULES.filter((r) => r.id !== "MS000");

let readme = readFileSync("README.md", "utf8");
const before = readme;

// the rule-count badge
readme = readme.replace(/badge\/rules-\d+-purple/, `badge/rules-${rules.length}-purple`);

// the regression-suite counts, from the generated benchmark results
const results = readFileSync("bench/RESULTS.md", "utf8");
const m = results.match(/(\d+) labeled files: (\d+) expected findings reported, (\d+) missed, (\d+) false positives/);
if (!m) problems.push("bench/RESULTS.md has no summary line; run `npm run bench -- --write`");
else {
  const [, files, expected, missed, fp] = m;
  readme = readme.replace(/\d+ labeled files: \d+ expected findings reported, \d+ missed, \d+ false positives/g, `${files} labeled files: ${expected} expected findings reported, ${missed} missed, ${fp} false positives`);
  readme = readme.replace(/\| \d+ labeled files, written by the author/g, `| ${files} labeled files, written by the author`);
}

// the rule tables
const rows = new Map();
for (const line of readme.split("\n")) {
  const r = line.match(/^\| \[(MS\d{3})\]\(docs\/rules\/MS\d{3}\.md\) \| `([^`]+)` \| ([^|]+?) \| (\w+) \|/);
  if (!r) continue;
  if (rows.has(r[1])) problems.push(`README: ${r[1]} has more than one row`);
  rows.set(r[1], { name: r[2], severity: r[3].trim(), confidence: r[4] });
}
for (const rule of rules) {
  const row = rows.get(rule.id);
  if (!row) {
    problems.push(`README: no row for ${rule.id} ${rule.name}`);
    continue;
  }
  if (row.name !== rule.name) problems.push(`README: ${rule.id} is named '${row.name}', the rule is '${rule.name}'`);
  if (row.severity !== LABEL[rule.severity]) problems.push(`README: ${rule.id} says '${row.severity}', the rule is '${LABEL[rule.severity]}'`);
  if (row.confidence !== rule.confidence) problems.push(`README: ${rule.id} confidence '${row.confidence}', the rule is '${rule.confidence}'`);
}
for (const id of rows.keys()) if (!rules.some((r) => r.id === id)) problems.push(`README: a row for ${id}, which is not a rule`);

// one page per rule, with the same header
const pages = new Set(readdirSync("docs/rules").filter((f) => /^MS\d{3}\.md$/.test(f)).map((f) => f.slice(0, -3)));
for (const rule of rules) {
  const path = `docs/rules/${rule.id}.md`;
  if (!existsSync(path)) {
    problems.push(`${path} is missing`);
    continue;
  }
  let text = readFileSync(path, "utf8");
  // older pages give only the severity: add the rule's confidence to that line
  const sevLine = text.match(/^\*\*Severity:\*\*[^\n]*$/m);
  if (sevLine && !sevLine[0].includes("**Confidence:**")) {
    const fixed = text.replace(sevLine[0], `${sevLine[0].replace(/ · \*\*Applies to:\*\*.*$/, "")} · **Confidence:** ${rule.confidence}${(sevLine[0].match(/ · \*\*Applies to:\*\*.*$/) ?? [""])[0]}`);
    if (check) problems.push(`${path}: the Severity line has no Confidence; run \`node scripts/sync-docs.mjs\``);
    else {
      writeFileSync(path, fixed);
      text = fixed;
    }
  }
  if (!text.startsWith(`# ${rule.id} ${rule.name}\n`)) problems.push(`${path}: the title should be '# ${rule.id} ${rule.name}'`);
  const h = text.match(/\*\*Severity:\*\* (\w+)[^\n]*?· \*\*Confidence:\*\* (\w+)/);
  if (!h) problems.push(`${path}: no Severity/Confidence line`);
  else {
    if (h[1] !== rule.severity) problems.push(`${path}: severity '${h[1]}', the rule is '${rule.severity}'`);
    if (h[2] !== rule.confidence) problems.push(`${path}: confidence '${h[2]}', the rule is '${rule.confidence}'`);
  }
}
for (const id of pages) if (!rules.some((r) => r.id === id) && id !== "MS000") problems.push(`docs/rules/${id}.md documents a rule that does not exist`);

if (readme !== before) {
  if (check) problems.push("README.md numbers are out of date; run `node scripts/sync-docs.mjs`");
  else writeFileSync("README.md", readme);
}
if (problems.length) {
  for (const p of problems) console.log(`✖ ${p}`);
  process.exitCode = 1;
} else console.log(`✔ Docs match the code: ${rules.length} rules, each with one README row and one page.`);
