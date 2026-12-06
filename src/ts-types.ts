// Type information for the TypeScript/JavaScript rules (`--types`).
//
// The DApp rules read tokens and decide what a secret is mostly from names. With the
// TypeScript compiler installed in the project, this pass asks the type checker about
// each value a finding names, and drops the finding when the type shows it cannot be key
// material: a number, a Boolean, an enum, a function, or a public key or address type.
// So `MIN_PASSPHRASE_LENGTH` (a number) or `keys.coinPublicKey: CoinPublicKey` stop being
// "secrets" without a name rule for each. When the checker cannot tell (an `any` from an
// unresolved import, a string, bytes), the finding stays as the name rules made it.
//
// The compiler is an optional peer dependency: it is loaded from the scanned project
// (or this package's own install), and nothing changes when it is not there.

import { createRequire } from "node:module";
import { join } from "node:path";
import { isSecretName } from "./analyzer.js";
import type { Finding } from "./linter.js";

type TS = typeof import("typescript");

/** Rules whose finding is about a named value that may or may not be a secret. */
const TYPED_RULES = new Set(["MS102", "MS104", "MS106", "MS110", "MS111", "MS114", "MS116", "MS117", "MS120"]);
const PUBLIC_TYPE = /PublicKey|Address|Pk$/;
const SECRET_TYPE = /Secret|Private|Seed|Mnemonic|Signing/;

export function loadTypeScript(cwd: string): TS | undefined {
  for (const from of [join(cwd, "package.json"), import.meta.url]) {
    try {
      const ts = createRequire(from)("typescript") as TS;
      // something else named typescript (a stub, a very old release) is no help
      if (typeof ts.createProgram === "function" && ts.ScriptTarget?.ES2022 !== undefined) return ts;
    } catch {
      // try the next place
    }
  }
  return undefined;
}

export interface TypeFilter {
  kept: Finding[];
  /** findings dropped, with the type that ruled them out */
  dropped: { finding: Finding; reason: string }[];
}

export function filterByTypes(ts: TS, findings: Finding[], cwd: string): TypeFilter {
  const targets = findings.filter((f) => TYPED_RULES.has(f.ruleId) && /\.[cm]?[jt]sx?$/.test(f.file));
  if (!targets.length) return { kept: findings, dropped: [] };
  const roots = [...new Set(targets.map((f) => join(cwd, f.file)))];
  const program = ts.createProgram(roots, {
    allowJs: true,
    checkJs: false,
    noEmit: true,
    skipLibCheck: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.Preserve,
    types: [],
  });
  const checker = program.getTypeChecker();

  const notKeyMaterial = (type: import("typescript").Type): string | undefined => {
    const F = ts.TypeFlags;
    const parts = type.isUnion() ? type.types : [type];
    const plain = F.NumberLike | F.BigIntLike | F.BooleanLike | F.EnumLike | F.Void | F.Undefined | F.Null | F.Never;
    if (parts.every((t) => t.flags & plain)) return checker.typeToString(type);
    if (type.flags & (F.Any | F.Unknown | F.StringLike)) return undefined;
    if (type.getCallSignatures().length && !type.getProperties().length) return "a function";
    const name = (type.aliasSymbol ?? type.getSymbol())?.getName() ?? "";
    if (PUBLIC_TYPE.test(name) && !SECRET_TYPE.test(name)) return name;
    return undefined;
  };

  const dropped: TypeFilter["dropped"] = [];
  const drop = new Set<Finding>();
  for (const f of targets) {
    const sf = program.getSourceFile(join(cwd, f.file));
    if (!sf) continue;
    // the innermost statement on the finding's line (a call can span several lines)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1;
    let scope: import("typescript").Node = sf;
    const find = (n: import("typescript").Node): void => {
      if (lineOf(n.getStart(sf)) > f.line || lineOf(n.getEnd()) < f.line) return;
      if (ts.isStatement(n) && !ts.isBlock(n) && lineOf(n.getStart(sf)) <= f.line) scope = n;
      ts.forEachChild(n, find);
    };
    find(sf);
    const inScope = (n: import("typescript").Node) => n.getStart(sf) >= scope.getStart(sf) && n.getEnd() <= scope.getEnd() && (scope !== sf || lineOf(n.getStart(sf)) === f.line);
    const named = [...f.message.matchAll(/'([A-Za-z_$][\w$]*)'/g)].map((m) => m[1]);
    if (!named.length) continue;
    // every secret-looking value on the line counts, not only the one the message names:
    // setItem(signingKeyKey(a), encode(signingKey)) stores signingKey whatever the key function is
    const onLine: string[] = [];
    const collect = (n: import("typescript").Node): void => {
      if (ts.isIdentifier(n) && isSecretName(n.text)) {
        if (inScope(n)) onLine.push(n.text);
      }
      ts.forEachChild(n, collect);
    };
    collect(sf);
    const names = [...new Set([...named, ...onLine])];
    // identifiers with those names on the finding's line (a call can span lines: up to three more)
    const reasons: string[] = [];
    let unknown = false;
    for (const name of new Set(names)) {
      const nodes: import("typescript").Identifier[] = [];
      const visit = (n: import("typescript").Node): void => {
        if (ts.isIdentifier(n) && n.text === name) {
          if (inScope(n)) nodes.push(n);
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
      if (!nodes.length) {
        unknown = true;
        continue;
      }
      const why = nodes.map((n) => notKeyMaterial(checker.getTypeAtLocation(n)));
      if (why.every((w) => w !== undefined)) reasons.push(`'${name}' is ${why[0]}`);
      else unknown = true;
    }
    if (!unknown && reasons.length) {
      drop.add(f);
      dropped.push({ finding: f, reason: reasons.join(", ") });
    }
  }
  return { kept: findings.filter((f) => !drop.has(f)), dropped };
}
