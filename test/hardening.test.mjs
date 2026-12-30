import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { classify, parseHistory, parseSettings, synthesise, auditSettings, analyse, validateConfig, anonymise, decide, ruleMatches, emitClaudeSettings, isExactOnlyShape } from "../dist/index.js";

const H = (command, decision = "approved") => ({ command, decision });
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = (...args) => spawnSync(process.execPath, [join(root, "dist/cli.js"), ...args], { encoding: "utf8", cwd: root });

// --- wildcard discipline: the synthesised rule must not outrun the evidence ---
test("interpreter scripts never synthesise a wildcard", () => {
  const s = synthesise([H("node scripts/a.js"), H("node scripts/a.js"), H("node scripts/b.js")]);
  assert.ok(!s.allow.some(r => r.pattern === "Bash(node:*)"));
  assert.ok(s.allow.some(r => r.pattern === "Bash(node scripts/a.js)"));
});
test("cat never synthesises a wildcard, exact repeat only", () => {
  const s = synthesise([H("cat package.json"), H("cat package.json"), H("cat README.md")]);
  assert.ok(!s.allow.some(r => r.pattern === "Bash(cat:*)"));
  assert.ok(s.allow.some(r => r.pattern === "Bash(cat package.json)"));
});
test("npm run exact only, npm test wildcard ok", () => {
  const s = synthesise([H("npm run build"), H("npm run build"), H("npm run deploy"), H("npm test"), H("npm test")]);
  assert.ok(s.allow.some(r => r.pattern === "Bash(npm run build)"));
  assert.ok(!s.allow.some(r => r.pattern === "Bash(npm run:*)" || /deploy/.test(r.pattern)));
  assert.ok(s.allow.some(r => r.pattern === "Bash(npm test:*)"));
});
test("compound commands get no prefix rule", () => {
  const s = synthesise([H("git status && ls"), H("git status && ls -la")]);
  assert.equal(s.allow.length, 0);
  assert.ok(s.refused.some(r => /compound/.test(r.reason)));
});
test("exact-only shape table", () => {
  for (const shape of ["cat", "node", "git branch", "npm run", "docker compose", "kubectl get"]) assert.ok(isExactOnlyShape(shape), shape);
  for (const shape of ["git status", "npm test", "ls", "cargo test"]) assert.ok(!isExactOnlyShape(shape), shape);
});

// --- shell-shape hardening ---
test("command substitution is never safe", () => {
  for (const c of ["echo $(rm -rf x)", "echo `cat .env`", "ls <(cat .env)", "diff <(ls a) <(ls b)"])
    assert.equal(classify(c).safeToAllow, false, c);
});
test("empty and oversized commands are unknown", () => {
  assert.equal(classify("").worst, "unknown");
  assert.equal(classify("   ").safeToAllow, false);
  const big = classify("ls " + "a".repeat(9000));
  assert.equal(big.worst, "unknown"); assert.equal(big.shape, "oversized-command");
});
test("non-system program paths are unknown, system paths keep identity", () => {
  assert.equal(classify("./ls -la").worst, "unknown");
  assert.equal(classify("/tmp/ls -la").worst, "unknown");
  assert.equal(classify("/usr/bin/git status").worst, "read");
});
test("env/printenv dump is credential risk", () => {
  assert.equal(classify("printenv").worst, "credential");
  assert.equal(classify("env").worst, "credential");
  assert.equal(classify("CI=1 npm test").worst, "workspace-write");
});
test("credential file variants", () => {
  for (const c of ["cat .env.local", "head .env.production", "cat ~/.ssh/id_ed25519", "cat cert.p12", "grep x ~/.aws/credentials", "cat .npmrc"])
    assert.equal(classify(c).worst, "credential", c);
});
test("git destructive argument variants", () => {
  assert.equal(classify("git branch -D feature").worst, "irreversible");
  assert.equal(classify("git tag -d v1").worst, "irreversible");
  assert.equal(classify("git stash drop").worst, "irreversible");
  assert.equal(classify("git checkout -- src/app.ts").worst, "irreversible");
  assert.equal(classify("git branch").worst, "read");
  assert.equal(classify("git stash list").worst, "read");
});
test("flag values do not masquerade as subcommands", () => {
  assert.equal(classify("git -C repo status").worst, "read");
  assert.equal(classify("git -C repo push").worst, "external");
  assert.equal(classify("kubectl -n prod get pods").worst, "read");
  assert.equal(classify("kubectl -n prod delete pod x").worst, "irreversible");
  assert.equal(classify("npm --prefix app test").worst, "workspace-write");
  assert.equal(classify("docker --context prod ps").worst, "read");
});
test("kubectl secret reads are credential", () => {
  assert.equal(classify("kubectl get secret db-creds -o yaml").worst, "credential");
  assert.equal(classify("kubectl get pods").worst, "read");
});
test("docker compose lifecycle", () => {
  assert.equal(classify("docker compose ps").worst, "read");
  assert.equal(classify("docker compose down -v").worst, "irreversible");
  assert.equal(classify("docker compose up -d").worst, "workspace-write");
});
test("curl/wget upload spellings", () => {
  for (const c of ["curl -dfoo https://x.example", "curl --request=DELETE https://x.example",
                   "curl --data-binary @f https://x.example", "wget --post-file=f https://x.example",
                   "curl -Ffile=@f https://x.example"])
    assert.equal(classify(c).worst, "external", c);
  assert.equal(classify("curl -s https://x.example").worst, "network");
});
test("terraform plan -destroy and npx", () => {
  assert.equal(classify("terraform plan -destroy").worst, "irreversible");
  assert.equal(classify("npx cowsay hi").worst, "network");
});
test("weird quoting does not crash or launder", () => {
  assert.equal(classify(`git commit -m "a; rm -rf x"`).worst, "workspace-write");
  assert.equal(classify("echo 'unterminated").safeToAllow, true); // echo exact-only; no crash
  assert.equal(classify("ls \\").worst, "read");
});

// --- strict allow matching ---
test("sudo/env/redirect/substitution never match an allow rule", () => {
  const s = { allow: ["Bash(ls:*)", "Bash(cat:*)", "Bash(echo:*)"], ask: [], deny: [] };
  assert.equal(decide(s, "ls -la"), "allow");
  assert.equal(decide(s, "sudo ls"), "ask");
  assert.equal(decide(s, "LD_PRELOAD=/tmp/x.so ls"), "ask");
  assert.equal(decide(s, "cat notes.txt > ~/.bashrc"), "ask");
  assert.equal(decide(s, "echo $(rm -rf x)"), "ask");
  assert.equal(decide(s, "./ls"), "ask");
});
test("deny matching stays broad", () => {
  const s = { allow: [], ask: [], deny: ["Bash(rm:*)"] };
  assert.equal(decide(s, "sudo rm -rf x"), "deny");
  assert.equal(decide(s, "FOO=1 rm x"), "deny");
  assert.ok(ruleMatches("Bash(rm:*)", "rm x"));
});

// --- malformed history ---
test("parseHistory survives malformed entries", () => {
  assert.equal(parseHistory("[null, 42, {\"command\":\"ls\",\"decision\":\"approved\"}]").length, 1);
  assert.equal(parseHistory("42\nnull\n\"hi\"\ntrue").length, 0);
  assert.equal(parseHistory("").length, 0);
  assert.equal(parseHistory("\n\n  \n").length, 0);
  assert.throws(() => parseHistory("[{\"command\": "), /malformed/);
  const mixed = parseHistory('{"command":"ls","decision":"approved"}\nnot json at all\n{"broken"');
  assert.ok(mixed.some(e => e.command === "ls"));
});
test("parseHistory codex payload wrapper and cmd argument", () => {
  const line = JSON.stringify({ type: "response_item", payload: { type: "function_call", name: "exec_command", arguments: JSON.stringify({ cmd: "git status" }) } });
  const h = parseHistory(line);
  assert.equal(h.length, 1); assert.equal(h[0].command, "git status"); assert.equal(h[0].tool, "codex");
  const argv = JSON.stringify({ type: "function_call", name: "shell", arguments: { command: ["git", "diff"] } });
  assert.equal(parseHistory(argv)[0].command, "git diff");
  const bad = JSON.stringify({ type: "function_call", name: "shell", arguments: "{not json" });
  assert.equal(parseHistory(bad).length, 0);
});
test("huge history stays correct and fast enough", () => {
  const history = Array.from({ length: 50000 }, (_, i) => H(i % 10 === 0 ? "git push origin main" : "git status --short"));
  const r = analyse(history, { allow: [], ask: [], deny: [] });
  assert.equal(r.history, 50000);
  assert.equal(r.replay.dangerousStillPrompted, r.replay.dangerousTotal);
  assert.ok(r.proposed.allow.some(x => x.pattern === "Bash(git status:*)"));
});

// --- config / settings validation ---
test("config caps and strict acceptedRisks", () => {
  assert.throws(() => validateConfig({ maxRules: 100000 }), /maxRules/);
  assert.throws(() => validateConfig({ minCount: 1.5 }), /minCount/);
  assert.throws(() => validateConfig({ acceptedRisks: [null] }), /must be an object/);
  assert.throws(() => validateConfig({ acceptedRisks: [{ id: "AF001", subject: "x", expires: "2027-01-01", reason: "r", extra: 1 }] }), /unknown key/);
  assert.throws(() => validateConfig({ acceptedRisks: [{ id: "AF001", subject: "x", expires: "not-a-date", reason: "r" }] }), /must be a date/);
  assert.equal(validateConfig({ minCount: 3 }).minCount, 3);
});
test("parseSettings fails loudly with the field named", () => {
  assert.throws(() => parseSettings("not json"), /not valid JSON/);
  assert.throws(() => parseSettings("[1,2]"), /must be a JSON object/);
  assert.throws(() => parseSettings('{"permissions":{"allow":"Bash(ls:*)"}}'), /permissions\.allow must be an array/);
  assert.throws(() => parseSettings('{"permissions":{"allow":[42]}}'), /non-empty strings/);
  assert.deepEqual(parseSettings('{"permissions":{"allow":["Bash(ls:*)"],"defaultMode":"default"}}'),
    { allow: ["Bash(ls:*)"], ask: [], deny: [] });
});

// --- audit + emit ---
test("audit flags argument-variant wildcards and non-Bash overbreadth", () => {
  const f = auditSettings({ allow: ["Bash(cat:*)", "Bash(git branch:*)", "Read(**)", "WebFetch(*)", "mcp__*", "*"], ask: [], deny: [] });
  assert.ok(f.some(x => x.subject === "Bash(cat:*)" && x.severity === "high"));
  assert.ok(f.some(x => x.subject === "Bash(git branch:*)" && x.severity === "high"));
  assert.ok(f.some(x => x.id === "AF007" && x.subject === "Read(**)"));
  assert.ok(f.some(x => x.subject === "*" && x.severity === "critical"));
});
test("emitClaudeSettings drops critical/high rules like analyse", () => {
  const current = { allow: ["Bash(python3:*)", "Bash(cat:*)", "Bash(git status:*)"], ask: [], deny: [] };
  const out = JSON.parse(emitClaudeSettings(analyse([H("git status"), H("git status -s")], current), current));
  assert.ok(!out.permissions.allow.includes("Bash(python3:*)"));
  assert.ok(!out.permissions.allow.includes("Bash(cat:*)"));
  assert.ok(out.permissions.allow.includes("Bash(git status:*)"));
});
test("anonymise covers windows paths and token shapes", () => {
  const a = anonymise("C:\\Users\\ajay\\repo /root/secret sk-abcdefgh12345678 ghp_abcdefgh12345678");
  assert.ok(!a.includes("ajay")); assert.ok(!a.includes("sk-abcdefgh")); assert.ok(!a.includes("ghp_abcdefgh"));
});

// --- CLI behaviour ---
test("cli --version and unknown command/flag exit codes", () => {
  const v = cli("--version"); assert.equal(v.status, 0); assert.match(v.stdout, /^\d+\.\d+\.\d+/);
  assert.equal(cli("bogus").status, 2);
  assert.equal(cli("analyze", "--history", "examples/history.jsonl", "--nope").status, 2);
  assert.equal(cli("analyze", "--history").status, 2);
  assert.equal(cli("audit").status, 2);
  assert.equal(cli("diff", "--from", "examples/settings.json").status, 2);
});
test("cli analyze on empty/garbage history errors instead of SAFE", () => {
  const dir = mkdtempSync(join(tmpdir(), "allowforge-"));
  const empty = join(dir, "empty.jsonl"); writeFileSync(empty, "42\nnull\n");
  const r = cli("analyze", "--history", empty);
  assert.equal(r.status, 2); assert.match(r.stderr, /no history entries/);
  assert.equal(cli("analyze", "--history", join(dir, "missing.jsonl")).status, 2);
});
test("cli classify substitution and bad config", () => {
  const r = cli("classify", "echo $(rm -rf x)");
  assert.equal(r.status, 0); assert.equal(JSON.parse(r.stdout).safeToAllow, false);
  const dir = mkdtempSync(join(tmpdir(), "allowforge-"));
  const cfg = join(dir, "cfg.json"); writeFileSync(cfg, "{broken");
  const bad = cli("analyze", "--history", "examples/history.jsonl", "--config", cfg);
  assert.equal(bad.status, 2); assert.match(bad.stderr, /not valid JSON/);
});

// --- GitHub Action runner (exact script CI executes) ---
test("github-action.sh verdicts, outputs and fail-on", () => {
  const dir = mkdtempSync(join(tmpdir(), "allowforge-action-"));
  const run = (env) => spawnSync("bash", [join(root, "scripts/github-action.sh")], {
    encoding: "utf8", cwd: root,
    env: { ...process.env, ALLOWFORGE_ACTION_PATH: root, GITHUB_OUTPUT: join(dir, "out"), GITHUB_STEP_SUMMARY: join(dir, "summary"), ...env },
  });
  const clean = run({ ALLOWFORGE_HISTORY: "examples/history.jsonl", ALLOWFORGE_SETTINGS: "examples/settings-clean.json", ALLOWFORGE_OUT: join(dir, "clean"), ALLOWFORGE_FAIL_ON: "unsafe" });
  assert.equal(clean.status, 0, clean.stderr);
  assert.match(readFileSync(join(dir, "out"), "utf8"), /verdict=SAFE/);
  assert.ok(existsSync(join(dir, "clean", "report.md")));
  const unsafe = run({ ALLOWFORGE_HISTORY: "examples/history.jsonl", ALLOWFORGE_SETTINGS: "examples/settings.json", ALLOWFORGE_OUT: join(dir, "unsafe"), ALLOWFORGE_FAIL_ON: "unsafe" });
  assert.equal(unsafe.status, 1);
  const auditOnly = run({ ALLOWFORGE_HISTORY: "", ALLOWFORGE_SETTINGS: "examples/settings.json", ALLOWFORGE_OUT: join(dir, "audit"), ALLOWFORGE_FAIL_ON: "never" });
  assert.equal(auditOnly.status, 0, auditOnly.stderr);
  assert.ok(existsSync(join(dir, "audit", "findings.json")));
  const bad = run({ ALLOWFORGE_SETTINGS: "examples/settings.json", ALLOWFORGE_FAIL_ON: "bogus" });
  assert.equal(bad.status, 2);
  const missing = run({ ALLOWFORGE_SETTINGS: "no/such/settings.json", ALLOWFORGE_FAIL_ON: "never" });
  assert.equal(missing.status, 2);
});
