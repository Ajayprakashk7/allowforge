#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { analyse, auditSettings, classify, diffSettings, emitClaudeSettings, parseHistory, parseSettings, renderHtml, renderMarkdown, validateConfig } from "./index.js";

const args = process.argv.slice(2);
const cmd = args[0] ?? "help";
const VALUE_FLAGS = ["history", "settings", "config", "out", "as-of", "from", "to"];
const BOOL_FLAGS = ["anonymise", "json", "help"];
const flag = (name: string): string | undefined => {
  const i = args.indexOf("--" + name);
  if (i < 0) return undefined;
  const v = args[i + 1];
  if (v === undefined || v.startsWith("--")) throw new Error(`--${name} requires a value`);
  return v;
};
const has = (name: string) => args.includes("--" + name);
const read = (p: string) => {
  try { return readFileSync(p, "utf8"); }
  catch (e) { throw new Error(`cannot read ${p}: ${e instanceof Error ? e.message : String(e)}`); }
};
function loadConfig() {
  const p = flag("config");
  if (!p) return validateConfig(undefined);
  let parsed: unknown;
  try { parsed = JSON.parse(read(p)); } catch (e) { throw new Error(`config ${p} is not valid JSON: ${e instanceof Error ? e.message : String(e)}`); }
  return validateConfig(parsed);
}
function loadHistory() {
  const p = flag("history");
  if (!p) throw new Error("--history <file> required");
  const history = parseHistory(read(p));
  if (!history.length) throw new Error(`no history entries parsed from ${p} — check the format (see docs/history-format.md)`);
  return history;
}
function loadSettings(name = "settings", required = false) {
  const p = flag(name);
  if (!p) {
    if (required) throw new Error(`--${name} <file> required`);
    return { allow: [], ask: [], deny: [] };
  }
  return parseSettings(read(p));
}
function version(): string {
  try {
    const pkg = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8"));
    return String(pkg.version ?? "unknown");
  } catch { return "unknown"; }
}
const HELP = `allowforge — approval-policy compiler for coding agents

Usage:
  allowforge analyze --history approvals.jsonl [--settings .claude/settings.json] [--config allowforge.json] [--out report/] [--anonymise] [--json] [--as-of YYYY-MM-DD]
  allowforge audit --settings settings.json [--history approvals.jsonl]
  allowforge classify "<shell command>"
  allowforge diff --from old.json --to new.json
  allowforge --version

Exit codes: 0 SAFE, 1 REVIEW, 2 UNSAFE or usage error. Offline; no commands are executed.
GitHub Action: see docs/github-action.md. History formats: docs/history-format.md.`;

try {
  for (const a of args.slice(1)) {
    if (a.startsWith("--")) {
      const name = a.slice(2);
      if (!VALUE_FLAGS.includes(name) && !BOOL_FLAGS.includes(name)) throw new Error(`unknown flag --${name}\n\n${HELP}`);
    }
  }
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(version());
  } else if (cmd === "help" || cmd === "--help" || cmd === "-h" || has("help")) {
    console.log(HELP);
  } else if (cmd === "classify") {
    const command = args.slice(1).filter(a => !a.startsWith("--")).join(" ");
    if (!command.trim()) throw new Error('usage: allowforge classify "<command>"');
    console.log(JSON.stringify(classify(command), null, 2));
  } else if (cmd === "analyze" || cmd === "compile" || cmd === "check") {
    const cfg = loadConfig(); if (has("anonymise")) cfg.anonymise = true;
    const history = loadHistory(); const settings = loadSettings();
    const asOfRaw = flag("as-of");
    const asOf = asOfRaw ? new Date(asOfRaw) : new Date();
    if (Number.isNaN(asOf.getTime())) throw new Error(`--as-of must be a valid date, got: ${asOfRaw}`);
    const report = analyse(history, settings, cfg, asOf);
    const out = flag("out");
    if (out) {
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, "report.md"), renderMarkdown(report));
      writeFileSync(join(out, "report.html"), renderHtml(report));
      writeFileSync(join(out, "report.json"), JSON.stringify(report, null, 2) + "\n");
      writeFileSync(join(out, "settings.proposed.json"), emitClaudeSettings(report, settings));
    }
    if (has("json")) console.log(JSON.stringify(report, null, 2));
    else console.log(renderMarkdown(report));
    process.exit(report.verdict === "UNSAFE" ? 2 : report.verdict === "REVIEW" ? 1 : 0);
  } else if (cmd === "audit") {
    const settings = loadSettings("settings", true);
    const history = flag("history") ? loadHistory() : [];
    const findings = auditSettings(settings, history);
    console.log(JSON.stringify(findings, null, 2));
    process.exit(findings.some(f => f.severity === "critical" || f.severity === "high") ? 2 : findings.length ? 1 : 0);
  } else if (cmd === "diff") {
    console.log(JSON.stringify(diffSettings(loadSettings("from", true), loadSettings("to", true)), null, 2));
  } else {
    console.error(`allowforge: unknown command "${cmd}"\n\n${HELP}`);
    process.exit(2);
  }
} catch (e) {
  console.error("allowforge: " + (e instanceof Error ? e.message : String(e)));
  process.exit(2);
}
