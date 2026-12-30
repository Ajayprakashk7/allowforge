#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { analyse, auditSettings, classify, diffSettings, emitClaudeSettings, parseHistory, parseSettings, renderHtml, renderMarkdown, validateConfig } from "./index.js";

const args = process.argv.slice(2);
const cmd = args[0] ?? "help";
const flag = (name: string): string | undefined => { const i = args.indexOf("--" + name); return i >= 0 ? args[i + 1] : undefined; };
const has = (name: string) => args.includes("--" + name);
const read = (p?: string) => p ? readFileSync(p, "utf8") : "";
function loadConfig() { const p = flag("config"); return validateConfig(p ? JSON.parse(read(p)) : undefined); }
function loadHistory() { const p = flag("history"); if (!p) throw new Error("--history <file> required"); return parseHistory(read(p)); }
function loadSettings(name = "settings") { const p = flag(name); return p ? parseSettings(read(p)) : { allow: [], ask: [], deny: [] }; }

try {
  if (cmd === "classify") {
    const command = args.slice(1).join(" ");
    if (!command) throw new Error('usage: allowforge classify "<command>"');
    console.log(JSON.stringify(classify(command), null, 2));
  } else if (cmd === "analyze" || cmd === "compile" || cmd === "check") {
    const cfg = loadConfig(); if (has("anonymise")) cfg.anonymise = true;
    const history = loadHistory(); const settings = loadSettings();
    const report = analyse(history, settings, cfg, flag("as-of") ? new Date(flag("as-of")!) : new Date());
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
    const settings = loadSettings(); const history = flag("history") ? loadHistory() : [];
    const findings = auditSettings(settings, history);
    console.log(JSON.stringify(findings, null, 2));
    process.exit(findings.some(f => f.severity === "critical" || f.severity === "high") ? 2 : findings.length ? 1 : 0);
  } else if (cmd === "diff") {
    console.log(JSON.stringify(diffSettings(loadSettings("from"), loadSettings("to")), null, 2));
  } else {
    console.log(`allowforge — approval-policy compiler for coding agents

Usage:
  allowforge analyze --history approvals.jsonl [--settings .claude/settings.json] [--config allowforge.json] [--out report/] [--anonymise] [--json]
  allowforge audit --settings settings.json [--history approvals.jsonl]
  allowforge classify "<shell command>"
  allowforge diff --from old.json --to new.json

Exit codes: 0 SAFE, 1 REVIEW, 2 UNSAFE. Offline; no commands are executed.`);
  }
} catch (e) {
  console.error("allowforge: " + (e instanceof Error ? e.message : String(e)));
  process.exit(2);
}
