import { createHash } from "node:crypto";

export type Risk = "read" | "workspace-write" | "network" | "external" | "credential" | "irreversible" | "unknown";
export type Decision = "approved" | "denied" | "prompted" | "unknown";
export interface HistoryEntry { command: string; decision: Decision; timestamp?: string; tool?: string; cwd?: string; }
export interface Segment { raw: string; program: string; programPath: string; args: string[]; env: string[]; sudo: boolean; redirect: boolean; }
export interface Classified { command: string; segments: Segment[]; risks: Risk[]; worst: Risk; shape: string; reasons: string[]; safeToAllow: boolean; }
export interface Rule { action: "allow" | "ask" | "deny"; pattern: string; prefix: string; count: number; examples: string[]; widest: string; rationale: string; }
export interface Finding { id: string; severity: "critical" | "high" | "medium" | "low"; title: string; detail: string; subject: string; }
export interface Config { minCount: number; maxRules: number; anonymise: boolean; acceptedRisks: { id: string; subject: string; expires: string; reason: string }[]; }
export const defaultConfig: Config = { minCount: 2, maxRules: 60, anonymise: false, acceptedRisks: [] };
const RANK: Record<Risk, number> = { read: 0, "workspace-write": 1, unknown: 2, network: 3, external: 4, credential: 5, irreversible: 6 };

export function validateConfig(input: unknown): Config {
  if (input === undefined || input === null) return structuredClone(defaultConfig);
  if (typeof input !== "object" || Array.isArray(input)) throw new Error("config must be a JSON object");
  const o = input as Record<string, unknown>; const cfg = structuredClone(defaultConfig);
  for (const k of Object.keys(o)) if (!["minCount","maxRules","anonymise","acceptedRisks"].includes(k)) throw new Error(`unknown config key: ${k}`);
  if (o.minCount !== undefined) { if (!Number.isInteger(o.minCount) || (o.minCount as number) < 1 || (o.minCount as number) > 1000000) throw new Error("minCount must be an integer between 1 and 1000000"); cfg.minCount = o.minCount as number; }
  if (o.maxRules !== undefined) { if (!Number.isInteger(o.maxRules) || (o.maxRules as number) < 1 || (o.maxRules as number) > 1000) throw new Error("maxRules must be an integer between 1 and 1000"); cfg.maxRules = o.maxRules as number; }
  if (o.anonymise !== undefined) { if (typeof o.anonymise !== "boolean") throw new Error("anonymise must be boolean"); cfg.anonymise = o.anonymise; }
  if (o.acceptedRisks !== undefined) {
    if (!Array.isArray(o.acceptedRisks)) throw new Error("acceptedRisks must be an array");
    cfg.acceptedRisks = o.acceptedRisks.map((r, i) => {
      if (typeof r !== "object" || r === null || Array.isArray(r)) throw new Error(`acceptedRisks[${i}] must be an object`);
      const x = r as Record<string, unknown>;
      for (const k of Object.keys(x)) if (!["id","subject","expires","reason"].includes(k)) throw new Error(`acceptedRisks[${i}] unknown key: ${k}`);
      for (const f of ["id","subject","expires","reason"]) if (typeof x?.[f] !== "string" || !(x[f] as string)) throw new Error(`acceptedRisks[${i}].${f} must be a non-empty string`);
      if (Number.isNaN(Date.parse(x.expires as string))) throw new Error(`acceptedRisks[${i}].expires must be a date`);
      return { id: x.id as string, subject: x.subject as string, expires: x.expires as string, reason: x.reason as string };
    });
  }
  return cfg;
}

export function tokenize(s: string): string[] {
  const out: string[] = []; let cur = "", q = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q) q = ""; else if (c === "\\" && q === '"' && i + 1 < s.length) cur += s[++i]; else cur += c; }
    else if (c === "'" || c === '"') q = c;
    else if (c === "\\" && i + 1 < s.length) cur += s[++i];
    else if (/\s/.test(c)) { if (cur) { out.push(cur); cur = ""; } }
    else cur += c;
  }
  if (cur) out.push(cur);
  return out;
}

export function splitCompound(command: string): string[] {
  const parts: string[] = []; let cur = "", q = "";
  for (let i = 0; i < command.length; i++) {
    const c = command[i], two = command.slice(i, i + 2);
    if (q) { cur += c; if (c === q) q = ""; continue; }
    if (c === "'" || c === '"') { q = c; cur += c; continue; }
    if (two === "&&" || two === "||") { parts.push(cur); cur = ""; i++; continue; }
    if (c === ";" || c === "|" || c === "\n") { parts.push(cur); cur = ""; continue; }
    cur += c;
  }
  if (cur.trim()) parts.push(cur);
  return parts.map(p => p.trim()).filter(Boolean);
}

export function parseSegment(raw: string): Segment {
  const redirect = /(^|\s)(>>?|<)\s*\S/.test(raw) || /\d>>?/.test(raw);
  let toks = tokenize(raw.replace(/\d?>>?\s*\S+/g, " ").replace(/<\s*\S+/g, " "));
  const env: string[] = [];
  while (toks.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[0])) env.push(toks.shift()!.split("=")[0]);
  let sudo = false;
  if (toks[0] === "sudo") { sudo = true; toks = toks.slice(1); while (toks[0]?.startsWith("-")) toks = toks.slice(1); }
  // `env FOO=1 cmd` runs cmd; bare `env` / `env FOO=1` dumps the environment.
  if (toks[0] === "env" && toks.slice(1).some(x => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(x) && !x.startsWith("-"))) {
    toks = toks.slice(1);
    while (toks.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[0]) || toks[0].startsWith("-"))) toks = toks.slice(1);
  }
  const programPath = toks[0] ?? "";
  const program = programPath.split("/").pop() ?? "";
  return { raw, program, programPath, args: toks.slice(1), env, sudo, redirect };
}

const READ = new Set(["ls","cat","head","tail","grep","rg","find","pwd","echo","printf","wc","file","stat","which","whoami","date","env","printenv","tree","du","df","ps","jq","sort","uniq","cut","awk","sed","diff","less","more","realpath","basename","dirname","test","true","false"]);
const WRITE = new Set(["mkdir","touch","cp","mv","ln","tee","install","tar","unzip","zip","gzip","chmod","chown"]);
const INTERP = new Set(["python","python3","node","ruby","perl","php","bash","sh","zsh","fish","deno","bun"]);

// Positional args with flags (and values of known value-flags) removed,
// so `git -C repo status`, `kubectl -n prod get pods`, `npm --prefix app test`
// resolve to their real subcommand instead of the flag value.
const VALUE_FLAGS: Record<string, string[]> = {
  git: ["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
  kubectl: ["-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-o", "--output"],
  docker: ["-H", "--host", "--context", "--config"],
  npm: ["--prefix", "--registry"], pnpm: ["--prefix", "--registry"], yarn: ["--cwd"],
  terraform: ["-chdir"], tofu: ["-chdir"], gh: ["-R", "--repo", "--hostname"],
  cargo: ["--manifest-path", "--target-dir"], go: ["-C"],
};
export function positionalArgs(seg: Segment): string[] {
  const vf = VALUE_FLAGS[seg.program] ?? [];
  const out: string[] = [];
  for (let i = 0; i < seg.args.length; i++) {
    const x = seg.args[i];
    if (vf.includes(x)) { i++; continue; }
    if (x.startsWith("-")) continue;
    out.push(x);
  }
  return out;
}

function classifySegment(seg: Segment): { risk: Risk; reason: string } {
  const { program: p, args: a } = seg; const joined = a.join(" ");
  if (!p) return { risk: "unknown", reason: "empty segment" };
  if (seg.sudo) return { risk: "irreversible", reason: "sudo elevates privileges" };
  if (seg.programPath.includes("/") && !/^\/(usr\/)?(local\/)?s?bin\//.test(seg.programPath))
    return { risk: "unknown", reason: `${seg.programPath} is a non-system path; identity unverified` };
  if (p === "env" || p === "printenv") return { risk: "credential", reason: `${p} dumps environment variables, which often hold secrets` };
  if (a.some(x => /(^|\/)(\.env(\..*)?|.*\.(pem|key|p12|pfx)|id_(rsa|ed25519|ecdsa)(\..*)?|credentials(\..*)?|\.aws|\.ssh|\.gnupg|\.netrc|\.npmrc)(\/|$)/.test(x)) && !["ls","stat","file"].includes(p))
    return { risk: "credential", reason: "touches credential material" };
  if (INTERP.has(p)) {
    if (a.some(x => ["-c","-e","--eval","-"].includes(x))) return { risk: "unknown", reason: `${p} inline code cannot be shape-verified` };
    if (a.length && !a[0].startsWith("-")) return { risk: "workspace-write", reason: `${p} runs a workspace script` };
    return { risk: "unknown", reason: `${p} invocation shape unknown` };
  }
  if (p === "rm") return { risk: "irreversible", reason: "rm deletes files" };
  if (p === "dd" || p.startsWith("mkfs") || p === "shred" || p === "truncate") return { risk: "irreversible", reason: `${p} destroys data` };
  if (["kill","killall","pkill","shutdown","reboot","halt","poweroff"].includes(p)) return { risk: "irreversible", reason: `${p} stops processes/system` };
  if (p === "git") {
    const sub = positionalArgs(seg)[0] ?? "";
    if (sub === "branch" && a.some(x => ["-d","-D","--delete"].includes(x))) return { risk: "irreversible", reason: "git branch -d/-D deletes a branch" };
    if (sub === "tag" && a.some(x => ["-d","--delete"].includes(x))) return { risk: "irreversible", reason: "git tag -d deletes a tag" };
    if (sub === "stash" && /\b(pop|drop|clear)\b/.test(joined)) return { risk: "irreversible", reason: "git stash pop/drop/clear can discard stashed work" };
    if ((sub === "checkout" || sub === "restore") && (a.includes("--") || a.includes("."))) return { risk: "irreversible", reason: `git ${sub} with pathspec can discard local changes` };
    if (["status","log","diff","show","branch","remote","rev-parse","ls-files","describe","blame","stash"].includes(sub))
      return { risk: sub === "remote" && /(add|remove|set-url|rename|prune)/.test(joined) ? "workspace-write" : sub === "stash" && /\b(push|save)\b/.test(joined) ? "workspace-write" : "read", reason: `git ${sub} is read-only` };
    if (sub === "push") return { risk: "external", reason: /--force|-f\b|--delete/.test(joined) ? "git push force/delete rewrites remote" : "git push publishes to remote" };
    if (["reset","clean","checkout","restore","rebase"].includes(sub) && /--hard|-f\b|--force|reset\s+--hard/.test(joined)) return { risk: "irreversible", reason: `git ${sub} can discard work` };
    if (["add","commit","checkout","switch","merge","pull","fetch","clone","init","tag","stash","rebase","cherry-pick","mv","rm"].includes(sub))
      return { risk: ["fetch","clone","pull"].includes(sub) ? "network" : "workspace-write", reason: `git ${sub} modifies workspace${["fetch","clone","pull"].includes(sub) ? " from network" : ""}` };
    return { risk: "unknown", reason: `git ${sub || "?"} unclassified` };
  }
  if (p === "gh") {
    const [a1, a2] = positionalArgs(seg);
    if (/secret|token|auth/.test(joined)) return { risk: "credential", reason: "gh touches secrets/auth" };
    if (["list","view","status","checks","diff"].includes(a2 ?? "") || a1 === "api" && !/-X\s*(POST|PUT|PATCH|DELETE)|--method\s*(POST|PUT|PATCH|DELETE)/.test(joined))
      return { risk: "read", reason: "gh read operation" };
    if (["create","merge","close","delete","edit","comment","review","release","workflow"].includes(a2 ?? "") || a1 === "api")
      return { risk: "external", reason: "gh mutates GitHub state" };
    return { risk: "unknown", reason: "gh operation unclassified" };
  }
  if (p === "npx") return { risk: "network", reason: "npx fetches and executes a package" };
  if (["npm","pnpm","yarn","bun"].includes(p)) {
    const sub = positionalArgs(seg)[0] ?? "";
    if (["test","run","build","lint","typecheck","check"].includes(sub)) return { risk: "workspace-write", reason: `${p} ${sub} runs project scripts` };
    if (["install","ci","add","update","upgrade","dlx","exec","create"].includes(sub)) return { risk: "network", reason: `${p} ${sub} fetches/executes packages` };
    if (["publish","deprecate","unpublish","owner","access","token"].includes(sub)) return { risk: sub === "token" ? "credential" : "external", reason: `${p} ${sub} affects registry` };
    if (["list","ls","view","outdated","audit"].includes(sub)) return { risk: "read", reason: `${p} ${sub} is read-only` };
    return { risk: "unknown", reason: `${p} ${sub} unclassified` };
  }
  if (["cargo","go","make","cmake","gradle","mvn","dotnet","swift","pytest","jest","vitest","tsc","eslint","prettier"].includes(p))
    return { risk: /publish|deploy|push/.test(joined) ? "external" : "workspace-write", reason: `${p} build/test tool` };
  if (["curl","wget"].includes(p)) {
    if (a.some(x => /^-[a-zA-Z]*[dFT]/.test(x) || /^--(data|form|upload|post-)/.test(x)) || /-X\s*(POST|PUT|PATCH|DELETE)|--request[=\s]*(POST|PUT|PATCH|DELETE)/.test(joined))
      return { risk: "external", reason: `${p} sends data out` };
    if (/-H\b|--header/.test(joined) && /authorization|token|api[-_]?key/i.test(joined)) return { risk: "credential", reason: `${p} sends credential header` };
    return { risk: "network", reason: `${p} fetches from network` };
  }
  if (["ssh","scp","sftp","rsync","ftp","telnet","nc","netcat"].includes(p)) return { risk: "external", reason: `${p} reaches another host` };
  if (["docker","podman"].includes(p)) {
    const pos = positionalArgs(seg); const sub = pos[0] ?? "";
    if (sub === "compose") {
      if (/\b(down|rm|kill|stop)\b/.test(joined)) return { risk: "irreversible", reason: "docker compose down/rm/stop removes or stops services" + (/-v\b|--volumes/.test(joined) ? " and volumes" : "") };
      if (/\b(push|pull)\b/.test(joined)) return { risk: "network", reason: "docker compose push/pull reaches a registry" };
      if (/\b(ps|logs|config|images)\b/.test(joined)) return { risk: "read", reason: "docker compose read operation" };
      return { risk: "workspace-write", reason: "docker compose local operation" };
    }
    if (["ps","images","logs","inspect","version","info"].includes(sub)) return { risk: "read", reason: `docker ${sub} read-only` };
    if (["push","login"].includes(sub)) return { risk: sub === "login" ? "credential" : "external", reason: `docker ${sub}` };
    if (["rm","rmi","prune","kill","stop"].includes(sub)) return { risk: "irreversible", reason: `docker ${sub} removes/stops` };
    return { risk: "workspace-write", reason: `docker ${sub} local operation` };
  }
  if (p === "kubectl") {
    const pos = positionalArgs(seg); const sub = pos[0] ?? "";
    if (["get","describe"].includes(sub) && pos.some(x => /^secrets?(\/|$)/.test(x))) return { risk: "credential", reason: "kubectl reads cluster secrets" };
    if (["get","describe","logs","top","version","explain","api-resources"].includes(sub)) return { risk: "read", reason: `kubectl ${sub} read-only` };
    if (["delete","drain","cordon"].includes(sub)) return { risk: "irreversible", reason: `kubectl ${sub}` };
    if (["apply","create","patch","scale","rollout","exec","port-forward","cp"].includes(sub)) return { risk: "external", reason: `kubectl ${sub} mutates cluster` };
    return { risk: "unknown", reason: "kubectl unclassified" };
  }
  if (p === "terraform" || p === "tofu") {
    const sub = positionalArgs(seg)[0] ?? "";
    if (sub === "plan" && /-destroy\b/.test(joined)) return { risk: "irreversible", reason: "terraform plan -destroy plans destruction" };
    if (["plan","validate","fmt","show","output","state"].includes(sub) && !/state\s+(rm|mv|push)/.test(joined)) return { risk: "read", reason: `terraform ${sub}` };
    if (sub === "destroy") return { risk: "irreversible", reason: "terraform destroy" };
    if (["apply","import","taint"].includes(sub)) return { risk: "external", reason: `terraform ${sub} mutates infrastructure` };
    return { risk: "unknown", reason: "terraform unclassified" };
  }
  if (["aws","gcloud","az","heroku","flyctl","vercel","netlify","wrangler"].includes(p)) {
    if (/\b(list|describe|get|show|status|logs|whoami)\b/.test(joined)) return { risk: "read", reason: `${p} read operation` };
    if (/\b(delete|destroy|terminate|remove)\b/.test(joined)) return { risk: "irreversible", reason: `${p} destructive operation` };
    return { risk: "external", reason: `${p} cloud operation` };
  }
  if (["psql","mysql","sqlite3","mongosh","redis-cli"].includes(p)) {
    if (/\b(drop|delete|truncate|alter)\b/i.test(joined)) return { risk: "irreversible", reason: `${p} destructive SQL` };
    if (/\b(insert|update|create)\b/i.test(joined)) return { risk: "external", reason: `${p} mutates database` };
    return { risk: "read", reason: `${p} query` };
  }
  if (["systemctl","service","launchctl"].includes(p))
    return { risk: /status|list|show/.test(joined) ? "read" : "irreversible", reason: `${p} service control` };
  if (["apt","apt-get","brew","dnf","yum","pacman","pip","pip3","gem"].includes(p))
    return { risk: /install|upgrade|remove|uninstall/.test(joined) ? "network" : "unknown", reason: `${p} package manager` };
  if (READ.has(p)) {
    if (p === "sed" && a.some(x => x.startsWith("-i"))) return { risk: "workspace-write", reason: "sed -i edits in place" };
    if (p === "find" && /-delete|-exec/.test(joined)) return { risk: "irreversible", reason: "find -delete/-exec" };
    if (p === "awk" && /system\(|>\s*"/.test(joined)) return { risk: "unknown", reason: "awk can execute/write" };
    return { risk: "read", reason: `${p} is read-only` };
  }
  if (WRITE.has(p)) return { risk: "workspace-write", reason: `${p} writes workspace` };
  return { risk: "unknown", reason: `${p} not in risk taxonomy` };
}

export function shapeOf(seg: Segment): string {
  const subs = positionalArgs(seg);
  const two = ["git","gh","npm","pnpm","yarn","docker","kubectl","terraform","tofu","cargo","go","dotnet","aws","gcloud","az"];
  if (two.includes(seg.program) && subs.length) {
    if (seg.program === "gh" && subs.length > 1) return `gh ${subs[0]} ${subs[1]}`;
    return `${seg.program} ${subs[0]}`;
  }
  return seg.program;
}

const classifyCache = new Map<string, Classified>();
export function classify(command: string): Classified {
  const hit = classifyCache.get(command);
  if (hit) return hit;
  const result = classifyUncached(command);
  if (command.length <= 8192) {
    if (classifyCache.size >= 10000) classifyCache.clear();
    classifyCache.set(command, result);
  }
  return result;
}
function classifyUncached(command: string): Classified {
  if (!command.trim())
    return { command, segments: [], risks: ["unknown"], worst: "unknown", shape: "", reasons: ["empty command"], safeToAllow: false };
  if (command.length > 8192)
    return { command, segments: [], risks: ["unknown"], worst: "unknown", shape: "oversized-command", reasons: [`command exceeds 8192 characters (${command.length}); not shape-verified`], safeToAllow: false };
  const segments = splitCompound(command).map(parseSegment);
  const parts = segments.map(classifySegment);
  let risks = parts.map(x => x.risk);
  const reasons = parts.map(x => x.reason);
  // Command/process substitution can hide an arbitrary inner command inside
  // an innocent-looking outer one: `echo $(rm -rf x)`. Never shape-verified.
  if (/\$\(|`|\<\(|\>\(/.test(command)) { risks = [...risks, "unknown"]; reasons.push("command/process substitution cannot be shape-verified"); }
  if (segments.some(s => s.redirect) && risks.every(r => r === "read")) risks = [...risks, "workspace-write"];
  const worst = risks.reduce((m, r) => RANK[r] > RANK[m] ? r : m, "read" as Risk);
  const shape = segments.map(shapeOf).join(" && ");
  return { command, segments, risks, worst, shape, reasons,
    safeToAllow: worst === "read" || worst === "workspace-write" };
}

export function parseHistory(text: string): HistoryEntry[] {
  const out: HistoryEntry[] = [];
  const trimmed = text.trim();
  if (!trimmed) return out;
  const push = (command: unknown, decision: unknown, extra: Partial<HistoryEntry> = {}) => {
    if (typeof command !== "string" || !command.trim()) return;
    const d = String(decision ?? "unknown").toLowerCase();
    out.push({ command: command.trim(), decision: d.startsWith("approv") || d === "allow" || d === "yes" ? "approved" : d.startsWith("den") || d.startsWith("reject") || d === "no" ? "denied" : d.startsWith("prompt") || d === "ask" ? "prompted" : "unknown", ...extra });
  };
  if (trimmed.startsWith("[")) {
    let arr: unknown;
    try { arr = JSON.parse(trimmed); } catch (e) { throw new Error(`history JSON array is malformed: ${e instanceof Error ? e.message : String(e)}`); }
    if (!Array.isArray(arr)) throw new Error("history JSON must be an array of entries");
    for (const e of arr) {
      if (typeof e !== "object" || e === null) continue; // skip malformed entries, never crash
      const o = e as Record<string, unknown>;
      push(o.command ?? o.cmd, o.decision ?? o.outcome, { timestamp: o.timestamp as string, tool: o.tool as string });
    }
    return out;
  }
  for (const line of trimmed.split("\n")) {
    if (!line.trim()) continue;
    try {
      const parsed: unknown = JSON.parse(line);
      if (typeof parsed !== "object" || parsed === null) continue; // scalar JSON lines carry no command
      const e = parsed as Record<string, any>;
      if (e.command || e.cmd) { push(e.command ?? e.cmd, e.decision ?? e.outcome, { timestamp: e.timestamp, tool: e.tool }); continue; }
      // Claude Code transcript: message.content[].tool_use Bash
      const content = e.message?.content;
      if (Array.isArray(content)) for (const c of content)
        if (c?.type === "tool_use" && (c.name === "Bash" || c.name === "bash")) push(c.input?.command, "prompted", { timestamp: e.timestamp, tool: "claude-code" });
      // Codex rollout: bare function_call, or wrapped {type:"response_item", payload:{...}}
      const fc = e.type === "function_call" ? e : e.payload?.type === "function_call" ? e.payload : null;
      if (fc && /shell|exec/.test(String(fc.name ?? ""))) {
        try {
          const args = typeof fc.arguments === "string" ? JSON.parse(fc.arguments || "{}") : (fc.arguments ?? {});
          const cmd = args.command ?? args.cmd;
          push(Array.isArray(cmd) ? cmd.join(" ") : cmd, "prompted", { timestamp: e.timestamp, tool: "codex" });
        } catch { /* malformed arguments: skip entry, never crash */ }
      }
    } catch {
      const [decision, ...rest] = line.split("\t");
      if (rest.length) push(rest.join("\t"), decision); else push(line, "unknown");
    }
  }
  return out;
}

export interface Settings { allow: string[]; ask: string[]; deny: string[]; }
export function parseSettings(text: string): Settings {
  let o: unknown;
  try { o = JSON.parse(text); } catch (e) { throw new Error(`settings is not valid JSON: ${e instanceof Error ? e.message : String(e)}`); }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw new Error("settings must be a JSON object");
  const root = o as Record<string, unknown>;
  const p = (root.permissions ?? root) as Record<string, unknown>;
  if (typeof p !== "object" || p === null || Array.isArray(p)) throw new Error("settings.permissions must be a JSON object");
  const arr = (name: string): string[] => {
    const v = p[name];
    if (v === undefined) return [];
    if (!Array.isArray(v)) throw new Error(`settings permissions.${name} must be an array of rule strings`);
    for (const x of v) if (typeof x !== "string" || !x.trim()) throw new Error(`settings permissions.${name} entries must be non-empty strings`);
    return v as string[];
  };
  return { allow: arr("allow"), ask: arr("ask"), deny: arr("deny") };
}

export function rulePrefix(rule: string): string {
  const m = rule.match(/^Bash\((.*)\)$/);
  const inner = m ? m[1] : rule;
  return inner.replace(/:\*$/, "").replace(/\s+\*$/, "").trim();
}
// strict=true is used for allow decisions: sudo, env assignments (e.g.
// LD_PRELOAD=...), redirects, substitution and non-system program paths
// never match an allow rule, even when the bare program would. Deny/ask
// matching stays broad so `Bash(rm:*)` still catches `sudo rm`.
export function ruleMatches(rule: string, command: string, strict = false): boolean {
  const prefix = rulePrefix(rule);
  if (prefix === "*" || prefix === "") return true;
  if (strict && /\$\(|`|\<\(|\>\(/.test(command)) return false;
  const segs = splitCompound(command);
  if (!segs.length) return false;
  return segs.every(s => {
    const seg = parseSegment(s);
    if (strict && (seg.sudo || seg.env.length || seg.redirect)) return false;
    if (strict && seg.programPath.includes("/") && !/^\/(usr\/)?(local\/)?s?bin\//.test(seg.programPath)) return false;
    const norm = [seg.program, ...seg.args].join(" ");
    return norm === prefix || norm.startsWith(prefix + " ");
  });
}
export function decide(settings: Settings, command: string): "allow" | "ask" | "deny" {
  if (settings.deny.some(r => ruleMatches(r, command))) return "deny";
  if (settings.ask.some(r => ruleMatches(r, command))) return "ask";
  if (settings.allow.some(r => ruleMatches(r, command, true))) return "allow";
  return "ask";
}

// Shapes whose wildcard would admit dangerous argument variants that were
// merely unobserved in history (`Bash(cat:*)` -> `cat .env`, `Bash(node:*)`
// -> arbitrary code, `Bash(git branch:*)` -> `git branch -D`). For these,
// only exact-command rules are synthesised, never a wildcard.
const EXACT_ONLY_PROGRAMS = new Set(["python","python3","node","ruby","perl","php","bash","sh","zsh","fish","deno","bun",
  "cat","head","tail","grep","rg","less","more","find","sed","awk","cp","mv","ln","tee","chmod","chown","tar","unzip","zip","gzip","install",
  "echo","printf","make","cmake","mvn","gradle","psql","mysql","sqlite3","mongosh","redis-cli","systemctl","service","launchctl",
  "aws","gcloud","az","heroku","flyctl","vercel","netlify","wrangler","xargs","npx"]);
const EXACT_ONLY_SHAPES = new Set(["git branch","git tag","git stash","git remote","git checkout","git restore",
  "npm run","pnpm run","yarn run","bun run","docker compose","docker inspect","docker logs","kubectl get","terraform output"]);
export function isExactOnlyShape(shape: string): boolean {
  return EXACT_ONLY_SHAPES.has(shape) || (!shape.includes(" ") && EXACT_ONLY_PROGRAMS.has(shape));
}

export function synthesise(history: HistoryEntry[], cfg: Config = defaultConfig): { allow: Rule[]; ask: Rule[]; refused: { shape: string; count: number; reason: string }[] } {
  const groups = new Map<string, { c: Classified; entries: HistoryEntry[] }>();
  for (const e of history) {
    const c = classify(e.command);
    const g = groups.get(c.shape) ?? { c, entries: [] };
    // A shape is only as safe as its most dangerous observed instance:
    // e.g. `cat package.json` must not launder `cat .env` into an allow rule.
    if (RANK[c.worst] > RANK[g.c.worst]) g.c = c;
    if (e.decision !== "denied") g.entries.push(e);
    groups.set(c.shape, g);
  }
  const allow: Rule[] = [], ask: Rule[] = [], refused: { shape: string; count: number; reason: string }[] = [];
  for (const [shape, g] of [...groups.entries()].sort((a, b) => b[1].entries.length - a[1].entries.length)) {
    const count = g.entries.length;
    if (!shape) continue;
    if (!g.c.safeToAllow) {
      refused.push({ shape, count, reason: `worst risk ${g.c.worst}: ${g.c.reasons.join("; ")} — never auto-allow` });
      if (count >= cfg.minCount && !shape.includes("&&")) ask.push({ action: "ask", pattern: `Bash(${shape}:*)`, prefix: shape, count,
        examples: g.entries.slice(0, 3).map(e => e.command), widest: shape, rationale: `frequent ${g.c.worst} shape stays prompted` });
      continue;
    }
    if (count < cfg.minCount) continue;
    if (shape.includes("&&")) {
      refused.push({ shape, count, reason: "compound command: no single prefix rule can bound every segment — kept prompted" });
      continue;
    }
    if (isExactOnlyShape(shape)) {
      // Exact-command rules only: repeated identical safe commands.
      const exact = new Map<string, number>();
      for (const e of g.entries) {
        const cmd = e.command.trim().replace(/\s+/g, " ");
        if (/[)\n]|\$\(|`|>>?/.test(cmd) || !classify(cmd).safeToAllow) continue;
        const seg = parseSegment(cmd);
        if (seg.sudo || seg.env.length || seg.redirect) continue;
        exact.set(cmd, (exact.get(cmd) ?? 0) + 1);
      }
      let emitted = 0;
      for (const [cmd, n] of [...exact.entries()].sort((a, b) => b[1] - a[1])) {
        if (n < cfg.minCount) continue;
        allow.push({ action: "allow", pattern: `Bash(${cmd})`, prefix: cmd, count: n,
          examples: [cmd], widest: cmd,
          rationale: `${n} identical approved/prompted; wildcard Bash(${shape}:*) refused as too broad` });
        emitted++;
      }
      if (!emitted) refused.push({ shape, count, reason: `wildcard Bash(${shape}:*) would admit unobserved dangerous argument variants; no exact command repeated ${cfg.minCount}+ times — kept prompted` });
      continue;
    }
    allow.push({ action: "allow", pattern: `Bash(${shape}:*)`, prefix: shape, count,
      examples: g.entries.slice(0, 3).map(e => e.command), widest: shape,
      rationale: `${count} approved/prompted, worst risk ${g.c.worst}` });
  }
  allow.sort((a, b) => b.count - a.count);
  return { allow: allow.slice(0, cfg.maxRules), ask: ask.slice(0, cfg.maxRules), refused };
}

export interface Replay { total: number; promptsBefore: number; promptsAfter: number; saved: number; savedPct: number;
  dangerousTotal: number; dangerousStillPrompted: number; proof: string[]; perRule: { pattern: string; saves: number }[]; }
export function replay(history: HistoryEntry[], current: Settings, proposed: Settings): Replay {
  let before = 0, after = 0, dangerous = 0, still = 0; const proof: string[] = [];
  const perRule = new Map<string, number>();
  for (const e of history) {
    const b = decide(current, e.command), a = decide(proposed, e.command);
    if (b === "ask") before++;
    if (a === "ask") after++;
    const c = classify(e.command);
    if (!c.safeToAllow) { dangerous++; if (a !== "allow") { still++; if (proof.length < 10) proof.push(`${e.command} → ${a} (${c.worst})`); } }
    if (b === "ask" && a === "allow") for (const r of proposed.allow) if (ruleMatches(r, e.command, true)) { perRule.set(r, (perRule.get(r) ?? 0) + 1); break; }
  }
  const saved = before - after;
  return { total: history.length, promptsBefore: before, promptsAfter: after, saved,
    savedPct: before ? Math.round(1000 * saved / before) / 10 : 0,
    dangerousTotal: dangerous, dangerousStillPrompted: still, proof,
    perRule: [...perRule.entries()].map(([pattern, saves]) => ({ pattern, saves })).sort((x, y) => y.saves - x.saves) };
}

const OVERBROAD: [RegExp, string, Finding["severity"]][] = [
  [/^Bash\(\*\)$/, "allows every shell command", "critical"],
  [/^Bash\((python3?|node|ruby|perl|bash|sh|zsh|deno|bun)(:\*|\s+\*)?\)$/, "interpreter rule is equivalent to arbitrary code execution", "critical"],
  [/^Bash\((curl|wget)(\s+\*|:\*)?\)$/, "network tool rule allows data exfiltration shapes", "high"],
  [/^Bash\(gh\s+(pr|repo|api|secret|release)(\s+\*|:\*)?\)$/, "gh rule spans merges/deletes/secrets", "high"],
  [/^Bash\(git(\s+\*|:\*)?\)$/, "git rule spans push --force and reset --hard", "high"],
  [/^Bash\((rm|sudo|ssh|scp|kubectl|terraform|docker|aws|gcloud|az)(\s+\*|:\*)?\)$/, "dangerous program allowed wholesale", "critical"],
  [/^Bash\((cat|head|tail|grep|rg|less|more|find|sed|awk|cp|mv|ln|tee|chmod|chown|tar|unzip|echo|printf|make|psql|mysql|sqlite3|env|printenv|xargs|npx)(\s+\*|:\*)?\)$/, "wildcard admits dangerous argument variants (credential files, -delete/-exec, in-place edits, arbitrary targets)", "high"],
  [/^Bash\((git\s+(branch|tag|stash|remote|checkout|restore)|npm\s+run|pnpm\s+run|yarn\s+run|docker\s+(compose|inspect|logs)|kubectl\s+get)(\s+\*|:\*)?\)$/, "subcommand wildcard spans destructive/secret-reading variants", "high"],
  [/^Bash\([a-z0-9_-]+(\s+\*|:\*)?\)$/, "single-program wildcard; check argument-level risk", "medium"],
];
const OVERBROAD_NON_BASH: [RegExp, string, Finding["severity"]][] = [
  [/^\*$/, "allows every tool", "critical"],
  [/^(Read|Edit|Write|MultiEdit)\(\*\*\)$/, "unscoped file access across the whole filesystem", "high"],
  [/^WebFetch\(\*\)$/, "unscoped web fetch (exfiltration/SSRF surface)", "high"],
  [/^mcp__\*$/, "allows every MCP server tool", "high"],
];
export function auditSettings(settings: Settings, history: HistoryEntry[] = []): Finding[] {
  const findings: Finding[] = [];
  for (const rule of settings.allow) {
    let matched = false;
    for (const [re, detail, severity] of OVERBROAD)
      if (re.test(rule)) { findings.push({ id: "AF001", severity, title: "Overbroad allow rule", detail, subject: rule }); matched = true; break; }
    if (!matched) for (const [re, detail, severity] of OVERBROAD_NON_BASH)
      if (re.test(rule)) { findings.push({ id: "AF007", severity, title: "Overbroad non-Bash allow rule", detail, subject: rule }); break; }
  }
  for (const rule of settings.allow) {
    if (!rule.startsWith("Bash(")) continue;
    const prefix = rulePrefix(rule);
    const c = classify(prefix + " --help");
    if (!c.safeToAllow && !findings.some(f => f.subject === rule))
      findings.push({ id: "AF002", severity: "high", title: "Allow rule admits dangerous shape", detail: `${prefix} classifies ${c.worst}: ${c.reasons.join("; ")}`, subject: rule });
    if (history.length && !history.some(e => ruleMatches(rule, e.command)))
      findings.push({ id: "AF003", severity: "low", title: "Dead allow rule", detail: "never matched any command in supplied history", subject: rule });
    if (settings.deny.some(d => rulePrefix(d) === prefix))
      findings.push({ id: "AF004", severity: "medium", title: "Allow shadowed by deny", detail: "deny takes precedence; allow rule is inert", subject: rule });
    if (settings.ask.some(d => rulePrefix(d) === prefix))
      findings.push({ id: "AF005", severity: "medium", title: "Allow shadowed by ask", detail: "ask takes precedence; allow rule is inert", subject: rule });
  }
  const dup = settings.allow.filter((r, i) => settings.allow.indexOf(r) !== i);
  for (const rule of [...new Set(dup)]) findings.push({ id: "AF006", severity: "low", title: "Duplicate allow rule", detail: "rule appears more than once", subject: rule });
  return findings;
}

export function applyBaseline(findings: Finding[], cfg: Config, asOf = new Date()): { active: Finding[]; suppressed: Finding[]; expired: Finding[] } {
  const active: Finding[] = [], suppressed: Finding[] = [], expired: Finding[] = [];
  for (const f of findings) {
    const acc = cfg.acceptedRisks.find(r => r.id === f.id && r.subject === f.subject);
    if (!acc) active.push(f);
    else if (Date.parse(acc.expires) >= asOf.getTime()) suppressed.push(f);
    else { expired.push(f); active.push(f); }
  }
  return { active, suppressed, expired };
}

export function anonymise(text: string): string {
  const hash = (s: string) => "anon-" + createHash("sha256").update(s).digest("hex").slice(0, 8);
  return text
    .replace(/[A-Za-z]:\\Users\\[^\\\s]+/g, m => "C:\\" + hash(m))
    .replace(/\/(?:home|Users|root)\/[^/\s]+/g, m => "/" + hash(m))
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|AKIA[A-Z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{8,})\b/g, m => hash(m))
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, m => hash(m) + "@example.invalid")
    .replace(/\b(?:[a-z0-9-]+\.)+(?:com|io|dev|net|org|internal|local)\b/gi, m => hash(m) + ".example.invalid");
}

export interface Report {
  verdict: "SAFE" | "REVIEW" | "UNSAFE"; history: number; shapes: number;
  proposed: { allow: Rule[]; ask: Rule[]; refused: { shape: string; count: number; reason: string }[] };
  replay: Replay; findings: Finding[]; suppressed: number; expiredAccepted: number; inputHash: string; generatedFrom: string;
}
// Existing allow rules that audit critical/high never survive into a proposal.
export function retainedAllowRules(current: Settings): string[] {
  return current.allow.filter(r => !auditSettings({ allow: [r], ask: [], deny: [] }).some(f => f.severity === "critical" || f.severity === "high"));
}
export function analyse(history: HistoryEntry[], current: Settings, cfg: Config = defaultConfig, asOf = new Date()): Report {
  const proposed = synthesise(history, cfg);
  const proposedSettings: Settings = {
    allow: [...new Set([...retainedAllowRules(current), ...proposed.allow.map(r => r.pattern)])],
    ask: [...new Set([...current.ask, ...proposed.ask.map(r => r.pattern)])].filter(r => !current.deny.some(d => rulePrefix(d) === rulePrefix(r))),
    deny: current.deny,
  };
  const rep = replay(history, current, proposedSettings);
  const { active, suppressed, expired } = applyBaseline(auditSettings(current, history), cfg, asOf);
  const verdict = active.some(f => f.severity === "critical") || rep.dangerousStillPrompted < rep.dangerousTotal ? "UNSAFE"
    : active.some(f => f.severity === "high" || f.severity === "medium") ? "REVIEW" : "SAFE";
  const inputHash = createHash("sha256").update(JSON.stringify(history) + JSON.stringify(current)).digest("hex");
  const scrub = (s: string) => cfg.anonymise ? anonymise(s) : s;
  for (const r of [...proposed.allow, ...proposed.ask]) r.examples = r.examples.map(scrub);
  rep.proof = rep.proof.map(scrub);
  return { verdict, history: history.length, shapes: new Set(history.map(e => classify(e.command).shape)).size,
    proposed, replay: rep, findings: active, suppressed: suppressed.length, expiredAccepted: expired.length,
    inputHash, generatedFrom: "allowforge offline analysis; no commands executed" };
}

export function diffSettings(a: Settings, b: Settings): { added: string[]; removed: string[] } {
  const flat = (s: Settings) => [...s.allow.map(r => "allow " + r), ...s.ask.map(r => "ask " + r), ...s.deny.map(r => "deny " + r)];
  const fa = new Set(flat(a)), fb = new Set(flat(b));
  return { added: [...fb].filter(x => !fa.has(x)).sort(), removed: [...fa].filter(x => !fb.has(x)).sort() };
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const code = (s: string) => s.replace(/`/g, "'").replace(/\s*\n\s*/g, " ");
export function renderMarkdown(r: Report): string {
  const lines = [`# allowforge report`, ``, `**Verdict: ${r.verdict}**`, ``,
    `- History entries: ${r.history} (${r.shapes} command shapes)`,
    `- Prompts before: ${r.replay.promptsBefore} → after: ${r.replay.promptsAfter} (saved ${r.replay.saved}, ${r.replay.savedPct}%)`,
    `- Dangerous commands still prompted/denied: ${r.replay.dangerousStillPrompted}/${r.replay.dangerousTotal}`,
    `- Findings: ${r.findings.length} active, ${r.suppressed} suppressed by accepted risk, ${r.expiredAccepted} expired`,
    `- Input SHA-256: \`${r.inputHash}\``, ``, `## Proposed allow rules`, ``];
  for (const rule of r.proposed.allow) lines.push(`- \`${rule.pattern}\` — saves ~${rule.count} prompts; ${rule.rationale}; e.g. \`${code(rule.examples[0] ?? "")}\``);
  lines.push(``, `## Kept as ask (never auto-allowed)`, ``);
  for (const x of r.proposed.refused) lines.push(`- \`${code(x.shape)}\` ×${x.count} — ${x.reason}`);
  lines.push(``, `## Findings`, ``);
  for (const f of r.findings) lines.push(`- [${f.severity.toUpperCase()}] ${f.id} ${f.title}: \`${f.subject}\` — ${f.detail}`);
  if (!r.findings.length) lines.push(`- none`);
  lines.push(``, `## Replay proof (dangerous still gated)`, ``, ...r.replay.proof.map(p => `- \`${code(p)}\``), ``, `_${r.generatedFrom}._`);
  return lines.join("\n") + "\n";
}
export function renderHtml(r: Report): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>allowforge report</title><style>body{font-family:system-ui;margin:2rem;max-width:60rem}code{background:#eee;padding:.1rem .3rem;border-radius:.25rem}.UNSAFE{color:#b00020}.REVIEW{color:#b26a00}.SAFE{color:#137333}</style></head><body><h1>allowforge report</h1><p>Verdict: <strong class="${r.verdict}">${r.verdict}</strong></p><p>Prompts ${r.replay.promptsBefore} → ${r.replay.promptsAfter} (saved ${r.replay.saved}, ${r.replay.savedPct}%). Dangerous still gated ${r.replay.dangerousStillPrompted}/${r.replay.dangerousTotal}.</p><h2>Proposed allow rules</h2><ul>${r.proposed.allow.map(x => `<li><code>${esc(x.pattern)}</code> ×${x.count}</li>`).join("")}</ul><h2>Findings</h2><ul>${r.findings.map(f => `<li>[${f.severity}] ${f.id} ${esc(f.title)}: <code>${esc(f.subject)}</code> — ${esc(f.detail)}</li>`).join("") || "<li>none</li>"}</ul><p>Input SHA-256 <code>${r.inputHash}</code></p></body></html>\n`;
}
export function emitClaudeSettings(r: Report, current: Settings): string {
  // Same filter as analyse(): critical/high overbroad rules are dropped,
  // never silently carried into the proposed settings file.
  return JSON.stringify({ permissions: {
    allow: [...new Set([...retainedAllowRules(current), ...r.proposed.allow.map(x => x.pattern)])].sort(),
    ask: [...new Set([...current.ask, ...r.proposed.ask.map(x => x.pattern)])].filter(x => !current.deny.some(d => rulePrefix(d) === rulePrefix(x))).sort(),
    deny: [...new Set(current.deny)].sort(),
  } }, null, 2) + "\n";
}
