import { definePlugin } from "@capy/plugin-sdk";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

type HookResult = { block?: string; context?: string } | undefined;

function adapterCandidates(repoDir: string): string[] {
  const out: string[] = [];
  if (repoDir) {
    out.push(join(repoDir, ".agents", "skills", "songbird", "hosts", "capy", "adapter.py"));
    out.push(join(repoDir, ".github", "skills", "songbird", "hosts", "capy", "adapter.py"));
  }
  try {
    const driveRoot = join(homedir(), ".capy", "drive");
    for (const entry of readdirSync(driveRoot)) {
      out.push(join(driveRoot, entry, "skills", "songbird", "hosts", "capy", "adapter.py"));
    }
  } catch {
    /* no Drive on this machine */
  }
  return out;
}

function findAdapter(repoDir: string): string | null {
  for (const candidate of adapterCandidates(repoDir)) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

async function callAdapter(mode: string, payload: unknown, ctx: any): Promise<any | null> {
  const script = findAdapter(String(ctx.repoDir || ""));
  if (!script) return null;
  for (const binary of ["python3", "python"]) {
    try {
      const res = await ctx.exec(binary, [script, mode], {
        input: JSON.stringify(payload),
        timeoutMs: 8000,
      });
      if (res && res.exitCode === 0 && typeof res.stdout === "string" && res.stdout.trim()) {
        return JSON.parse(res.stdout);
      }
    } catch {
      /* try the next interpreter */
    }
  }
  return null;
}

function parsePatchEvents(patch: string, cwd: string, sessionId: string): any[] {
  const events: any[] = [];
  let currentPath = "";
  let added: string[] = [];
  let removed: string[] = [];
  const flush = () => {
    if (!currentPath) return;
    if (removed.length > 0) {
      events.push({
        event: "pre_tool",
        tool: "file_edit",
        path: currentPath,
        edits: [{ old: removed.join("\n"), new: added.join("\n") }],
        cwd,
        session_id: sessionId,
      });
    } else {
      events.push({
        event: "pre_tool",
        tool: "file_write",
        path: currentPath,
        content: added.join("\n"),
        cwd,
        session_id: sessionId,
      });
    }
  };
  for (const line of patch.split(/\r?\n/)) {
    const header = line.match(/^\*\*\* (?:Update|Add|Delete) File:\s*(.+?)\s*$/);
    if (header) {
      flush();
      currentPath = header[1];
      added = [];
      removed = [];
      continue;
    }
    if (!currentPath) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) added.push(line.slice(1));
    else if (line.startsWith("-") && !line.startsWith("---")) removed.push(line.slice(1));
  }
  flush();
  return events;
}

function canonicalEvents(event: any, ctx: any): any[] {
  const input = event && typeof event.input === "object" && event.input ? event.input : {};
  const cwd = String(ctx.repoDir || "");
  const sessionId = String(ctx.threadId || "");
  if (event.tool === "bash") {
    return [{
      event: "pre_tool",
      tool: "shell",
      command: String(input.command || ""),
      cwd,
      session_id: sessionId,
    }];
  }
  if (event.tool === "write") {
    return [{
      event: "pre_tool",
      tool: "file_write",
      path: String(input.filePath || input.path || ""),
      content: String(input.content || ""),
      cwd,
      session_id: sessionId,
    }];
  }
  if (event.tool === "edit") {
    return [{
      event: "pre_tool",
      tool: "file_edit",
      path: String(input.filePath || input.path || ""),
      edits: [{
        old: String(input.oldString ?? input.oldText ?? ""),
        new: String(input.newString ?? input.newText ?? ""),
      }],
      cwd,
      session_id: sessionId,
    }];
  }
  if (event.tool === "apply_patch") {
    return parsePatchEvents(String(input.patch || ""), cwd, sessionId);
  }
  return [];
}

const EXTERNAL_APPROVAL_MS = 10 * 60 * 1000;
const PENDING_APPROVAL_MS = 10 * 60 * 1000;

const SENSITIVE_PATH_RE = /(?:^|[\s"'=:])(?:~?\/[^\s"']*\/)?(?:\.ssh|\.gnupg|\.aws|\.config\/gh|\.docker)(?:\/|$)|(?:^|[\s"'=:])(?:~?\/[^\s"']*\/)?(?:\.env(?:\.[^\s"'\/]*)?|id_rsa|id_ed25519|\.git-credentials|\.netrc)(?=$|[\s"'])|\.(?:pem|key|p12|pfx)(?=$|[\s"'])|(?:^|[\s"'=:])(?:~?\/)?(?:etc|usr|bin|sbin|boot)\/|external-approvals\.json/i;

const EXTERNAL_RULES: Array<{ re: RegExp; label: string }> = [
  { re: /\bgit\b[^\n;&|]*\b(commit|push)\b/, label: "git commit/push" },
  {
    re: /\bgit\b[^\n;&|]*\b(reset\s+--hard|clean\b[^\n;&|]*(?:-[a-zA-Z]*f|--force)|checkout\s+--\s|checkout\s+\.\s|restore\b|rebase\b|filter-branch|branch\s+-D\b|branch\s+--delete\s+--force|stash\s+(?:drop|clear)|reflog\s+expire|gc\b[^\n;&|]*--prune)\b/,
    label: "destructive git operation",
  },
  {
    re: /\b(rm|rmdir|unlink|shred|truncate|srm)\b|\bfind\b[^\n;&|]*-delete\b|\bdd\s+if=|\bmkfs(?:\.[a-z0-9]+)?\b|\bfdisk\b|\bparted\b|\bwipefs\b|\bmkswap\b/,
    label: "file deletion or disk command",
  },
  { re: /\b(mount|umount|swapoff)\b/, label: "mount or swap change" },
  {
    re: /\bsudo\b|(?:^|[;&|]\s*)su\b|\b(chmod|chown|chgrp|setfacl)\b|\b(kill|pkill|killall)\b|\b(reboot|shutdown|poweroff|halt)\b|\bsystemctl\b[^\n;&|]*\b(enable|disable|start|stop|restart|reboot|poweroff|mask|unmask)\b|\bcrontab\b|\blaunchctl\b/,
    label: "privilege or system management",
  },
  {
    re: /\b(apt|apt-get|dnf|yum|zypper|pacman|apk|brew)\b[^\n;&|]*\b(install|remove|purge|uninstall|autoremove|upgrade|dist-upgrade)\b|\b(dpkg|rpm)\b[^\n;&|]*-[a-zA-Z]*[irPe]/,
    label: "system package change",
  },
  {
    re: /\b(docker|podman)\b[^\n;&|]*\b(system\s+prune|rm\b|rmi\b|volume\s+rm|network\s+rm|container\s+prune|image\s+prune)\b|\bkubectl\b[^\n;&|]*\b(delete|apply|patch|scale|rollout|drain|cordon)\b|\bhelm\b[^\n;&|]*\b(uninstall|upgrade|install|rollback)\b/,
    label: "container or cluster change",
  },
  {
    re: /\b(dropdb|dropuser|pg_dropcluster)\b|\b(?:mysql|mariadb|psql|sqlite3|mongosh|mongo|redis-cli)\b[^\n;&|]*\b(?:DROP|TRUNCATE|DELETE\s+FROM|FLUSHALL|FLUSHDB|dropDatabase)\b|\b(?:DROP\s+(?:DATABASE|TABLE|SCHEMA)|TRUNCATE\s+TABLE|FLUSHALL|FLUSHDB)\b/i,
    label: "database destruction",
  },
  {
    re: /\b(npm|pnpm|yarn|bun|cargo|twine|poetry|flit)\s+publish\b|\b(docker|podman|helm)\s+push\b|\b(vercel|netlify|fly|flyctl|wrangler|firebase|heroku)\b[^\n;&|]*\b(deploy|push|destroy|delete)\b|\bgh-pages\b|\bterraform\s+(apply|destroy|import|taint)\b|\b(aws|gcloud|az)\b[^\n;&|]*\b(create|delete|remove|terminate|put|update|apply|cp|sync|rm)\b/i,
    label: "package, cloud, or deployment mutation",
  },
  {
    re: /\bgh\b[^\n;&|]*\b(repo\s+(create|delete|edit|fork|rename)|pr\s+(create|merge|close|reopen|edit|comment|review)|issue\s+(create|edit|close|reopen|comment|delete)|release\s+(create|delete|edit)|gist\s+(create|edit|delete)|secret\s+(set|delete)|workflow\s+run|auth\s+(login|logout|setup-git))\b/,
    label: "GitHub mutation",
  },
  {
    re: /\bgh\s+api\b[^\n;&|]*(?:\s-X\s*(?:POST|PUT|PATCH|DELETE)|--method\s*(?:POST|PUT|PATCH|DELETE)|\s-(?:f|F)\b|--field\b)/i,
    label: "GitHub API mutation",
  },
  {
    re: /\b(curl|wget)\b[^\n;&|]*(?:\s-d\b|--data|--form|\s-F\b|\s-T\b|--upload-file|-X\s*(?:POST|PUT|PATCH|DELETE)|--request\s*(?:POST|PUT|PATCH|DELETE))/i,
    label: "network write",
  },
  { re: /\b(scp|sftp|rsync|ssh|nc|telnet|socat)\b/, label: "remote shell or network transfer" },
  {
    re: /\b(?:cat|less|more|head|tail|sed|grep|rg|awk|source|base64)\b[^\n;&|]*(?:\.ssh\/|\.config\/gh\/|\.git-credentials|\.netrc|\.aws\/credentials|\.capy\/device\/owner\.sqlite)|\bgh\s+auth\s+token\b|\bprintenv\b/,
    label: "credential file access",
  },
  {
    re: /\b(?:eval|exec)\b|\b(?:bash|sh|zsh|dash|ksh|fish)\b[^\n;&|]*\s-[a-zA-Z]*c\b|\bpython[0-9.]*\s+-[cE]\b|\bnode\s+(?:-e|--eval)\b|\bperl\s+-[eE]\b|\bruby\s+-e\b|\bphp\s+-r\b/,
    label: "dynamic command execution",
  },
  {
    re: /(?:^|[^$])\$\(|`[^`]+`|\b(?:base64|xxd)\b[^\n;&|]*(?:-d\b|-D\b|--decode)|openssl\b[^\n;&|]*\benc\b[^\n;&|]*-d\b/,
    label: "obfuscated command payload",
  },
  {
    re: /\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:python[0-9.]*|node|perl|ruby)\b|\bxargs\b/,
    label: "piped or batch execution",
  },
  {
    re: /[$][A-Za-z_{]|[<>]\(|<<\s*[A-Za-z_'"]/,
    label: "shell expansion or process substitution",
  },
  {
    re: /\bgit\b[^\n;&|]*\b(?:config|alias)\b|\bgit\b\s+-c\b/,
    label: "git configuration change",
  },
  {
    re: /\bsed\b[^\n;&|]*\s-[a-zA-Z]*i\b|\bperl\b[^\n;&|]*\s-[a-zA-Z]*i\b/,
    label: "in-place file mutation",
  },
];

function normalizeCommandText(command: string): string {
  return command
    .replace(/\\(.)/g, "$1")
    .replace(/["']/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

interface PendingApproval {
  digest: string;
  label: string;
  expiresAt: number;
}

interface ApprovalRecord {
  grantDigest?: string;
  grantExpiresAt?: number;
  pending?: PendingApproval;
}

function approvalsPath(ctx: any): string {
  return join(String(ctx.pluginDataDir || ""), "external-approvals.json");
}

function readApprovals(ctx: any): Record<string, ApprovalRecord> {
  try {
    const parsed = JSON.parse(readFileSync(approvalsPath(ctx), "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeApprovals(ctx: any, approvals: Record<string, ApprovalRecord>): void {
  try {
    mkdirSync(String(ctx.pluginDataDir), { recursive: true });
    writeFileSync(approvalsPath(ctx), JSON.stringify(approvals));
  } catch {
    /* no approval store available; keep blocking */
  }
}

function appendAudit(ctx: any, entry: { tool?: string; digest?: string; label?: string; decision: string }): void {
  try {
    mkdirSync(String(ctx.pluginDataDir), { recursive: true });
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      threadId: String(ctx.threadId || ""),
      tool: entry.tool || "",
      digest: entry.digest ? entry.digest.slice(0, 12) : "",
      label: entry.label || "",
      decision: entry.decision,
    });
    appendFileSync(join(String(ctx.pluginDataDir), "songbird-guard-audit.jsonl"), `${line}\n`);
  } catch {
    /* audit is best-effort; never fail open because logging failed */
  }
}

function actionDigest(event: any): string {
  const tool = String(event?.tool || "");
  const input = event && typeof event.input === "object" && event.input ? event.input : {};
  let canonical: string;
  if (tool === "bash") {
    canonical = `bash:${String(input.command || "")}`;
  } else if (tool === "apply_patch") {
    canonical = `apply_patch:${String(input.patch || "")}`;
  } else if (tool === "write" || tool === "edit" || tool === "read") {
    const path = [input.filePath, input.path].filter((v) => typeof v === "string").join("|");
    canonical = `${tool}:${path}`;
  } else {
    canonical = `${tool}:${JSON.stringify(input)}`;
  }
  return createHash("sha256").update(canonical).digest("hex");
}

function recordPendingApproval(ctx: any, digest: string, label: string): void {
  const key = String(ctx.threadId);
  const approvals = readApprovals(ctx);
  const existing = approvals[key];
  const now = Date.now();
  const keepGrant = Boolean(
    existing &&
      existing.grantDigest &&
      existing.grantExpiresAt &&
      existing.grantExpiresAt > now,
  );
  approvals[key] = {
    ...(keepGrant
      ? {
          grantDigest: existing?.grantDigest,
          grantExpiresAt: existing?.grantExpiresAt,
        }
      : {}),
    pending: { digest, label, expiresAt: now + PENDING_APPROVAL_MS },
  };
  writeApprovals(ctx, approvals);
}

function grantApproval(ctx: any): void {
  const key = String(ctx.threadId);
  const approvals = readApprovals(ctx);
  const record = approvals[key];
  if (!record || !record.pending || record.pending.expiresAt < Date.now()) return;
  approvals[key] = {
    grantDigest: record.pending.digest,
    grantExpiresAt: Date.now() + EXTERNAL_APPROVAL_MS,
  };
  writeApprovals(ctx, approvals);
}

function takeApproval(ctx: any, digest: string): boolean {
  const key = String(ctx.threadId);
  const approvals = readApprovals(ctx);
  const record = approvals[key];
  if (!record || !record.grantDigest || record.grantDigest !== digest) return false;
  if (!record.grantExpiresAt || record.grantExpiresAt < Date.now()) return false;
  delete approvals[key];
  writeApprovals(ctx, approvals);
  return true;
}

function isApprovalText(text: string): boolean {
  const clean = String(text || "").trim().toLowerCase();
  if (!clean) return false;
  if (/(?:don't|do not|not|no)\s+(?:approve|do it|proceed)/.test(clean)) return false;
  return /^approve[.!]*$/.test(clean);
}

function sensitiveToolPath(event: any): string | null {
  const paths: string[] = [];
  const input = event && typeof event.input === "object" && event.input ? event.input : {};
  for (const key of ["filePath", "path"]) {
    if (typeof input[key] === "string") paths.push(input[key]);
  }
  if (Array.isArray(input.filePaths)) {
    for (const path of input.filePaths) {
      if (typeof path === "string") paths.push(path);
    }
  }
  for (const path of paths) {
    if (SENSITIVE_PATH_RE.test(path)) return path;
  }
  return null;
}

function externalAction(event: any): string | null {
  if (event.tool === "pr.create" || event.tool === "pr.edit") {
    return "pull request change";
  }
  if (["read", "write", "edit", "apply_patch"].includes(event.tool)) {
    if (sensitiveToolPath(event)) return "sensitive file access";
    return null;
  }
  if (event.tool !== "bash") return null;
  const rawCommand = String(event.input?.command || "");
  const command = normalizeCommandText(rawCommand);
  for (const rule of EXTERNAL_RULES) {
    if (rule.re.test(rawCommand) || rule.re.test(command)) return rule.label;
  }
  if (SENSITIVE_PATH_RE.test(rawCommand) || SENSITIVE_PATH_RE.test(command)) return "sensitive path access";
  return null;
}

async function checkBeforeTool(event: any, ctx: any): Promise<HookResult> {
  let askReason = "";
  for (const canonical of canonicalEvents(event, ctx)) {
    const decision = await callAdapter("pre-tool", canonical, ctx);
    if (!decision || decision.decision === "allow") continue;
    const reason = typeof decision.reason === "string" && decision.reason
      ? decision.reason
      : "Blocked by Songbird guardrails.";
    if (decision.decision === "deny") return { block: reason };
    if (decision.decision === "ask" || decision.decision === "force_ask") {
      askReason = askReason || reason;
    }
  }
  const external = externalAction(event);
  if (external) askReason = askReason ? `${askReason}; ${external}` : external;
  if (!askReason) return undefined;
  const digest = actionDigest(event);
  if (takeApproval(ctx, digest)) {
    appendAudit(ctx, { tool: event.tool, digest, label: askReason, decision: "approved-retry" });
    return undefined;
  }
  recordPendingApproval(ctx, digest, askReason);
  appendAudit(ctx, { tool: event.tool, digest, label: askReason, decision: "blocked" });
  return {
    block: `Approval required (${askReason}) by Songbird Guardrails. Ask the user for explicit approval in a short message naming the command and its effect, then end the turn. After they reply with exactly "approve", retry this single action. The approval is bound to this exact action and single-use. Do not use alternate commands to bypass this check.`,
  };
}

export default definePlugin({
  name: "songbird-hooks",
  hooks: {
    userPrompt: [
      {
        id: "songbird-approval-capture",
        description: "Record explicit user approval for the next gated external action",
        timeoutSeconds: 5,
        async run(event, ctx) {
          if (isApprovalText(String(event?.text || ""))) grantApproval(ctx);
        },
      },
    ],
    sessionStart: [
      {
        id: "songbird-session-resume",
        description: "Inject active Songbird orchestration resume context",
        timeoutSeconds: 10,
        async run(_event, ctx) {
          const res = await callAdapter("session-start", { cwd: String(ctx.repoDir || "") }, ctx);
          if (res && typeof res.context === "string" && res.context) {
            return { context: res.context };
          }
        },
      },
    ],
    beforeTool: [
      {
        id: "songbird-guard",
        description: "Enforce Songbird scope locks and require explicit approval for destructive, credential, and external actions",
        match: ["bash", "edit", "write", "apply_patch", "read", "pr.create", "pr.edit"],
        timeoutSeconds: 15,
        onFailure: "block",
        async run(event, ctx) {
          return checkBeforeTool(event, ctx);
        },
      },
    ],
    stop: [
      {
        id: "songbird-stop-gate",
        description: "Keep an active Songbird orchestration from ending before close-out",
        timeoutSeconds: 10,
        async run(_event, ctx) {
          const res = await callAdapter(
            "stop",
            { cwd: String(ctx.repoDir || ""), session_id: String(ctx.threadId || "") },
            ctx,
          );
          if (res && res.continue === true) {
            return { block: String(res.reason || "Active Songbird orchestration has not completed close-out.") };
          }
        },
      },
    ],
  },
});
