import { definePlugin } from "@capy/plugin-sdk";
import { existsSync, readdirSync } from "node:fs";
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

async function checkBeforeTool(event: any, ctx: any): Promise<HookResult> {
  for (const canonical of canonicalEvents(event, ctx)) {
    const decision = await callAdapter("pre-tool", canonical, ctx);
    if (!decision || decision.decision === "allow") continue;
    const reason = typeof decision.reason === "string" && decision.reason
      ? decision.reason
      : "Blocked by Songbird guardrails.";
    if (decision.decision === "ask" || decision.decision === "force_ask") {
      return { block: `${reason} This host hook cannot ask interactively; rerun with explicit user approval or change the command.` };
    }
    return { block: reason };
  }
  return undefined;
}

export default definePlugin({
  name: "songbird-hooks",
  hooks: {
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
        id: "songbird-tool-guard",
        description: "Enforce Songbird scope locks, write guards, and command guards",
        match: ["bash", "edit", "write", "apply_patch"],
        timeoutSeconds: 15,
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
