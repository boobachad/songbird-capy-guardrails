# Songbird Guardrails for Capy

Capy plugin hooks for the Songbird skillset: scope locks, write and shell-command guards, resume context, and the completion stop gate.

It also gates sensitive actions behind explicit user approval: git commit/push, GitHub mutations, destructive git and filesystem commands, dynamic/obfuscated shell execution, privilege/system changes, package/cloud/database mutations, network writes, remote shells, credential access, sensitive-file reads/writes, and pull-request changes.

When an action is blocked, the agent must ask the user and end its turn. The approval is bound to that exact action and is single-use: the user's next message must be exactly `approve` (case-insensitive), otherwise the next attempt stays blocked. The grant lives for 10 minutes. Casual replies ("yes", "ok", "do it") do not unlock anything.

The guard hook also uses `onFailure: "block"`, so a crash or timeout fails closed rather than silently allowing the tool call.

Shell checks run against both the raw command and a normalized form (shell escapes and quotes stripped, whitespace collapsed) so quote-removal tricks such as `g"i"t` or `r''m` still match. Dynamic constructs (`eval`, `sh -c`, `python -c`, `node -e`, `$()`/backticks, `$IFS`/variable expansion, here-docs, base64 decode, pipes into interpreters, `xargs`, `git config`/`git -c` aliases, in-place `sed -i`/`perl -i`) require approval.

Gated decisions and approved retries are appended (label and digest prefix only, never the raw command) to `songbird-guard-audit.jsonl` in the plugin data directory.

It expects Songbird installed in a Capy Drive bundle (`~/.capy/drive/*/skills/songbird/hosts/capy/adapter.py`) or in a repo under `.agents/skills/songbird/hosts/capy/adapter.py` / `.github/skills/songbird/hosts/capy/adapter.py`.
