# Songbird Guardrails for Capy

Capy plugin hooks for the Songbird skillset: scope locks, write and shell-command guards, resume context, and the completion stop gate.

It also gates sensitive actions behind explicit user approval: git commit/push, GitHub mutations, destructive git and filesystem commands, privilege/system changes, package/cloud/database mutations, network writes, remote shells, credential access, sensitive-file reads/writes, and pull-request changes.

When an action is blocked, the agent must ask the user and end its turn. The user's next message containing "approve", "approved", "go ahead", "do it", or "yes" unlocks one gated action for 15 minutes.

It expects Songbird installed in a Capy Drive bundle (`~/.capy/drive/*/skills/songbird/hosts/capy/adapter.py`) or in a repo under `.agents/skills/songbird/hosts/capy/adapter.py` / `.github/skills/songbird/hosts/capy/adapter.py`.
