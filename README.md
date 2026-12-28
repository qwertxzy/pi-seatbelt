# pi-seatbelt

Seatbelt (`sandbox-exec`) sandbox for the pi coding agent's `bash` tool —
the macOS twin of [pi-landrun](../pi-landrun). Every agent-run bash command
executes under a kernel-enforced SBPL profile with a **free browse tier**:
directory trees are browsable everywhere, but content reads and writes
outside the working directory tree require an explicit grant — from config
or by the agent prompting the user.

## Policy (three tiers)

| Tier | Access | Scope |
|------|--------|-------|
| **browse** (free) | directory listing (`ls`, `find`), `stat` | whole filesystem |
| **read+exec baseline** | read files, run binaries | `/System /usr /bin /sbin /etc /private/etc /usr/share /private/var/db/dyld /private/var/db/timezone /opt/homebrew /nix /usr/local /System/Cryptexes /var/run/com.apple.security.cryptexd` |
| **read-write** | read + write + create | cwd, `/tmp`, `/private/tmp`, `/var/tmp`, `/private/var/tmp`, `~/.pi`, `~/.local` (+ `extraWritePaths`) |

Everything else — other users' trees, `$HOME` files outside the policy,
anything outside the granted set — is denied at the kernel level
(`Operation not permitted`). The browse tier deliberately does **not** let
the agent read file contents; it exists so the agent can discover what's
there and ask for the right subtree.

The profile is regenerated per command from cwd + config + session grants,
written to a temp file, and passed to `sandbox-exec -f`. The sandbox is
inherited by every process the command spawns — no shell parsing, no regex
heuristics.

## Grant flow

Denials surface as `Operation not permitted` in the command output; a hint
appended to the result points the agent at the `grant` tool with the
offending path. The dialog has three options, one Enter each:

- **Allow `<path>` for this session** — granted, no editor (default, Enter)
- **Allow a prefix for this session** — opens an editor **pre-filled with the
  asked path**; edit it (e.g. trim to a directory) and press Enter to grant
  that prefix; Esc or an empty edit cancels
- **Deny**

Approved grants apply to all subsequent commands. Grants and file-tool gate
approvals are persisted into the pi session (`pi.appendEntry`, customTypes
`pi-seatbelt-grant` / `pi-seatbelt-gate`) and restored on `session_start`,
so `/resume`, fork, and reload keep previously approved access without
re-prompting. Denials persist nothing.

pi's own `read`/`write`/`edit` tools (which run in-process, outside the
sandbox) pass through the same policy via a `tool_call` gate with the same
dialog. The browse tier does not unlock the read tool.

## Extension commands

| Command | Effect |
|---------|--------|
| `/yolo` | Toggle the sandbox off entirely for the session |
| `/net`  | Toggle network restriction (OFF = remote TCP+UDP denied; unix sockets and mach services keep working; DNS may still resolve via mDNSResponder but connections fail) |
| `/grants` | Show every filesystem grant of this session and its origin (builtin policy / config / interactive) |

## Why Seatbelt

Denies happen at the kernel level for every binary the command spawns.
Unprivileged, no VMs or containers, per-spawn dynamic profiles — the same
backend class Codex CLI, Gemini CLI, and Anthropic's `srt` ship on macOS.
Accepted risk: Apple marks `sandbox-exec` deprecated but still ships it,
and no unprivileged equivalent exists.

## Config

Two levels, merged; project-local wins per field:

- `~/.pi/agent/seatbelt.json` (global)
- `<cwd>/.pi/seatbelt.json` (project)

```json
{
  "enabled": true,
  "extraReadPaths": ["~/data"],
  "extraWritePaths": ["~/cache"],
  "envIgnore": [],
  "timeout": 600
}
```

- `extraReadPaths` / `extraWritePaths`: additional trees (tilde expands).
- `envIgnore`: accepted for schema parity with pi-landrun; **no-op on
  macOS** (Seatbelt children inherit the whole environment; the sandbox
  bounds filesystem and network, not env visibility within your own user).
- `timeout`: seconds, default 600.
- `PI_SEATBELT_BIN`: env override for the sandbox-exec binary (fail-closed
  if unusable).

Fail-closed: if `sandbox-exec` is missing or fails its smoke test, bash
calls are **blocked** — never silently unsandboxed. `unsandboxed: true` on
the bash tool requires interactive confirmation each time.

## Development

Run `npm test` from the repo. Inside a sandboxed pi session, set
`TMPDIR=/private/tmp` (tests must not write to `/var/folders`, which the
policy denies, and nested `sandbox-exec` is refused by macOS, so the e2e
suite skips itself there — run it unsandboxed for the full matrix).

## Layout

```
src/seatbelt.ts          # the pi extension (deployed as bundled single file)
src/profile.ts           # SBPL profile builder (the policy, test-pinned)
src/ops.ts               # sandbox-exec operations (serialized, fail-closed)
src/access.ts            # gate logic + session-grant store
src/config.ts, src/hint.ts
```

Design: `../docs/superpowers/specs/2026-12-28-pi-seatbelt-design.md` ·
Spike findings: `docs/spike-notes.md`
