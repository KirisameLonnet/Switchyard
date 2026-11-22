# ICSM CLI reference

Project root contains `.icsm/config.yaml` and `spec/**/*.yaml`. Use the installed `icsm` binary. From this repository, `node dist/bin.js` is equivalent.

Never read the installed package (`$(npm root -g)/icsm`, `/opt/homebrew/lib/node_modules/icsm`), `src/`, `dist/`, `scripts/` or `node_modules/` to infer behavior; the CLI help, `icsm commands --json` and MCP resources are the contract. Report a documentation gap instead of reverse-engineering.

## Agent-safe surface

| Command | Purpose |
|---|---|
| `icsm --json` | reconcile; prints one JSON envelope |
| `icsm --dry-run --json` | preview reconcile without writing |
| `icsm todo --json` | list ready/blocked/indeterminate/submitted tasks with structured `why` codes; with `ICSM_AGENT_ID` and `deliberation.autoClaim: true`, claims the top scored READY task instead |
| `icsm todo --no-claim [--json]` | force a read-only listing when auto-claim is enabled |
| `icsm todo show <id> [--json]` | one task with why/blockedBy/nextAction |
| `icsm todo --peers` | active claims from committed sibling worktrees/branches |
| `icsm todo --claim [--json]` | atomically claim the next unclaimed READY task (`deliberation.enabled: true`, seeded by `icsm init`, orders by score; otherwise priority/id) (alias `--claim-next`) |
| `icsm todo` text | priority, reasons, next action and required refs |
| `icsm todo start <id>` | claim and start a task |
| `icsm todo done <id> --claim-next` | complete, then claim the next READY task |
| `icsm todo block <id> --reason <text>` | mark blocked |
| `icsm todo unblock <id>` | clear the block |
| `icsm todo submit <id>` | submit; acceptance gates still apply |
| `icsm todo accept <id>` | accept submitted work |
| `icsm todo done <id>` | complete |
| `icsm todo reject <id> --reason <text>` | reject |
| `icsm todo reopen <id>` | reopen |
| `icsm todo drop <id> --reason <text>` | cancel |

Every command is available directly; `icsm --help` lists them. MCP writes still require `ICSM_MCP_ALLOW_WRITE=1`.

`--json` writes exactly one JSON document to stdout and no human-readable text to stderr, so merged-stream capture still parses; diagnostics are inside the envelope. When the internal sync phase fails, that one document is the sync envelope (`command: "sync"`; mirror conflicts are in `conflicts`, not `diagnostics`). Text mode keeps warnings on stderr.

## Inspection and maintenance

```bash
icsm status --json
icsm validate --json
icsm metrics --json
icsm doctor --json
icsm doctor --release-lock --json
icsm audit --json
icsm tbd-list --json
icsm commands --json
icsm schema --json
icsm workflow --json
icsm config --json
icsm id new req --count 10 --json
icsm migrate --json
icsm view --type capability --format markdown
icsm view --type work --format mermaid
icsm daemon status --json
icsm tui
icsm tui --refresh 0        # disable polling; daemon events still refresh
```

`tui` is a human surface; its only entry is running `icsm tui` inside the project (it refuses to start outside an ICSM project). Never parse its screen as an API. It refreshes every 1.5s by default, keeps a rolling activity stream (`e`), marks changed rows for 30s and follows the latest event. Reads stay read-only; lifecycle writes run only with `--write`.

## Daemon

One resident daemon per project root. It executes forwarded CLI commands in the already-running Node process and broadcasts change events to the TUI when files or commands change state.

```bash
icsm daemon start           # detached; no-op when a compatible daemon runs
icsm daemon start --foreground
icsm daemon status --json   # pid/build/revision/clients/active
icsm daemon stop
icsm daemon restart
```

`icsm` forwards to a live daemon transparently and streams stdout/stderr and the exit code back, so command output and contracts do not change. If no daemon is running, piped/agent calls run locally (no spawn storm); an interactive TTY starts one on first use. Set `ICSM_NO_DAEMON=1` to always run locally. The daemon is runtime state only: socket in the OS temp directory, `.icsm/daemon.json` and `.icsm/daemon.log` (gitignored); it never holds Spec authority. After `npm run build`, a stale build fingerprint triggers an automatic restart on the next command; a running TUI instead shows a restart notice.

## Bug inbox

`report-bug` records defects in the ICSM tool itself. It writes machine-local files under `~/.icsm/bugs` (one YAML file per bug; override with `ICSM_BUG_DIR`) and never touches the current project spec, lock or Git history. The maintainer reads the same inbox from any workspace.

```bash
icsm report-bug "gate list --task hides acceptance gates" --title "Acceptance gate invisible"
icsm report-bug - < description.txt          # description from stdin
icsm report-bug list --open --json
icsm report-bug show <bug-id> --json
icsm report-bug status <bug-id> fixed --note "fixed in gate list"
```

Statuses are `open`, `triaged`, `fixed` and `wontfix`. Reports include the ICSM version, Node version, platform, cwd and resolved project root. A corrupt inbox file is reported as a warning by `list` and does not block other reports. Do not use this command for project requirements, decisions or work items; those belong in the current project's Spec and Tasks.

## Gate and decision maintenance

These are CLI write commands; they are not exposed through MCP. `gate list --task <id>` shows both `requires` and `acceptance` gates blocking one task, with result-contract gaps and a `relation` field in JSON. `human-judge` gates are the human decision queue: `open`/`failed` blocks their scoped tasks, they never carry `--condition`, and `icsm tbd-list` lists them with the tasks they block. `gate add` defaults to `human`; use `--kind human-judge` only for a decision a person must make.

```bash
icsm gate add "<question>" --kind human-judge --scope <task-ids>
icsm gate list --json
icsm gate list --task <task-id> --json
icsm gate resolve <gate-id> --json
icsm gate waive <gate-id> --reason "time-boxed" --until 2026-12-01
icsm gate fail <gate-id>
icsm gate reopen <gate-id>
icsm gate check --json
icsm decision accept <decision-id> --option <option-id> --rationale "..." --json
icsm decision reconsider <decision-id>
icsm option select <option-id>
```

An `outcome` gate refuses `resolve` until its result contract is complete. A gate with `condition`, or a `timer`/`tradeoff`/`scenario`/`option-set` gate, refuses manual `resolve`: update the source data, run `gate check`, or waive it with a reason. `icsm decision accept` only accepts from `proposed`/`reconsider`; a rejected decision needs `icsm decision reconsider` first, and a rejected option cannot be selected. Accepting a decision or completing a task does not satisfy scoped gates; see `references/lifecycle.md`. `gate list --task <id>` also shows `relation: policy` rows: the automatic reuse/COTS gate for a decision commitment or an open `intent: build` task. Close it with `icsm option add "<product>" --kind cots --related <decision-or-task> --description "..." --catalog "..."` (or `--cost`/`--expected`/`--evidence`), then reconcile. Run `icsm --dry-run --json` then `icsm --json` after maintenance to validate, materialize unblocked work and snapshot `spec/`.

## Safe sequence

```bash
icsm validate --json
icsm --dry-run --json
icsm --json
icsm todo --json
```

## Planning vs writing

- `icsm --dry-run --json` is a read-only preview of the current on-disk state; it does not sync, write, lock or commit. A real `icsm` syncs first and rebuilds the trigger context, so the applied candidate set can differ from the preview. Treat a difference as a planning boundary, not as lost work; if the gap still exists, a later reconcile regenerates the candidate when the trigger is active again, and a maintainer can materialize it immediately with `method compile <method>`.
- `icsm method planning --json` is the read-only method plan with a trigger context; `icsm next` shows unmaterialized candidates as CONSIDER work.
- `icsm method list|match` list potential matches on the current registry without the trigger context's activation/scope/caps. They are maintenance inspection, not a promise that reconcile will create those tasks.
- `icsm method compile <method>` is a maintainer write command: it takes the worktree lock and materializes that method through the same write path, with no `--dry-run`. It is not part of the agent loop; use the dry-run/planning surfaces above when you need a preview.
- Generated tasks and policy Gates are expected workload from automatic triggering. Work them; do not suppress or delete them to make output quiet.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | validation/schema error |
| 2 | mirror conflict / file changed |
| 3 | internal, lock or write error |
| 4 | reconcile candidates remain deferred |
| 5 | project lock held |
| 64 | usage error |
| 130 | interrupted |

## Lock and claims

- One writer per worktree; a held lock returns code 5 and `PROJECT_LOCKED`.
- If the same-host owner PID is gone, `--wait-lock` fails with that reason instead of waiting for the stale threshold. Recover with `icsm doctor --release-lock`; it refuses a live owner, a foreign host or an unreadable lock (exit 1). Plain `icsm doctor` only reports.
- Task claims expire; cross-worktree claims are read-only conflicts.
- `sync` + task materialization share a recoverable journal in `.icsm/reconcile-journal.json`.

## TUI refinement

The TUI is functional and read-only, but still under design refinement (layout density, focus cues, help, mouse behavior). Do not treat its visual state as a stable contract.
