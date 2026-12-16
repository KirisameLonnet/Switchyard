# ICSM CLI reference

Project root contains `.icsm/config.yaml` and `spec/**/*.yaml`. Use the installed `icsm` binary. From this repository, `node dist/bin.js` is equivalent.

Stable IDs are accepted with or without the `icsm-` prefix: `icsm todo show 11881` resolves `icsm-11881`. Object kinds accept their English noun as well as the three-letter code (`icsm add option` = `icsm add opt`, `icsm id new actual` = `icsm id new act`).

Never read the installed package (`$(npm root -g)/icsm`, `/opt/homebrew/lib/node_modules/icsm`), `src/`, `dist/`, `scripts/` or `node_modules/` to infer behavior; the CLI help, `icsm commands --json` and MCP resources are the contract. Report a documentation gap instead of reverse-engineering.

## Agent-safe surface

| Command | Purpose |
|---|---|
| `icsm --json` | reconcile; prints one JSON envelope |
| `icsm --dry-run --json` | preview reconcile without writing |
| `icsm todo --json` | list ready/blocked/indeterminate/submitted tasks with structured `why` codes; with `ICSM_AGENT_ID` and `deliberation.autoClaim: true`, claims the top scored READY task instead |
| `icsm todo --no-claim [--json]` | force a read-only listing when auto-claim is enabled |
| `icsm todo show <id> [--json]` | one task with question/subject/scope/expects/necessity, why/blockedBy/nextAction |
| `icsm todo --peers` | active claims from committed sibling worktrees/branches |
| `icsm todo --claim [--json]` | atomically claim the next unclaimed READY task (`deliberation.enabled: true`, seeded by `icsm init`, orders by score; otherwise priority/id) (alias `--claim-next`) |
| `icsm todo` text | priority, reasons, next action and required refs |
| `icsm todo start <id>` | claim and start a task only when its effective frontier state is ready; otherwise refuse with the blockers |
| `icsm work update <id> [--source/--depends/--requires/--title/--description/--notes/--priority/--binding]` | repair an existing task in place (e.g. attach the governing decision or component dependencies a build task needs) |
| `icsm todo split <id> --titles "a,b"` | split a task into child tasks, one outcome each; the parent waits on its children |
| `icsm work ready [--limit N]` / `icsm work claim <id>` / `icsm work close <id>` | read-only ready list; start; complete (aliases of `todo`, same checks) |
| `icsm todo done <id> --claim-next` | complete, then claim the next READY task |
| `icsm todo submit <id>` | submit; acceptance gates still apply |
| `icsm todo accept <id>` | accept submitted work |
| `icsm todo done <id>` | complete |
| `icsm todo reject <id> --reason <text>` | reject |
| `icsm todo reopen <id>` | revive accepted, withdrawn or cancelled work to open/ready |
| `icsm todo drop <id> --reason <text>` | cancel |
| `icsm todo withdraw <id> [--reason <text>]` | withdraw generated work that no longer applies |
| `icsm test check --json` | read-only registration invariant: every discovered test file has exactly one active/paused slot, scale within budget |
| `icsm test list --json` | read-only slot inventory with freshness (`fresh`/`stale`/`never`/`failed`/`unknown`) |
| `icsm test show <slot-id>` | one slot with its command, paths, inputs, covers, strength, fingerprint and last run |
| `icsm test run [<slot-id>] [--all] [--stale] [--force] [--dry-run] [--json]` | the only test execution path; fresh slots are skipped unless `--force` |

`icsm todo <action> --json` returns the post-write effective frontier state in `status/lifecycle/readiness`, the pair this invocation wrote in `storedStatus/storedLifecycle/storedReadiness`, and `blockedBy/reasons/nextAction`. After `unblock` or `reject` the stored pair can say ready while a dependency, gate or scope still holds the task: read the top-level status and blockers, not the verb. `--json`, `--limit`, `--wait-lock` and `--no-commit` typed before a subcommand are applied to that subcommand when it defines the same option; a flag given after the subcommand wins.

Every command is available directly; `icsm --help` lists them. MCP writes still require `ICSM_MCP_ALLOW_WRITE=1`, evaluated per MCP session. MCP sessions attach to the project daemon by default; `ICSM_MCP_TRANSPORT=stdio` (or `ICSM_NO_DAEMON=1`) runs each session in its own process.

`--json` success writes exactly one JSON object to stdout, always carrying `schemaVersion: 1`; list commands return `{schemaVersion, items}` rather than a bare array. On failure stdout is empty and stderr carries exactly one JSON document. Usage errors (unknown flags or values, invalid `--limit`/`--wait-lock`, `--json` with `--quiet`) use the compact envelope `{schemaVersion, ok:false, code, message, exitCode, fix?}` and exit 64; input and state errors (missing or unknown IDs, wrong object kind, unsatisfied prerequisites) exit 1 with the same envelope; command failures use a result envelope `{schemaVersion, ok:false, exitCode, diagnostics|conflicts, ...}` that names what failed. Exit codes are authoritative: never treat a non-zero run's output as success. Text mode keeps warnings on stderr. When the internal sync phase fails, that document is the sync envelope (`command: "sync"`; mirror conflicts are in `conflicts`, not `diagnostics`).

## Inspection and maintenance

```bash
icsm status --json
icsm validate --json
icsm metrics --json
icsm doctor --json
icsm doctor --release-lock --json
icsm audit --json
icsm tbd-list --json
icsm assurance status --json
icsm assurance export --format markdown --out assurance.md
icsm scenario list --json
icsm scenario check --json
icsm measure report --json
icsm commands --json
icsm schema --json
icsm workflow --json
icsm config --json
icsm id new req --count 10 --json
icsm migrate --check --json
icsm migrate --apply --json
icsm gc --json              # preview dead objects; exit 4 when any candidate exists
icsm gc --apply --json      # archive candidates and commit with the Spec change
icsm archive list --json
icsm archive show <object-id> --json
icsm restore <object-id> --dry-run --json
icsm restore <object-id> --json
icsm test list --json
icsm test check --json
icsm test run --stale --json
icsm test run <slot-id> --dry-run --json
icsm view --type capability --format markdown
icsm view --type work --format mermaid
icsm daemon status --json
icsm tui
icsm tui --refresh 0        # freeze the screen: no polling, no daemon subscription
```

Assurance and knowledge maintenance: `icsm assurance challenge <claim> --type undercutting|rebutting`, `icsm assurance resolve <id> --status resolved|mitigated|accepted` (accepted needs `--by <accepted-decision-or-risk>`), `icsm scenario add <title>` with the six parts, and `icsm measure define <title> --unit <unit>`. `assurance export` is read-only; `--out` is its only write. `exchange path <id>` is the exchange trace alias.

### Archive

`icsm gc` previews dead objects (task `withdrawn`/`cancelled`, decision `rejected`/`superseded`, option `rejected`) and exits `4` when any are eligible; `--apply` moves them to `.icsm/archive/<object-id>.yaml` and commits alongside the Spec change. Objects a live object still references, mirrored objects and unresolvable states are reported and stay active. `archive list|show` are read-only discovery; `restore <id>` writes the object back to its original file with the same ID and dead state (`ICSM416` if that ID is active again). Restoring does not revive: follow with `icsm todo reopen <id>` or `icsm decision reconsider <id>`. Archived IDs stay above the ID high-water mark.

### Test slots

Tests execute only through registered slots. `testSlots` in `spec/**/*.yaml` declare `command`, owned `paths`, optional freshness `inputs`, `covers`, `strength`, optional COU fields, `evidence` and `budget.maxRunsPerDay`; `tests.discovery`, `tests.scan`, `tests.budget.maxSlots`, `tests.budget.maxRuns`, `tests.timeoutMs` and `tests.evidenceFile` live in `.icsm/config.yaml`.

- Discovery is content-based, not name-based: `tests.discovery` path globs and `tests.scan` source globs nominate candidates, then tree-sitter parses each TypeScript/JavaScript, Python or Rust file and a file with a test definition is discovered even under a production-looking name. There is no regex or keyword prefilter; only AST structure decides.
- Registration is enforced by `test check` and by the npm pretest guard: an unregistered file is `ICSM420`, a file claimed by two slots is `ICSM421`, a slot that owns no discovered file is `ICSM422`, and exceeding `maxSlots` is `ICSM423`. An unreadable or failed content scan is `ICSM424` (registration is unknown, never "clean"). `test run` refuses to execute while registration has errors; it never runs a partial set.
- The next `icsm`, `icsm --dry-run`, `status` and `next` repeat registration debt as `warning[...]` lines on stderr and `testWarnings` in JSON, including `ICSM423` when the slot count exceeds `tests.budget.maxSlots`. These are warnings on read paths so they cannot be missed; `test check`/`test run` keep them as blocking errors.
- A run is identified by `ICSM_TEST_SLOT`. A direct `npm test`/`vitest`/`pytest`/`cargo test` carries no slot identity and is not recorded; this repository rejects direct Node test commands with the npm pretest and vitest `globalSetup` guards (watch mode and direct `npx vitest` included). Other projects must wire an equivalent runner hook.
- Freshness is a content fingerprint over the slot contract (command, paths, inputs, covers, strength, activity/COU) plus every matched file's bytes. `fresh` skips; `stale`, `never` and `failed` run. `.icsm/test-runs.yaml` is the gitignored run ledger; a malformed ledger is `ICSM419`, never a silent empty state.
- Selection and budgets: one slot ID, `--all`, or the default/`--stale` set; `budget.maxRunsPerDay` caps retries of the same unchanged failing slot (`--force` explicitly overrides), `tests.budget.maxRuns` limits one invocation, then the project evidence budget. Stale slots are never treated as retries. Skipped and deferred plans carry the reason. `--dry-run` exits `4` when a slot would run.
- Each slot owns one Evidence record, updated in place (`pass` → `supports`, `fail` → `refutes`, timeout/signal/spawn error → `inconclusive`). `status`/`next`/reconcile/`doctor` project test debt; a coverage gap whose subject is covered by a slot names `icsm test run <slot-id>` as the next action.
- Discovery defaults cover TypeScript, Python and Rust test layouts; the slot command itself can be any local command.

`tui` is a human surface; its only entry is running `icsm tui` inside the project (it refuses to start outside an ICSM project). Never parse its screen as an API. It refreshes every 1.5s by default, keeps a rolling activity stream (`e`), marks changed rows for 30s and follows the latest event. Reads stay read-only; lifecycle writes run only with `--write`. `d` opens Git diff/history, `i` (or Enter without an inspector) opens the row's semantic detail, so a narrow terminal still explains why work is blocked.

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

These are CLI write commands; they are not exposed through MCP. `gate list --task <id>` shows both `requires` and `acceptance` gates blocking one task, with result-contract gaps and a `relation` field in JSON; `gate list --open` limits the object list to gates whose stored status is still `open`. `gate show <id>` reads one gate with its stored status, evaluated state, gaps, blocked tasks, the tasks that reference it through `requires`/`acceptance` (with their result-contract readiness) and next action. `human-judge` gates are the human decision queue: `open`/`failed` blocks their scoped tasks, they never carry `--condition`, and `icsm tbd-list` lists them with the tasks they block. `gate add` defaults to `human`; use `--kind human-judge` only for a concrete **product** decision a person must make (desired behavior/scope, a real product alternative or trade-off, vision, a product commitment) — never a meta-question about what to do next, which task/blocker first, how to sequence or split, or how to proceed; those are the agent's decisions, and routing them to a person stalls the project.

```bash
icsm gate add "<question>" --kind human-judge --scope <task-ids>
icsm gate list --json
icsm gate list --task <task-id> --json
icsm gate show <gate-id> --json
icsm gate resolve <gate-id> --json
icsm gate waive <gate-id> --reason "time-boxed" --until 2026-12-01
icsm gate fail <gate-id>
icsm gate reopen <gate-id>
icsm gate check --json
icsm decision show <decision-id> --json
icsm decision accept <decision-id> --option <option-id> --rationale "..." --json
icsm decision revise <decision-id> --outcome confirmed|revised --note "..." --challenge "..." --basis <ids> --json
icsm decision reject <decision-id> --rationale "..." --json
icsm decision reconsider <decision-id>
icsm option select <option-id>
```

An `outcome` gate refuses `resolve` until its result contract is complete. `tradeoff`, `scenario` and `option-set` gates are derived from their source records: `gate resolve` performs no write — it exits `0` with `state: ok`, `derivedFrom`, `satisfied: true` and a `reason` when the record already satisfies the gate, and exits `1` with the record's `gaps` otherwise. A stored `status: open` on such a gate is not a stuck gate; the frontier uses the evaluated state, and `gate show` reports `disposition: satisfied` with the reason. `gate list --json` reports the stored `status` plus the evaluated `state` (`ok`/`blocked`/`indeterminate`), and derived gates carry `gaps` naming the missing source fields; a gate with `state: ok` already passes even when its stored status was never flipped. A gate carrying `condition` is evaluated per task and shows `evaluates per task` unless a waiver or failure short-circuits it; a `condition` gate still refuses manual `resolve`, so change the task fields or waive it. A `timer` gate is satisfied by `gate check` at its deadline. `icsm decision accept` only accepts from `proposed`/`reconsider`; a rejected decision needs `icsm decision reconsider` first, and a rejected option cannot be selected. `icsm decision reject <id> --rationale "<why>"` records an explicit rejection from `proposed`/`reconsider`; an accepted decision must be reconsidered first. Accepting a decision or completing a task does not satisfy scoped gates; see `references/lifecycle.md`. `gate list --task <id>` also shows `relation: policy` rows: the automatic reuse/COTS gate for a decision commitment or an open `intent: build` task. Close it with `icsm option add "<product>" --kind cots --related <decision-or-task> --description "..." --catalog "..."` (or `--cost`/`--expected`/`--evidence`), then reconcile. Run `icsm --dry-run --json` then `icsm --json` after maintenance to validate, materialize unblocked work and snapshot `spec/`.

## Safe sequence

```bash
icsm validate --json
icsm --dry-run --json
icsm --json
icsm todo --json
```

## Planning vs writing

- `icsm --dry-run --json` is a read-only preview of the current on-disk state; it does not sync, write, lock or commit. Exit `4` counts newly materialized candidate todos only: a preview whose only pending changes are withdrawals or due timer-gate transitions exits `0` but still reports those changes in `todos.withdrawn`, `timerGates` and `changed`. A real `icsm` syncs first and rebuilds the trigger context, so the applied candidate set can differ from the preview. Treat a difference as a planning boundary, not as lost work; if the gap still exists, a later reconcile regenerates the candidate when the trigger is active again, and a maintainer can materialize it immediately with `method compile <method>`.
- `icsm method planning --json` is the read-only method plan with a trigger context; `icsm next` shows unmaterialized candidates as CONSIDER work, plus `gaps`: requirements without adequate evidence (with required strength, covering evidence, reason and next action), targets without a current Actual, and scenarios that are not ready. When the task frontier is empty but gaps exist, the next action names the debt instead of a no-op.
- `icsm method list|match` list potential matches on the current registry without the trigger context's activation/scope/caps. They are maintenance inspection, not a promise that reconcile will create those tasks.
- `icsm method validate --json` checks the built-in method library's 24774 process completeness and step-node links; it is read-only and does not match or write.
- `icsm method compile <method>` is a maintainer write command: it takes the worktree lock and materializes that method through the same write path, with no `--dry-run`. It applies the project's materialization budget (`maxInstancesPerMethod`/`maxSubjectsPerChain`) and reports `capsHit` plus the deferred subject backlog in `backlog`; deferred subjects stay active for retraction and are picked up by later runs. It shares the reconcile selection (activation, commitment pressure, scope, arbitration and repository policy): a compiled task is not withdrawn by the next reconcile, and a method with no active trigger or suppressed by policy is refused with `ICSM403`. It is not part of the agent loop; use the dry-run/planning surfaces above when you need a preview.
- Generated tasks and policy Gates are expected workload from automatic triggering. **You MUST honestly complete every generated task. "The tool generated an empty/hollow task, so I skipped it" is a forbidden excuse.** Read the task first (`icsm todo show <id>`, its `expects`, `result` and gaps); never dismiss it as vacuous without reading. Do not suppress, withdraw, cancel, drop, archive or delete a generated task, and never edit its status, to make output quiet — quiet is not complete. Work the real artifact or record the missing fact; if it cannot be finished as stated, split it into slices rather than discarding it.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | input, validation/schema or state error |
| 2 | mirror conflict / file changed |
| 3 | internal, lock or write error |
| 4 | reconcile candidates remain deferred, or `test run --dry-run` still has runnable slots |
| 5 | project lock held |
| 64 | usage error (flags and their values) |
| 130 | interrupted |

## Lock and claims

- One writer per worktree; a held lock returns code 5 and `PROJECT_LOCKED`.
- If the same-host owner PID is gone, `--wait-lock` fails with that reason instead of waiting for the stale threshold. Recover with `icsm doctor --release-lock`; it refuses a live owner, a foreign host or an unreadable lock (exit 1). Plain `icsm doctor` only reports.
- Task claims expire; cross-worktree claims are read-only conflicts.
- Without `ICSM_AGENT_ID`, a claim's agent segment is a per-process tag; commands in the same host/worktree/branch treat it as their own and may `submit` directly. Set `ICSM_AGENT_ID` when several sessions share one worktree; explicit ids always conflict.
- A successful write whose Git snapshot fails exits 3 with `stateMutated: true` (stdout empty); the state change stands, only history is missing.
- `ICSM013` means an explicit input glob matched no files. `ICSM303` (or `icsm doctor` → `spec-tracking`) means Git ignores spec files, so they never enter history.
- `sync` + task materialization share a recoverable journal in `.icsm/reconcile-journal.json`.

## TUI refinement

The TUI is functional and read-only, but still under design refinement (layout density, focus cues, help, mouse behavior). Do not treat its visual state as a stable contract.
