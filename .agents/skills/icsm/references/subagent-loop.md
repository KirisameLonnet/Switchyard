# Subagent loop

The exact loop for a delegated agent. One task at a time; CLI and MCP are the same core, so pick one surface and stay consistent. Machine-readable copy: `icsm workflow --json`, also exposed as `icsm://workflow` where MCP resources are available.

## Hard boundary

The ICSM implementation is off-limits. Never read `src/`, `dist/`, `scripts/`, `node_modules/`, or the installed package (`$(npm root -g)/icsm`, `/opt/homebrew/lib/node_modules/icsm`) to infer behavior — including compiled JavaScript, tests and source maps. Use `icsm commands --json`, `icsm <command> --help`, `icsm://schema` and these references. A missing answer is a documentation gap to report as a task, not a reason to open the source. A defect in the tool itself goes to `icsm report-bug "<symptom>"` (local inbox under `~/.icsm/bugs`), which the maintainer can read without touching this project.

## Model

- **Spec** — desired state: YAML in `spec/**/*.yaml`; Git stores history.
- **Plan** — derived from Spec objects, methods and bindings; no plan file and no second authority.
- **Todo** — persisted tasks in `spec/tasks.yaml` and their READY/BLOCKED/INDETERMINATE/SUBMITTED frontier.
- **Work** — aliases over the todo lifecycle; bindings remain the generic Desired→execution bridge, not a second tracker.

All commands (`status`, `validate`, `add`, `id new`, `doc`, `gate`, `audit`, `tbd-list`, `dashboard`, `tui`) are available directly on the CLI. MCP writes require `ICSM_MCP_ALLOW_WRITE=1`.

Human decisions: a `human-judge` gate is only for a concrete **product** decision that needs a person's authority or vision — desired product behavior/scope, a choice between real product alternatives or trade-offs, vision/values, or approval of a product commitment. Everything about the work itself is yours: what to do next, which task/blocker first, how to sequence, split, organize, debug or proceed. Those are never human questions; routing one to a `human-judge` gate stalls the project and is a violation. If a competent engineer could decide it from the Spec and evidence, decide it. To queue a genuine product decision: `icsm gate add "<question>" --kind human-judge --scope <task-ids>`, add the gate id to the affected tasks' `requires`, and continue other work. Do not resolve a `human-judge` gate yourself; `icsm tbd-list --json` is the read-only pending queue.

## 1. Inspect

```bash
icsm todo --no-claim --json   # force a read-only frontier listing
icsm todo show <id>
icsm todo --peers             # claims from committed sibling worktrees
icsm todo --shard 2/4         # deterministic slice for parallel agents
```

Without `--no-claim`, a plain `icsm todo` writes when the project sets `deliberation.autoClaim: true` and the process has `ICSM_AGENT_ID` (see Claim). Add the flag to any inspection call that must not claim.

MCP equivalents: `icsm_context` (status + next + audit summary), `icsm_next`, `icsm_todo_list { peers?, shard? }`, `icsm_task_get { id }`, `icsm_scheduler { shards?, peers? }`.

- Choose an existing READY task that serves the objective. Do not invent tasks, priorities, or a `tasks.md`.
- `icsm_next` only recommends; it does not claim. An active claim changes the suggestion to `icsm todo show <id>`.
- For one task, read `icsm todo show <id>` instead of scanning the whole frontier.
- BLOCKED / INDETERMINATE work is not yours to "fix" by editing status; inspect `blockedBy` and `nextAction`. When the blocker is a Gate, `icsm gate show <gate-id> --json` names its evaluated state, the exact source or result-contract gaps, the tasks it blocks or that accept through it, and the action that clears it.
- When no READY task exists, do not ask the person "what next?" or "which direction?" and do not `wait` on them. Work the honest edge (delivery gates, real build/test/verification, an honestly resolvable blocker), reconcile again, and if nothing honest remains, report the counts and the concrete unblock event, then end the turn. A block caused by your own late-stage policy is yours to revisit from the Spec, not a human question.

## 2. Claim

```bash
export ICSM_AGENT_ID=agent-a       # stable per agent/worktree; reuse it after a restart
icsm todo                          # auto-claim top scored READY when deliberation.autoClaim is true
icsm todo --claim                  # explicit claim of the next unclaimed READY task
icsm todo start <id>               # explicit task choice
```

With `deliberation.autoClaim: true` (seeded by `icsm init`), an `ICSM_AGENT_ID` plain `icsm todo` atomically claims the highest-scored READY task and prints the task plus its next action. A second plain `icsm todo` resumes that same claim instead of taking another. Without an agent id, or with `--no-claim`, it stays a read-only listing. MCP `icsm_todo_list`/`icsm_context` also stay read-only; use `icsm_todo_action { action: "start", id: "<id>" }` to write.

- Parallel agents: `--shard i/n` / `shard: "i/n"` on `todo`, `icsm_context`, `icsm_next`, `icsm_todo_list`, or use `icsm_scheduler` for per-shard load. Shards are deterministic and disjoint; they do not claim work.
- `--peers` / `peers: true` shows only committed sibling claims. Treat a live foreign claim as a conflict and pick another task.
- `TASK_CLAIMED_EXTERNAL` or `PROJECT_LOCKED` means stop, not retry blindly. `start --force --reason <text>` is the only intentional takeover and reports `tookOverFrom`.
- Keep the claim while working; `renew` extends your own active claim only.

## 3. Edit the Spec

- Edit `spec/**/*.yaml` surgically, source-preserving: keep comments, ordering, and the surrounding file. Never rewrite a file to change one field.
- Generate IDs with `icsm id new [kind] --json` before authoring a new object; the ID is reserved in the worktree-local ledger, so a parallel session cannot receive it. Use `icsm add <kind> ...` when it covers the object; `icsm rename <old> <new>` rewrites references, `formerIds` and the subject segment of generated origin keys, so compiled work keeps its identity.
- Do not create `docs/design`, `docs/generated`, or `docs/references/paste-1.md`; design/paste material belongs in `docs/reference.yaml` and is read with `icsm_doc` / `icsm doc show <id>`.
- Never edit task `status` in YAML, add a `comments[]` log, or write a parallel tracker. Git is history; the task is one current object.
- Task refs: `required` pulls the related YAML into reads; optional refs need a `hint`. Read only what the task needs via `icsm_task_get` / `icsm todo show`.
- Known the task's binding? Keep both sides: list it in `binding.work` and set `binding: <bnd>` on the task. Live example: binding `icsm-487` (`icsm:self:reconcile:v1`, decision `icsm-50`, implements `icsm-17`, constrains `icsm-201`) has ten work tasks, each with `binding: icsm-487`; progress unions both directions and reaches 100% when the last one is done.
- Before deleting or renaming a link, verify reference closure: `icsm refs <id>` shows outgoing fields and incoming referrers (derived from YAML, nothing written back); `--json` is the machine view.
- Editing rule: template/generated work through commands (`icsm add`, `task add`, `task split`); broad spec changes edit `spec/**/*.yaml` directly then validate. Result, issue and interface records stay YAML (`resultContracts`, `issueTemplates`, `interfaces`).

## 4. Validate, then reconcile

If the change touches code or tests, first run the registered test slots: `icsm test run --stale --json` (or `icsm test run <slot-id>`). Fresh passing slots are skipped; stale/never/failed slots run inside the per-slot and per-invocation budgets. Never execute `npm test`, `vitest`, `pytest` or `cargo test` directly: those paths carry no slot identity and the pretest guard rejects them. A new test file needs a `tst` slot before it can run; `icsm test check --json` reports registration errors, and discovery is AST-based, so a test embedded in a production-looking file is caught too. The next `icsm`/`status`/`next` repeats any registration or over-budget debt as a `warning[...]`; clear it before assuming the test surface is managed. MCP: `icsm_test_run { stale: true }` (write permission) or `{ dryRun: true }`.

```bash
icsm validate --json
icsm --dry-run --json
icsm --json                  # only when writes are intended
```

MCP: `icsm_validate`, `icsm_reconcile { apply: false }`, then `icsm_reconcile { apply: true }` only when the session is allowed to write.

- Exit 2 is a mirror conflict or a file changed mid-run: re-read, reconcile both sides, retry. Exit 4 means candidates remain deferred; inspect `icsm_planning`. Exit 5 is a held project lock.
- After `binding.work` or a linked definition changes, run `icsm binding sync <id> --check --json` (exit 4 = stale) and then `icsm binding sync <id>` to record `specRevision` and `syncState: aligned`. `validate` warns `ICSM-R116` for a stale revision and `ICSM-R118` for a one-sided `work` ↔ `task.binding` link; fix the YAML instead of suppressing the warning.
- Do not retry `FILE_CHANGED_DURING_RUN`; no partial write happened.
- Reuse/COTS is enforced by ICSM, not by a repository issue template: reconcile generates the survey task and scoped policy Gate. If a build task or accepted decision is blocked this way, record the candidate with `icsm option add "<product>" --kind cots --related <decision-or-task> --description "<fit and licensing>" --catalog "<source>"` (or `--cost`/`--expected`/`--evidence`), then reconcile. Git host labels, CI, `gh` and editor LSP remain optional intake; link an external issue through a task ref; do not mirror task state into it or build a custom sync service.
- Generated tasks and policy Gates are expected workload, not noise or a failure. **You MUST honestly complete every task ICSM generates. "The tool generated a hollow/empty/vacuous task, so I skipped it" is a forbidden excuse and never a valid reason to bypass or omit generated work.** Read the task (`icsm todo show <id>`, its `expects`, `result` and gaps) before judging it at all. Do not delete, withdraw, cancel, drop, archive, suppress, or edit the status of a generated task to keep the frontier quiet — quiet is not complete. Do not mark it done on the title alone or fabricate placeholder records. Work the real artifact or record the missing fact; if a task truly cannot be finished as stated, split it (`icsm todo split <id>`) into slices with one outcome each, never discard it because it was generated. A dry-run reflects the current disk state, while the real run syncs first and recomputes the trigger context, so the applied set may differ from the preview. `method list|match` are potential matches, and `method compile <method>` is a maintainer writer with no `--dry-run`; neither is part of this loop.
- Automation must call the same `icsm`/MCP surface; there is no second authority.

## 5. Complete

```bash
icsm todo submit <id>
icsm todo accept <id>
# or, when the task is directly acceptable:
icsm todo done <id>
```

MCP: `icsm_todo_action { action: "submit" | "accept" | "done", id: "<id>" }`.

- `submit` moves ready → submitted; `accept` accepts submitted work; `done` completes ready/submitted work. All still evaluate `dependsOn`, `requires` Gates, and `acceptance` evidence.
- Never mark done on the title alone. Confirm the behavior exists end to end and that the task's result contract is met. Coverage facts (mitigates links, failure-mode mitigations, argument and evidence support, robustness records) are YAML facts, not status. COTS research tasks (`component-evaluation`) stay open until the option lists marketplace/dossier `evidence`; `submit`/`done` refuse otherwise. A survey task from the automatic `reuse` policy closes only when a linked `kind: cots` option has a `description` plus `catalog`/`cost`/`expected`/`evidence`; the build task remains BLOCKED until then.
- If a Gate or dependency blocks completion, fix the cause or model the missing prerequisite as a Spec object (a task with `dependsOn`, a Gate in `requires`, or a split slice); there is no manual block to record. Do not bypass it.
- `reject`, `drop`, `withdraw`, `reopen`, and `renew` keep their documented lifecycle semantics; destructive actions need a reason (`confirm: true` on MCP).
- Finish by re-reading the task if needed and report the exact commands run and any remaining blocker.

## Copy-paste sequence

```bash
icsm todo --no-claim --json
icsm todo start icsm-409
# edit spec/**/*.yaml with surgical edits
icsm refs icsm-409
icsm test run --stale --json
icsm validate --json
# only when a binding or its linked definitions changed (icsm-487 dogfood example)
icsm binding sync <bnd> --check --json
icsm binding sync <bnd>
icsm --dry-run --json
icsm --json
icsm todo submit icsm-409
icsm todo accept icsm-409
```
