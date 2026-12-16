# Task lifecycle and acceptance

Tasks are persisted work objects. `status` is a display value; `lifecycle` and `readiness` are the authority when present.

## No fallback

Unknown, missing or contradictory state is never promoted to success:

- `lifecycle` and `readiness` must be declared together. A partial pair is a validation error and resolves to `indeterminate`, never `ready`.
- A status-only task is the explicit legacy form; its lifecycle/readiness are mapped from the status. A missing or unknown status also resolves to `indeterminate`.
- When `lifecycle`/`readiness` are present, a stale stored `status` is ignored as display data; it is not a second authority.
- Unknown Gate or object kinds evaluate to `indeterminate`, not satisfied.
- `requires` may only reference objects with a state rule (`gate`, `dec`, `ev`, `risk`, `opt`, `task`); referencing a requirement or component is a validation error.
- An inactive or unimplemented result contract is a visible gap, not “no contract”. A missing `resultSubject` is a gap, not `source[0]`.
- A robustness analysis without `direction` is a gap; there is no `higher` default.
- Domain contingency fields (for example `dapp` pathway `fallback`) are explicit transitions, not runtime fallbacks.

## States

| State | Meaning |
|---|---|
| `ready` | dependency, Gate and deferral blockers are satisfied; `acceptance` is completion-only and never removes READY |
| `blocked` | a dependency, Gate, result contract or split child prevents work; it is derived, never declared |
| `indeterminate` | a blocker cannot be evaluated (unknown Gate/condition, invalid state) |
| `submitted` | work is complete enough for acceptance review |
| `done` | accepted; historical |
| `cancelled` / `withdrawn` | terminal; preserved |

Frontier groups: READY, BLOCKED, INDETERMINATE, SUBMITTED; DONE/CANCELLED/WITHDRAWN are counts.

## Allowed actions

| Action | Precondition | Effect |
|---|---|---|
| `start` | effective frontier state ready (stored ready is not enough; dependencies, gates, children and the reuse policy are evaluated first) | claim task, lifecycle active |
| `submit` | ready | → submitted; checks dependencies, gates, acceptance and result contracts |
| `accept` | submitted | → accepted/done; checks dependencies, gates, acceptance and result contracts |
| `done` | ready or submitted | → done; checks dependencies, gates, acceptance and result contracts |
| `reject` | submitted | → active/ready, back to work; requires reason |
| `reopen` | accepted, withdrawn or cancelled | return to open/ready; clears the claim and close reason. This is the explicit revival path, including for work restored from the archive |
| `drop` | non-terminal | cancelled; requires reason |
| `withdraw` | non-terminal | withdrawn |

There is no `block`/`unblock` action. `BLOCKED` is derived from `dependsOn`, `requires`, `acceptance`, the result contract, the reuse policy and split children; a hand-written `manualBlock`/`block` field is rejected by the schema. To make work wait, model the prerequisite (a task with `dependsOn`, a Gate in `requires`, or a split slice), not a manual stop.

Illegal transitions return exit 1; the tool never coerces the task into a convenient state.

`done` does not prove the goal. Gates, accepted decisions, coverage and evidence still decide. A submitted task whose origin disappears is retained for acceptance, and so is an open task whose result contract is already ready; neither is silently withdrawn. A ready task whose result is already ready reports `result ready for acceptance` and `next icsm todo submit <id>`: submit it, do not start the finished work again.

## Archive

Dead work can leave the active Spec explicitly; this is cold storage of current state, not history (Git keeps history).

```bash
icsm gc --json                 # preview candidates; exit 4 when any exist
icsm gc --apply --json         # archive them and commit with the Spec change
icsm archive list --json       # discover archived objects
icsm archive show <object-id> --json
icsm restore <object-id>       # write the object back with its identity and state
```

Only dead statuses are eligible: task `withdrawn`/`cancelled`, decision `rejected`/`superseded`, option `rejected`. An object that a live object still references, a mirrored object, or one whose state cannot be resolved stays in the Spec and is reported with a reason; references inside the same batch are allowed. Archived IDs remain above the project high-water mark, so a new object never reuses one.

`restore` preserves the original ID and the dead state; it does not revive work. After restoring a task, run `icsm todo reopen <id>` (accepted/withdrawn/cancelled → open/ready) or `icsm decision reconsider <id>` as the separate explicit step. A restore whose ID is already active is refused (`ICSM416`); never overwrite or merge by hand.

## Test execution

Test slots (`tst`) have a freshness lifecycle, separate from task lifecycle. All executions go through the registered runner; a direct test command carries no slot identity and is not recorded. This repository's npm pretest and vitest `globalSetup` guards reject direct Node test commands (watch mode included); other projects must wire an equivalent hook.

| Freshness | Meaning | Action |
|---|---|---|
| `fresh` | last result `pass` and the content fingerprint is unchanged | skip unless `--force` |
| `stale` | the command, paths, inputs, covers or file bytes changed since the last run (whether it passed or failed) | `icsm test run <slot-id>` |
| `never` | no run record | run it |
| `failed` | the same fingerprint already failed | run it after fixing the cause, within `maxRunsPerDay` |
| `unknown` | a passing record exists but the read path did not hash files | `icsm test check` before treating it as fresh |

- `icsm test check` enforces registration: each discovered test file belongs to exactly one active/paused slot, each claiming slot owns a discovered file, and the slot count stays within `tests.budget.maxSlots`. Discovery parses source with tree-sitter, so a test in an unconventionally named file or an inline test module is discovered too; there is no regex or keyword prefilter. `ICSM420`–`ICSM424` block `test run`; fix the registration, do not run a partial set.
- Registration debt is not silent: the next `icsm`, `icsm --dry-run`, `status` or `next` prints `warning[ICSM420]`/`warning[ICSM423]` on stderr and exposes `testWarnings` in JSON. The warning does not stop unrelated reconcile work; it repeats until a slot owns the test or the slot count fits the budget.
- `icsm test run --stale` is the normal loop; `icsm test run <slot-id>` targets a covered subject's slot. The run ledger `.icsm/test-runs.yaml` is gitignored; a malformed ledger is `ICSM419`, never an empty history.
- `budget.maxRunsPerDay` caps retries of the same unchanged failing slot (`--force` explicitly overrides it); a stale slot is not a retry and is not capped by it. `tests.budget.maxRuns` limits one invocation, and the project evidence budget applies when test work is materialized. Skipped/deferred plans state the reason; do not bypass them.
- A slot owns one Evidence record updated in place. `pass` supports, `fail` refutes, a timeout/signal/spawn error is inconclusive. Completing a test task does not by itself satisfy a requirement; coverage still follows the evidence rules.

## Gates

A Gate is a first-class object, not a task status. `satisfied` and unexpired `waived` pass; `open`, `failed` and expired waivers block. A `waived` gate must carry a non-empty waiver reason; YAML without one is rejected. A declared `condition` is a necessary per-task predicate on every gate kind, including `outcome`, `tradeoff`, `scenario` and `option-set`; a stored `satisfied` or a complete source record cannot skip it. A task's `requires` and `acceptance` are evaluated against the same gate status and `scope`, and a `requires` entry naming a task is read through that task's `lifecycle`/`readiness`, never its display `status`. `human-judge` gates follow the same status rules but never carry a condition; only a concrete product decision a person must make belongs there (desired behavior/scope, a real product alternative or trade-off, vision, a product commitment) — never a meta-question about what to do next, which task/blocker first, how to sequence or split, or how to proceed — those are the agent's decisions. Only a person may resolve one, and `icsm tbd-list` lists them with the tasks they block.

```bash
icsm gate list --json                      # all gates
icsm gate list --task <task-id> --json     # requires + acceptance + policy blockers, with contract gaps
icsm gate show <gate-id> --json            # one gate: status, evaluation, gaps, blocking/referencing tasks, next action
icsm gate resolve <gate-id> --json
icsm gate waive <gate-id> --reason "<why>" [--until <iso>]
icsm gate fail <gate-id>
icsm gate reopen <gate-id>
icsm gate check                            # due timer gates -> satisfied
```

- `gate show <id>` answers "why is this gate not clear, and what clears it" in one read-only call: the stored `status`, the evaluated `state`, source or result-contract `gaps`, the tasks it blocks, the tasks whose `requires`/`acceptance` reference it (with their result-contract readiness), its files and the concrete next action. A missing id or a non-gate object exits `1`.

- `gate list --json` reports both the stored `status` and the evaluated `state` (`ok`/`blocked`/`indeterminate`); `tradeoff`, `scenario` and `option-set` gates also carry `gaps` naming the missing source fields. A derived gate with `state: ok` already passes even though its status was never flipped. Gates with `condition` depend on the constrained task and show `evaluates per task` in the object list; use `gate list --task <id>` for their per-task state.
- `gate resolve` on an `outcome` gate first evaluates its result contract and refuses with `gaps` until the artifact is complete. `tradeoff`, `scenario` and `option-set` gates are derived from their source records: `gate resolve` writes nothing, exits `0` with `state: ok` when the record already satisfies the gate, and exits `1` with the record's `gaps` otherwise. A gate carrying `condition`, or a `timer`, refuses manual `resolve`; use `gate check` for timers, change the task fields for conditions, or `gate waive` as the explicit override. Human-owned gates (`human`, `human-judge`) record a review decision.
- `icsm todo show <id>` reads tasks only. An `acceptance` entry is usually a Gate or another stable object, so inspect it with `icsm gate list --task <task-id>` or `icsm refs <id>`; a missing stable ID there is a real dangling reference, not a skipped task number.
- A `relation: policy` row is an automatic reuse/COTS gate, not an explicit `requires`/`acceptance` entry. Reconcile creates it when a decision commitment or an open `intent: build` task lacks a complete COTS record. The build task stays BLOCKED and `submit`/`done`/`accept` refuse even if the gate was manually resolved, because the artifact predicate is checked directly. `decision accept` refuses the same gap.
- Close a policy gate by recording the artifact, not by flipping the gate: `icsm option add "<product>" --kind cots --related <decision-or-task> --description "<fit and licensing>" --catalog "<source>"` (or `--cost`, `--expected`, `--evidence`). Then reconcile; the generated survey task is retained for acceptance if its result is already ready, and the policy row reports `result.ready: true`.
- A build task created without the governing decision as a source can be repaired in place: `icsm work update <id> --source <decision-id>` (or record a COTS option related to the task/component). Do not drop and re-create the task.
- When a project declares its own `resultContracts` catalog and reconcile rejects a generated survey with `result contract reuse-survey is not declared in resultContracts`, run `icsm migrate --apply` to append the missing built-in contract, then reconcile again.
- Reconcile may withdraw a generated task whose origin disappeared while its acceptance gate is still open, when its result contract is not ready. The Gate is an independent object: it stays in `gate list` until reviewed, and resolving it records that review without resurrecting the withdrawn task. Withdrawal means the method no longer asks for the work; it does not retract the acceptance contract. If the result contract is already ready, the task is retained (`result_ready_for_acceptance`) and can still be submitted and accepted. Withdrawn and cancelled tasks no longer project their result contract, so `icsm todo show` omits `result` for history.
- Completing a task does **not** satisfy its gates. Resolve a gate only after the review or evidence it names exists, then rerun `icsm todo` to see the frontier change.
- Do not flip a generated gate's `status` in YAML to unblock work; that bypasses contract evaluation and the write lock. Use the commands.

## Decisions

```bash
icsm decision accept <decision-id> --option <option-id> [--rationale "<text>"] --json
icsm decision revise <decision-id> --outcome confirmed|revised --note "<verdict>" --challenge "<strongest counter-case>" --basis <ids> [--reviewed-at <iso>] --json
icsm decision reject <decision-id> --rationale "<why>" --json
icsm decision reconsider <decision-id>
icsm decision check --apply
icsm option select|reject <option-id>
```

`decision reject` records `status: rejected` plus the required rationale; it only accepts from `proposed` or `reconsider`. An accepted decision must first go through `icsm decision reconsider <id>`. A decision that owns an active `commitment` cannot be rejected until that commitment state is recorded in YAML, so rejection never leaves a committed commitment behind a terminal decision. `decision accept` sets `status: accepted`, `chosenOption`, and the option's status to `selected`. It only accepts from `proposed` or `reconsider`: an already accepted or superseded decision refuses. A rejected option cannot be selected. It also refuses when the tradeoff record is incomplete or a high-impact decision lacks robustness coverage. Accepting a decision does not satisfy gates scoped to it; resolve the decision/tradeoff gates separately once their review record exists. Prefer `decision accept` over editing `status`/`chosenOption` by hand. An option set with no recorded `status` is reported as `unknown` and does not count as an open commitment.

A decision is a choice between at least two sufficiently different alternatives or goal interpretations, never a yes/no acceptance or an authorization of one proposal. `decision add` refuses confirmation-shaped questions (Chinese or English), and `decision accept` refuses a record with one candidate or no rationale. Accepted decisions are re-audited every `decisions.reviewIntervalDays` days (default 30); each revision records `reviewedAt`, `outcome`, `note`, `challenge` (the strongest counter-case considered) and `basis`. The generated review task lists current contrary signals (invalid assumptions, refuting evidence, open alternatives or defeaters, drop conditions). The agent must not infer or make the choice alone; when the tradeoff needs human authority, record it as a human decision instead of asking a human to confirm the agent's choice.

After gate or decision maintenance, run `icsm --dry-run --json` and then `icsm --json` to validate, materialize newly unblocked work and commit the Spec change.

## Claims

- A task claim is local/epoch-scoped; expired claims do not block.
- Cross-worktree claims are read as conflicts; all competitors are reported.
- `ICSM_AGENT_ID` is the claimant handle. Without it, each CLI process gets a random tag, so a later `submit` cannot recognize the earlier `start` and reports `TASK_CLAIMED`. Export one stable value per agent/worktree for any multi-command lifecycle; recovery is `icsm todo start <id> --force --reason "<why>"` followed by commands that keep the same `ICSM_AGENT_ID`. The holder shown in the error (`<agent>@<branch|detached>#<worktree>@<host>`) is a diagnostic compound, not an `ICSM_AGENT_ID`: exporting it does not adopt the claim, and `submit`/`done` do not accept `--force`.
- `start/submit/done` acquire or renew a claim.
- `renew` extends only the caller's active claim; it refuses expired or foreign claims and does not change lifecycle.
- `start --force --reason <text>` replaces a live foreign claim under the write lock; JSON reports `tookOverFrom`. It is the only force-supported action and requires a reason.
- `accept/reject/drop/withdraw/reopen` clear claims.

## Hard failures

- `TASK_CLAIMED` / `TASK_CLAIMED_EXTERNAL`: another holder; do not force.
- `PROJECT_LOCKED`: wait or retry after holder exits. If the same-host owner PID is gone, the error says so and `--wait-lock` fails fast; recover with `icsm doctor --release-lock` (refused for a live owner, foreign host or unreadable lock).
- `FILE_CHANGED_DURING_RUN`: re-read and retry; no partial write.
- `cannot done`: blockers/dependencies/gate/acceptance; fix the dependency or contract, do not edit YAML status directly.

## Review loop

1. `icsm_next` or `icsm_todo_list`
2. `icsm_task_get`
3. `icsm_todo_action start`
4. edit Spec/code
5. if the change touches a registered test slot's files or inputs: `icsm test run --stale`
6. `icsm_validate`
7. `icsm_reconcile(apply=false)`, then apply only if asked
8. `icsm_todo_action submit` or `done`
9. read `icsm_audit`/`icsm_coverage` before claiming the goal is satisfied
