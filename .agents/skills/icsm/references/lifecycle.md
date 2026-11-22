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
| `ready` | dependency/gate/acceptance blockers are satisfied |
| `blocked` | a dependency, Gate or manual block prevents work |
| `indeterminate` | a blocker cannot be evaluated (unknown Gate/condition, invalid state) |
| `submitted` | work is complete enough for acceptance review |
| `done` | accepted; historical |
| `cancelled` / `withdrawn` | terminal; preserved |

Frontier groups: READY, BLOCKED, INDETERMINATE, SUBMITTED; DONE/CANCELLED/WITHDRAWN are counts.

## Allowed actions

| Action | Precondition | Effect |
|---|---|---|
| `start` | ready, or already active+ready | claim task, lifecycle active |
| `block` | ready, blocked or indeterminate | set manualBlock + reason |
| `unblock` | blocked | clear manualBlock, return ready |
| `submit` | ready | → submitted; checks blockers |
| `accept` | submitted | → accepted/done |
| `done` | ready or submitted | → done; checks blockers |
| `reject` | submitted | → active/ready, back to work; requires reason |
| `reopen` | accepted | return to open/ready; clears manualBlock, block and claim |
| `drop` | non-terminal | cancelled; requires reason |
| `withdraw` | non-terminal | withdrawn |

Illegal transitions return exit 1; the tool never coerces the task into a convenient state.

`done` does not prove the goal. Gates, accepted decisions, coverage and evidence still decide. A submitted task whose origin disappears is retained for acceptance, and so is an open task whose result contract is already ready; neither is silently withdrawn.

## Gates

A Gate is a first-class object, not a task status. `satisfied` and unexpired `waived` pass; `open`, `failed` and expired waivers block. A task's `requires` and `acceptance` are evaluated against the same gate status and `scope`. `human-judge` gates follow the same status rules but never carry a condition; only a person may resolve one, and `icsm tbd-list` lists them with the tasks they block.

```bash
icsm gate list --json                      # all gates
icsm gate list --task <task-id> --json     # requires + acceptance + policy blockers, with contract gaps
icsm gate resolve <gate-id> --json
icsm gate waive <gate-id> --reason "<why>" [--until <iso>]
icsm gate fail <gate-id>
icsm gate reopen <gate-id>
icsm gate check                            # due timer gates -> satisfied
```

- `gate resolve` on an `outcome` gate first evaluates its result contract and refuses with `gaps` until the artifact is complete. A gate carrying `condition`, a `timer`, `tradeoff`, `scenario` or `option-set` gate is evaluated from its source data and refuses manual `resolve`; use `gate check` for timers, update the source record for the others, or `gate waive` as the explicit override. Human-owned gates (`human`, `human-judge`) record a review decision.
- `icsm todo show <id>` reads tasks only. An `acceptance` entry is usually a Gate or another stable object, so inspect it with `icsm gate list --task <task-id>` or `icsm refs <id>`; a missing stable ID there is a real dangling reference, not a skipped task number.
- A `relation: policy` row is an automatic reuse/COTS gate, not an explicit `requires`/`acceptance` entry. Reconcile creates it when a decision commitment or an open `intent: build` task lacks a complete COTS record. The build task stays BLOCKED and `submit`/`done`/`accept` refuse even if the gate was manually resolved, because the artifact predicate is checked directly. `decision accept` refuses the same gap.
- Close a policy gate by recording the artifact, not by flipping the gate: `icsm option add "<product>" --kind cots --related <decision-or-task> --description "<fit and licensing>" --catalog "<source>"` (or `--cost`, `--expected`, `--evidence`). Then reconcile; the generated survey task is retained for acceptance if its result is already ready, and the policy row reports `result.ready: true`.
- Reconcile may withdraw a generated task whose origin disappeared while its acceptance gate is still open, when its result contract is not ready. The Gate is an independent object: it stays in `gate list` until reviewed, and resolving it records that review without resurrecting the withdrawn task. Withdrawal means the method no longer asks for the work; it does not retract the acceptance contract. If the result contract is already ready, the task is retained (`result_ready_for_acceptance`) and can still be submitted and accepted. Withdrawn and cancelled tasks no longer project their result contract, so `icsm todo show` omits `result` for history.
- Completing a task does **not** satisfy its gates. Resolve a gate only after the review or evidence it names exists, then rerun `icsm todo` to see the frontier change.
- Do not flip a generated gate's `status` in YAML to unblock work; that bypasses contract evaluation and the write lock. Use the commands.

## Decisions

```bash
icsm decision accept <decision-id> --option <option-id> [--rationale "<text>"] --json
icsm decision reconsider <decision-id>
icsm decision check --apply
icsm option select|reject <option-id>
```

`decision accept` sets `status: accepted`, `chosenOption`, and the option's status to `selected`. It only accepts from `proposed` or `reconsider`: an already accepted or superseded decision refuses, and a rejected decision must first go through `icsm decision reconsider <id>`. A rejected option cannot be selected. It also refuses when an ATAM record is incomplete or a high-impact decision lacks robustness coverage. Accepting a decision does not satisfy gates scoped to it; resolve the decision/tradeoff gates separately once their review record exists. Prefer `decision accept` over editing `status`/`chosenOption` by hand. An option set with no recorded `status` is reported as `unknown` and does not count as an open commitment.

After gate or decision maintenance, run `icsm --dry-run --json` and then `icsm --json` to validate, materialize newly unblocked work and commit the Spec change.

## Claims

- A task claim is local/epoch-scoped; expired claims do not block.
- Cross-worktree claims are read as conflicts; all competitors are reported.
- `ICSM_AGENT_ID` is the claimant handle. Without it, each CLI process gets a random tag, so a later `submit` cannot recognize the earlier `start` and reports `TASK_CLAIMED`. Export one stable value per agent/worktree for any multi-command lifecycle; recovery is `icsm todo start <id> --force --reason "<why>"` followed by commands that keep the same `ICSM_AGENT_ID`. The holder shown in the error (`<agent>@<branch|detached>#<worktree>@<host>`) is a diagnostic compound, not an `ICSM_AGENT_ID`: exporting it does not adopt the claim, and `submit`/`done` do not accept `--force`.
- `start/block/unblock/submit/done` acquire or renew a claim.
- `renew` extends only the caller's active claim; it refuses expired or foreign claims and does not change lifecycle.
- `start --force --reason <text>` replaces a live foreign claim under the write lock; JSON reports `tookOverFrom`. It is the only force-supported action and requires a reason.
- `accept/reject/drop/withdraw/reopen` clear claims.

## Hard failures

- `TASK_CLAIMED` / `TASK_CLAIMED_EXTERNAL`: another holder; do not force.
- `PROJECT_LOCKED`: wait or retry after holder exits. If the same-host owner PID is gone, the error says so and `--wait-lock` fails fast; recover with `icsm doctor --release-lock` (refused for a live owner, foreign host or unreadable lock).
- `FILE_CHANGED_DURING_RUN`: re-read and retry; no partial write.
- `cannot done`: blockers/dependencies/manual block; fix them, do not edit YAML status directly.

## Review loop

1. `icsm_next` or `icsm_todo_list`
2. `icsm_task_get`
3. `icsm_todo_action start`
4. edit Spec/code
5. `icsm_validate`
6. `icsm_reconcile(apply=false)`, then apply only if asked
7. `icsm_todo_action submit` or `done`
8. read `icsm_audit`/`icsm_coverage` before claiming the goal is satisfied
