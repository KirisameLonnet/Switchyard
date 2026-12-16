# Completion predicates

`icsm todo show <id>` prints the gaps for a generated task, and the task's `expects` field names the artifacts its result must contain. This reference states the current-state predicates behind each gap shape so the gap can be closed from YAML. Completion is a current-state fact; task status never satisfies it.

**A generated task must be closed honestly, on its real predicate.** Dismissing it as "an empty task the tool generated" and skipping it, or marking it `done`/`accept` while the predicate below is still open, is forbidden. If a generated task looks vacuous, read `icsm todo show <id>` and the fields named here — the obligation is real and the gap is visible; it is never permission to bypass the work. Filling a record with placeholder values to make a contract report ready is fabrication, not completion. Only satisfying the predicate and then completing the task counts.

Planner identity is internal. `icsm --dry-run --json` lists planned steps with an opaque correlation key, the step title, the object it works on and the reason the step was proposed. Do not read the implementation to learn a predicate; read the task's `expects`, `result`, and `icsm todo show`.

## Actual observation (`actual`)

An `actual` task exists because a Desired item has no current Actual observation, or its observation is partial or expired. Close it by recording the real observation, never by editing the Desired item:

- `icsm actual gaps` names the target, its kind and whether it is `missing`, `partial`, `absent` or `stale`.
- Record it with `icsm add act <slug> --name <title> --targets <target-id> --observed-at <iso> --value <value>` (add `--valid-for-days <n>` when the observation expires, `--produced-by <name>` for provenance). When the item is explicitly absent, record `--status not-observed`; silence is not an observation.
- After an `observed` record, `icsm actual gaps` reports the target `covered`; after a `not-observed` record it reports `absent`. Both are observations and both satisfy the task's `actual-observation` contract: the task shows `result actual-observation · <target> · ready` and `next icsm todo submit <id>`. Submit and accept it; do not mark it done while the target is still `missing`, `partial` or `stale`.
- An `absent` target is not covered. The `realization` method generates a separate `Realize/Implement/Demonstrate` task; do not record the same absence again and do not edit the Desired item to fake coverage. Either make the item exist and record a fresh `observed` Actual, or revise/remove the Desired item so the gap disappears. The absent item stays visible in `icsm actual gaps` and `status` until then.

## Absent desired realization (`realization`)

A `realization` task exists because a previous Actual explicitly recorded the desired item as `not-observed`. This is implementation work, not another observation:

- Read `icsm todo show <id>`: the result contract is `actual-realization`, and it is not satisfied by another `not-observed` record.
- Make the desired item exist in the actual system, then record a fresh `observed` Actual with `icsm add act` as above. The target moves to `covered` and the task's contract becomes ready.
- If the item should not exist, revise or remove the Desired item instead; the gap row disappears and the generated realization task is retracted. Do not mark it done while the target is still `absent`, `missing`, `partial` or `stale`.

## Concept space (`ck`)

A concept space is closed when all of these hold:

- `concepts` and `knowledge` are both non-empty;
- every concept is the `from` of at least one expansion;
- every expansion names an existing source and target in the correct space and uses `K->C`, `C->K`, `C->C` or `K->K` (`C->K` means concept to knowledge);
- at least one `C->K` and one `K->C` expansion exists.

The generated work additionally requires `decision`: `shared.decision` must name the design decision that accepted the concept. `icsm todo show` distinguishes `is not closed` (expansion predicate) from `has no design decision`.

## Reflection (`reflection`)

A reflection task closes only when its `reflection` record has non-empty `observed`, `expected`, `delta`, `hypothesis`, `action` and `target`, and the target changed since generation.

- `target` must be a `dec`, `opt`, `gate` or `pwy`.
- When the task carries `targetBefore` as `<target-id>#<state>`, the target ID must match and the target's canonical state must differ from the captured state. Equality means `has not changed`; there is no partial credit.
- Without `targetBefore`, the task has the gap `reflection targetBefore is not recorded`. There is no status-only fallback.

Canonical state fields (editing a field outside this set does not close the reflection):

| Target | Fields compared |
| --- | --- |
| `dec` | `status`, `chosenOption`, sorted `alternatives`, `rationale`, sorted `dropConditions`, sorted `rejectedAlternatives` (`name`, `option`, `reason`) |
| `opt` | `status`, sorted `criteria`, `decision`, sorted `affects`, sorted `appliesTo`, `expected`, `cost` |
| `gate` | `status`, `waiver`, `condition`, `contract`, sorted `scope` |
| `pwy` | `status`, `selected`, sorted `actions` (`key`, `option`), sorted `evidence` |

An accepted reflection task whose contract is ready discharges its subject: the `reflection` trigger stops firing for that evidence, gate, stalled result or work-as-done deviation, and a refuting or inconclusive evidence item resolves its `evidence-followup` contract (see below). A written but incomplete record, or a withdrawn task, discharges nothing.

Write `reflection.*` on the open reflection task in YAML, then complete it normally (`icsm todo submit`, then `accept` after review). A withdrawn reflection task is terminal: when the trigger still fires, reconcile materializes the next generation (`originKey` gains `~2`, `~3`, …). Do not reopen a withdrawn task and do not fabricate a completed record.

## Evidence follow-up (`evidence-followup`)

`evidence-followup` generates `investigate` and `close` steps for every evidence item whose `result` is `refutes` or `inconclusive`. The planner reason clears, and the evidence's `evidence-followup` result contract reports ready, when either:

- **Replacement evidence:** another evidence item covers one of the original `covers` IDs with `result: supports`, `coverage` absent or `applicable`, a matching COU context and at least the covered object's required strength. When the covered ID is not a registered object, only the result and coverage predicate is decidable.
- **Accepted disposition:** a completed reflection task names the evidence (`resultSubject: <ev-id>`, or `source: [<ev-id>]` as fallback), carries a `reflection-record` contract or `intent: reflect`, and its contract is ready (all fields recorded, target changed). This is the supported way to accept a truthful refutation and its consequences.

Do not edit the original evidence's `result` to clear the trigger. An accepted decision alone, a new task for the same subject, or a status change does not resolve the follow-up. To record the disposition, use the existing reflection task for the evidence if it is open; if it was withdrawn, reconcile regenerates it. The trigger and the result contract read the same predicate, so the pressure clears exactly when the artifact is ready.

The close step's acceptance gate is an `outcome` gate bound to the same `evidence-followup` contract (`scope: [<ev-id>]`). It is ready exactly when the contract is ready; do not resolve it by hand, and `gate resolve` refuses while the contract still has gaps.

## Reuse and COTS survey (`reuse`)

The policy trigger and the result contract share one predicate (`reuseSurveyGaps`):

- **Decision target:** the decision is `proposed`/`reconsider`/`accepted` with a commitment: one-way door, high irreversibility, published contract, drop conditions, committed downstream work, or commitment state `committed`/`reopened`. An ordinary design decision without those facts is not a build commitment; an open `intent: build` task remains the explicit task-level trigger. At least one linked option (alternatives/related/chosen, or reverse `related`) must exist; a decision with only build/strategy options has the gap `no linked option with kind cots`.
- **Task target:** the task is open with `intent: build`, is not itself a generated survey task, and has no complete COTS option linked through its id, source, scope, subject, parent, refs targets, or one level of linked decision alternatives.
- **Complete COTS record:** a linked option with `kind: cots`, non-empty `description`, and at least one of `catalog`, `cost`, `expected` or `stringArray(evidence)`. Several COTS options are enough when one is complete.
- **Closure:** `icsm option add "<product>" --kind cots --related <decision-or-task> --description "..." --catalog "..."` (or `--cost`/`--expected`/`--evidence`), then reconcile. The survey task is retained while ready; the build task's policy row reports `result.ready: true`. A record related to an implementing build task also satisfies that task's decision survey (one hop through `source`/`scope`/`subject`/`parent`/`refs`), and a decision-level record satisfies the task; one survey serves both.
- **Catalog tactics are different:** a chosen option with `kind` `tactic`, `pattern` or `reference-architecture` is architecture reuse, not a build commitment, and does not need the survey.

## Catalog coverage (`tactics`)

- **Uncovered scenario:** an `scn` with `priority.importance: high` that no non-rejected catalog option lists in `appliesTo`. Catalog options are `opt` entries with `kind` equal to `tactic`, `pattern` or `reference-architecture`; an option with `status: rejected` does not cover anything. Add the scenario ID to an existing entry's `appliesTo` or record a new catalog entry.
- **Undeclared catalog entry:** an active catalog option with empty `appliesTo` or empty `constraints`. Declare both.
- **Unlinked catalog entry:** an active catalog option with no `decision` when its status is `selected`, or when its ID is the `chosenOption` of an accepted decision. Add `decision: <dec-id>` or accept the adopting decision.

## Robustness (`robustness`)

- **Drop condition without a signpost:** a `proposed`, `accepted` or `reconsider` decision with non-empty `dropConditions` must be named by at least one signpost's `decisions`. Add the decision ID to `sgn.decisions`; matching condition text alone does not link them.
- **Robustness needed:** the decision has at least two alternatives or at least two scenarios, and at least one of: `door: one-way` (or `irreversibility: high`), two or more active load-bearing assumptions, or two or more scenarios.
- **Ready:** a recorded `robustness` object with non-empty `basis`, non-empty `fragileContexts` and non-empty `adaptationTrigger`, or an `rda` analysis whose solver is ready. An irreversible, high-impact decision with neither blocks `decision accept` and its gate.

## Epoch value analysis (`epoch-value-analysis`)

Two subject kinds share this result contract.

**Decision (`dec`) — per-epoch evidence.** For an accepted decision, the analysis scenarios are `decision.scenarios`; when that list is empty, they are the `scenario` entries named by its options' `affects`/`appliesTo`. Each scenario's `epoch` must be the stable ID of an `epc` object (`scenario.epoch: icsm-717`), not a free-text label. If the scenarios span at least two distinct epochs, every epoch needs at least one supporting evidence item attributed explicitly to it:

- `ev.covers` includes the epoch ID;
- `ev.covers` includes a decision scenario whose `scenario.epoch` is that epoch;
- `ev.scenario` equals one of those scenario IDs. The same field is the COU `scenario` context: an epoch ID there is accepted for backward compatibility, but it is compared against the subject's `context.scenario` and therefore reports a COU mismatch. Prefer `covers` or `optionValues[].evidence` for epoch attribution and keep `scenario` as the scenario ID (or omit it);
- the epoch's `optionValues[].evidence` names the evidence, and the option is a decision alternative or `chosenOption` (when the decision declares alternatives).

The item must have `result: supports`, `coverage` absent or `applicable`, match the decision/scenario COU context, and meet the decision's `strengthRequired` (default `weak`; evidence default `moderate`). Evidence that covers only the decision or the era as a whole is not per-epoch evidence. `refutes`/`inconclusive`, or `partial`/`unknown` coverage, does not close a gap. Gap text: `epoch <id> has no applicable evidence for <decision>`.

**Era (`era`) — per-cell evidence.** Every `era.epochs[]` entry must resolve to an `epc` object, and every `optionValues` cell needs a numeric or ordinal `value` plus an `evidence` reference. The reference must resolve to an `ev` with `result: supports` and `coverage` absent or `applicable`; a dangling reference is `unknown-evidence`, a refuting/inconclusive one is `inapplicable-evidence`, and a missing value or reference is `missing-value`/`missing-evidence`. `optionValues[].note` does not substitute for evidence. The era is complete when at least one epoch and one option exist and no gaps remain.

## Control and failure coverage

A hazard or unsafe control action is covered by adding `mitigates: [<hzd-or-uca-id>]` to a requirement, option or decision. Hazards may scope components or functions; a scoped hazard also needs at least one unsafe control action. A component needs a failure mode with `item` and `severity`; severity I or II also needs `mitigation`. Assurance closes by linking an `argument` through `arg.claim` plus supporting evidence; an open defeater or refuting evidence keeps the claim challenged.

## Feasible configurations (`gma`)

A configuration space is complete when it has at least two dimensions, no unassessed pairs, no uncertain compatibility, no constraint errors, no unsatisfiable configuration, a determined feasibility status (not `unknown`), and `shared.decision` naming the configuration decision.
