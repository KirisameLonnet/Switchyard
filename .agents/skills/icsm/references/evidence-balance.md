# Evidence cost and balance

ICSM treats evidence as a cost-bearing decision input, not a score. The full model is the `docs/reference.yaml` record `ref-design-0007-increment-evidence-balance` (`icsm doc show ref-design-0007-increment-evidence-balance`).

## Marginal evidence value (MEV)

Evidence is worth requesting only when it can change a decision. Ordinal inputs:

| Input | Values | Meaning |
|---|---|---|
| `flipLikelihood` | 0,1,2,3 | 0 / 0.25 / 0.5 / 1 chance any plausible result changes the choice |
| `lossTier` | 1,3,10 | local fix / cross-batch rework / external contract or safety loss |
| `costTier` | 1,3,10 | existing tool / experiment / external environment or long cycle |

```text
mev = flip * loss - cost
```

Rules:
- `mev <= 0` → reject the evidence work; it is negative value.
- If no plausible result changes the choice, `flip = 0`.
- **Accountability exception**: external obligation (contract, regulation, Gate acceptance) may justify evidence even when MEV ≤ 0, but only when bound to that obligation; do not expand scope.
- Evidence types that are mere documents, matrices, `all-of` coverage or blanket claims are rejected before materialization.

## Admission

`admit()` returns keep / narrow / downgrade / reject.

Reject reasons: `no-consumer`, `cannot-change-decision`, `blanket-coverage`, `artifact-only`, `duplicate`, `already-decided`, `mev<=0`.
Narrow: missing COU axes only; the task records `narrowedTo`.
Downgrade: evidence budget exhausted; task goes to planning as `suppressed (evidence-budget)`.
Budget: evidence share is capped at 35% of the materialization limit; suppressed evidence does not block downstream work (no deadlock).

## Test execution budget

Registered test slots are the only test executor (`icsm test run`), and their product is evidence, so test work enters the same admission and materialization budget as any other verification. Three bounds apply before a command runs:

1. **Freshness** — a slot whose content fingerprint is unchanged since its last `pass` is skipped unless `--force` is explicit; a changed command, path, input, coverage declaration or file byte makes it `stale`.
2. **Per-slot daily budget** — `budget.maxRunsPerDay` caps retries of the same unchanged failing slot; `--force` is the explicit override, not the default path. A `stale` slot means the input or its fix changed, so it is not a retry and is not capped by the daily budget.
3. **Per-invocation budget** — `tests.budget.maxRuns` bounds one `test run`; excess selected slots are reported as `deferred`, not silently dropped. At reconcile time, the `test-slots` method is materialized through `admit()`: when the evidence budget is exhausted the task is deferred to planning as `suppressed (evidence-budget)`, so tests cannot bypass the 35% share.

Each slot updates one Evidence record in place, so repeated runs do not inflate the evidence pile. A run whose result is `refutes` or `inconclusive` is debt and follow-up work: rerunning the same unchanged command is not new evidence. Registration errors (`ICSM420`–`ICSM424`) block execution entirely; fixing the slot, not forcing a partial run, is the repair. Discovery parses candidates with tree-sitter, so inline or unconventionally named tests still need an owner; the next `icsm`/`status`/`next` repeats that debt as a stderr warning, but only `test check`/`test run` treat it as blocking.

## Evidence debt

Debt is a fact on a Decision: a commitment lacks applicable evidence and was not explicitly accepted as risk. Required fields:

```yaml
debt:
  - premise: "channel count <= 5"
    missing: ev
    project: "."                    # bound workspace/project
    codeLocations: ["src/session.ts:42-88"]
    codeSize: {files: 1, lines: 47} # or modules: [session, auth]
    dueAt: "before second provider"
    acceptedBy: null
    acceptedRisk: icsm-91
    openedAt: "2026-11-05"
```

Rules:
- `codeSize` accepts direct `lines`/`files` or `modules[]` to sum submodules.
- Open debt does not create tasks; it raises necessity and escalates at `dueAt`.
- Overdue debt appears in the frontier as `evidence debt overdue`.
- Accepted one-way decisions (`door: one-way` or `irreversibility: high`) must not carry open debt.
- Audit codes: `AUDIT_EVIDENCE_DEBT_OVERDUE`, `AUDIT_ONE_WAY_DECISION_DEBT`.
- Debt can be paid (evidence), transferred (accepted risk + `acceptedBy`), or removed by withdrawing the commitment.

## Method coverage audit

Task completion is not state coverage. These advisory findings point at the object that still needs a field, not at a task to re-run:

| Code | Required object change |
|---|---|
| `AUDIT_HAZARD_UNCONSTRAINED` | add `mitigates: [hzd]` to a `req`, `opt` or `dec`, or record an accepted risk |
| `AUDIT_DECISION_WITHOUT_ROBUSTNESS` | add `decision.robustness` (`basis`, `fragileContexts`, `adaptationTrigger`) |
| `AUDIT_CLAIM_WITHOUT_ARGUMENT` | add an `arg` whose `claim` is the claim ID, or an accepted defeater |
| `AUDIT_FAILURE_MODE_UNRATED` | add `severity` to the failure mode |
| `AUDIT_FAILURE_MODE_UNMITIGATED` | add `mitigation` for severity I/II |

Audit reports these without blocking writes. Use `icsm audit --json` and fix the named object.

## Coverage and strength

Evidence supports a subject only when:
- `result: supports`;
- `coverage` is applicable/covered, not partial/unknown/not-applicable;
- `covers` includes the subject;
- `configuration`/`scenario`/`version` COU matches;
- `strength` meets the subject's `strengthRequired`.

Strength order: `weak < moderate < strong`. Defaults: evidence `moderate`, requirement `weak`. A gap in a covered requirement produces one `Close coverage gap` task, not a full verification chain.

## Audit and metrics

Use `icsm_audit` or:

```bash
icsm audit --json
icsm metrics --json
```

Metrics include evidence, claims, decisions, tasks, evidence debt total/open/overdue, one-way vs reversible decisions, option sets and unsat/due counts. Findings are advisory and do not block writes.

## Worked example

A requirement has two weak tests and no consumer decision:
- `mev = 0 * loss - cost <= 0` → reject more tests as over-evidence.
- If a decision depends on it and `flip = 2, loss = 10, cost = 3` → `mev = 2`; request a narrow observation, not a matrix.
- If the decision is one-way, record debt only with `acceptedBy` plus `acceptedRisk`; the audit reports open one-way debt, and the acceptance policy must resolve it before relying on the decision.
