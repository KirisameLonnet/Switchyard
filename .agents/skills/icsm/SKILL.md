---
name: icsm
description: Work in an ICSM project (Spec + Tasks) through the icsm CLI or icsm-mcp server. Use for reading project state, choosing ready work, validating YAML, running reconcile, and applying task lifecycle actions without creating a second project authority.
---

# ICSM

ICSM stores the current Spec in YAML and history in Git. Tasks are persisted work objects, not `tasks.md`. Use the same core through CLI or MCP; never write a parallel task list or mutate YAML by hand when a command exists.

## Hard boundary

The ICSM implementation is not an agent surface. **Never read, grep, cat or open `src/`, `dist/`, `scripts/`, `node_modules/`, or the installed package** — `$(npm root -g)/icsm`, `/opt/homebrew/lib/node_modules/icsm`, npx/pnpm stores — to learn CLI or MCP behavior. Compiled JavaScript, tests and source maps are included in the ban. "I only need to check how it works" is not an exception.

Discover behavior only through the public contract:

- `icsm --help`, `icsm <command> --help`, `icsm commands --json`, `icsm workflow --json`, `icsm schema --json`, `icsm config --json`
- when the harness exposes MCP resources: `icsm://workflow`, `icsm://summary`, `icsm://tasks`, `icsm://scheduler`, `icsm://planning`, `icsm://results`, `icsm://audit`, `icsm://reference`, `icsm://schema`, `icsm://capabilities`
- task refs, `icsm doc show <id>`, and the references below
- documented exit codes and `--json` envelopes

MCP resources are optional. When they are unavailable, the CLI commands above carry the same contract; never read the implementation because a resource URI does not resolve.

If the public surface cannot answer a question, that is a documentation gap: report it as a task (`icsm task add` / `icsm_task_add`) naming the command and the missing fact. If the tool itself misbehaves, report it with `icsm report-bug "<symptom>"`; reports are stored locally in `~/.icsm/bugs` (override with `ICSM_BUG_DIR`) and are visible to the ICSM maintainer without polluting the current project spec. Do not reverse-engineer the tool. Reading the implementation is a boundary violation even when the package is on the same machine.

Exception: a task whose purpose is to change the ICSM implementation itself may read the repository's `src/` as code under change. Behavior questions still use the public contract; the exception never covers using implementation files as documentation or reading a globally installed copy.

`ICSM_INTERNAL` is not a public switch; current commands do not read it. Never set it, or any internal environment flag, to change behavior. Use the public command with its documented options.

## Generated work is real work — "the tool made an empty task" is a forbidden excuse

Every task ICSM materializes is a concrete engineering obligation over the Spec. It carries a `question`, `subject`, `scope`, `expects`, and often a `result` contract with `dependsOn`/`requires`. It exists because the current YAML state is open. That makes it work you owe, not decoration the tool emitted for someone else.

**You MUST honestly complete every task ICSM generates. Treating an automatically generated task as hollow, meaningless, vacuous, or "just tool output you can ignore" is forbidden.** It does not matter that you did not author it, that it appeared in bulk, that its title is short, that you cannot see which method produced it, or that the task looks repetitive. The tool never writes an obligation it will also discharge for you: if the task exists, the artifact under it is unfinished, and the unfinished artifact is the work.

The following are violations, not shortcuts, and they are never acceptable reasons to skip a generated task:

- **Skipping, ignoring, deferring indefinitely, burying, or "not getting around to" a generated task while the frontier is open.** An untouched generated task is an unpaid debt, not a clean state.
- **Calling a generated task "empty", "vague", "meaningless" or "framework noise" without first running `icsm todo show <id>` and reading its `expects`, `result` and gaps.** If it still looks vacuous, you have not read it — read again. The excuse that "the tool generated a hollow task" is banned outright.
- **Deleting, withdrawing, cancelling, rejecting, dropping, archiving (`icsm gc`) or otherwise suppressing a generated task, or editing its `status` in YAML, in order to make the frontier quiet.** Quiet is not complete. A frontier you emptied by discarding work is a lie.
- **Marking `done`/`accept` on the title alone while the task's coverage predicate (`references/completion.md`) is still open, or filling a record with placeholder values so a contract falsely reports ready.** That is fabrication, not completion.
- **Replacing the concrete work with a meta-question, or routing a meta-question to a `human-judge` gate.** "What should we do next?", "which blocker/task should we resolve first?", "how should we handle this?", "how should we proceed?", "is this approach okay?", "how should we split or sequence the work?", "where should this live?" are planning, triage, sequencing and process. Deciding them is your job; a person is not your project manager. Registering one as a `human-judge` gate stalls the project and is a violation — the same as handing over any decision you could make yourself.

Complete a generated task honestly: read it, do the actual engineering (edit the YAML facts, record the option/evidence/decision, run the registered tests), satisfy its `expects` and result contract, and only then `submit`/`accept`. If a task truly cannot be finished as stated, `icsm todo split <id>` it into slices with one outcome each — never discard it because it was generated. Work that truly waits on something else gets that something modeled in the Spec (a prerequisite task, Gate or decision) and a `dependsOn`/`requires` edge; there is no manual block to declare. A turn that leaves open generated tasks untouched with no honest progress is a failed turn.

## Model

| Name | Meaning |
| --- | --- |
| **Spec** | Desired state as YAML in `spec/**/*.yaml`; Git stores history. |
| **Plan** | Derived projection of Spec objects, methods and bindings; no plan file and no second authority. |
| **Todo** | Persisted tasks in `spec/tasks.yaml` and their READY/BLOCKED/INDETERMINATE/SUBMITTED frontier. |
| **Work** | Execution aliases over the todo lifecycle: `ready` (list), `claim <id>` (= start), `split <id>` (slice work with one outcome each), `close <id>` (= done), and `update <id>` to repair an existing task's fields/relations (`--source`, `--depends`, `--requires`). |

Bindings are the generic Desired→execution bridge: they link Spec scope to tasks, formulas and result contracts. They are not an issue-tracker imitation and add no second state.

## Start

1. Read `icsm://summary` or run `icsm status --json`; `icsm_context` is the compact combined view.
2. Read `icsm://tasks` or `icsm todo --no-claim --json` for READY / BLOCKED / INDETERMINATE / SUBMITTED work. (A plain `icsm todo` auto-claims when `ICSM_AGENT_ID` is set and `deliberation.autoClaim` is true.)
3. Query the Spec with `icsm_spec_query` or `icsm validate --json` before acting; when unsure about fields or commands, read `icsm://schema` or `icsm commands --json`.
4. Pick READY work that serves the current objective; do not invent tasks or priorities.

## Subagent loop

`references/subagent-loop.md` is the exact delegated-agent loop; read it before claiming work. In short:

1. Inspect: `icsm todo --no-claim --json`, `icsm todo show <id>`, or MCP `icsm_context` / `icsm_next` / `icsm_todo_list`.
2. Claim: export `ICSM_AGENT_ID=<agent>` and run plain `icsm todo`. With `deliberation.autoClaim: true` (seeded by `icsm init`) it atomically claims the highest-scored READY task; a repeat call resumes the same claim, so use `icsm todo --no-claim` when you want a read-only listing. `icsm todo start <id>` selects one task explicitly, or use `icsm_todo_action {action:"start", id}`. Parallel agents use `--shard i/n` / `shard: "i/n"`; `--peers` shows committed sibling claims.
3. Edit `spec/**/*.yaml` surgically, source-preserving. No `docs/design`, `docs/generated`, paste Markdown, `tasks.md`, or YAML task-status edits.
4. Validate and reconcile through the same core: `icsm validate --json`, `icsm --dry-run --json`, then `icsm --json` (MCP `icsm_validate`, `icsm_reconcile`). Reuse/COTS is enforced by ICSM itself: an unclosed decision commitment or an open `intent: build` task without a complete COTS record gets a high-priority survey task and a scoped policy Gate; the build task is BLOCKED and `decision accept` refuses until a `kind: cots` option records a `description` plus `catalog`, `cost`, `expected` or `evidence`. Repo issue templates and CI are optional intake, never the trigger. Component-evaluation steps remain open until the matched option records marketplace or dossier evidence. Generated tasks and policy Gates are expected workload — the visible result of automatic triggering, and this is correct and encouraged. Work them honestly and completely; never suppress, withdraw, delete or skip them to make the frontier quiet, and never dismiss a generated task as "empty" or "hollow" to justify bypassing it (see **Generated work is real work**). When no open task exists but `status`/`next` reports `gaps`, the Spec still owes work: reconcile continues from the unscoped project state, and the gap rows name the requirement, why it is open and the next action. `partial`/`unknown`/mismatched evidence is never coverage. A dry-run previews the current disk state; the real run syncs first and rebuilds the trigger context, so a previewed task may legitimately not materialize. `method list|match` show potential matches, and `method compile <method>` is a maintainer writer with no `--dry-run`; neither is part of the agent loop.
5. Complete with `icsm todo submit|accept|done <id>` or the MCP action. Respect Gates, dependencies, acceptance and result contracts; never mark done on the title alone.
6. Every command is available directly on the CLI; MCP writes still require `ICSM_MCP_ALLOW_WRITE=1`.

Machine-readable steps: `icsm://workflow`.

## Spec and task model

- `spec/**/*.yaml` stores the current desired Spec; Git is history.
- Objects have stable IDs; files are only locations. Never key work by filename.
- Tasks are persisted with stable IDs, `dependsOn`/`gate`, nested `inputs`/`outputs` ports and optional `refs`; there is no `tasks.md`.
- READY / BLOCKED / INDETERMINATE / SUBMITTED describe executability; lifecycle is separate.
- Structural findings are ordinary task sources; do not name or start the underlying analysis method. Read the generated assessment task, resolve the finding, or record an accepted risk. For one task, use `icsm todo show <id>` rather than scanning the whole frontier.
- Large specs use a module-first layout declared under `spec.manifest` in `.icsm/config.yaml`. `validate` warns — never blocks — when a hand-authored file exceeds `spec.hygiene.maxFileLines` (`ICSM-R119`), uses one-line flow style (`ICSM-R120`), or is unassigned/ambiguous in the manifest (`ICSM-R121`/`R122`). Split by module instead of growing a mixed file; `spec/tasks.yaml` stays generated and is exempt from the line limit.
- `done` does not prove the goal; accepted decisions, evidence and Gates decide.
- A build commitment is not free to start from scratch. Reconcile materializes a `reuse` survey when a committed decision or an open `intent: build` task lacks a complete COTS record. Commitment facts are `door: one-way`, `irreversibility: high`, `publishedContract: true`, `dropConditions`, `committedDownstream`, or `commitment.state: committed|reopened`; an ordinary accepted design decision without them is not inferred to be a build commitment. The survey task and its scoped policy Gate are ordinary Spec objects; `gate list --task <id>` shows the policy relation, and the build task stays BLOCKED until one linked option has `kind: cots` plus `description` and at least one of `catalog`, `cost`, `expected` or `evidence`. Record it with `icsm option add "<product>" --kind cots --related <decision-or-task> --description "<fit and licensing>" --catalog "<source>"`; a bare `kind: cots` label does not close the Gate.

## A task is blocked by a dependency, not declared blocked

`BLOCKED` is derived, never declared. The frontier computes it from a task's `dependsOn`, its `requires` gates, its `acceptance` references, its result contract, the reuse/COTS policy, or its split children. There is no manual block command and no `manualBlock`/`block` field; writing one to YAML is a validation error and parks work that no dependency actually holds.

- **Model the prerequisite, do not park the task.** If work genuinely waits on something, make that something a Spec object — a prerequisite task with `dependsOn`, a Gate in `requires`, a decision/risk/assumption with a `gate`, or a split slice — and let the frontier derive the block. The dependency is the reason, so it is visible and removable.
- **Never edit `status`/`readiness` to blocked by hand.** That is the removed manual block; it hides the missing prerequisite and fails schema validation. `start`/`submit`/`done` read the effective frontier, so a hand-written block neither works nor hides.
- **Prefer splitting.** When a task cannot be finished as stated, it is usually several tasks: `icsm todo split <id>` and give each slice one outcome. A task you would block is a task you should have split.
- **Do not route a hard decision into a block.** Record the decision (or a `human-judge` Gate only for a concrete product decision a person alone may make — never a meta-question about how to proceed) and keep the work READY, or finish the evidence that is missing.
- **Watch the block ratio.** `icsm todo`/`status`/`next` report `BLOCK PRESSURE` when at least half of a non-trivial open frontier is BLOCKED or INDETERMINATE. That is a scoping failure in progress: split the named candidates or resolve the dependencies before adding more tasks. A high blocked share is not a plan.

## An empty frontier is not a question for the person

A READY count of zero is a state to work through, never a reason to interrupt the person. "What should we do next?", "which direction should we take?", "which blocker or lane first?", "how should we proceed now that the frontier is empty?", "should I continue?" are meta-questions. Asking one — in chat, as an `ask_user_question`, or as a `human-judge` gate — is a violation, and parking the turn waiting for an answer is a deadlock. The person is not your project manager; "no ready task" never transfers the planning decision to them.

When `icsm todo` shows no READY task:

1. **Work the honest edge first.** Run the delivery gates and the real build/test/verification the repository defines, fix a defect you can see, or close a blocker that is honestly resolvable from the Spec. Then reconcile again — accepted decisions and new evidence materialize fresh work.
2. **Your own policy is your decision, not an external block.** A task blocked because a standing policy says "late-stage", "do it later" or "wait until the plugin tier lands" is blocked by a choice *you* recorded in the Spec — revisit that record and act from it; do not escalate your own planning policy to the person as a question. A real external prerequisite belongs in the Spec as a task, Gate or decision, and its `dependsOn`/`requires` edge says what clears the block.
3. **If nothing honest remains, say so plainly and end the turn.** Report the counts, why each open task is blocked, and the concrete event that would unblock it — then stop. Do not `wait` on the person, do not poll, do not re-ask, and do not invent work. Leave the goal active; the next round re-reads the state and acts.
4. **Only a concrete product decision is a human question.** If, and only if, the honest edge contains a real product choice (desired behavior or scope, a real product alternative or trade-off, a one-way product commitment), record it as a `human-judge` gate with the concrete alternatives and keep working the rest — never as a "what next" question, and never as a reason to stall every lane.

## Task refs

Tasks are current-state objects, not comment threads:

```yaml
- id: icsm-196
  title: ...
  description: ...
  status: ready
  refs:
    - target: spec/icsm/requirements.yaml
      required: true
    - target: icsm-186
      required: false
      hint: only when changing MCP permissions
```

- required ref: ICSM prints the related internal YAML when reading the task.
- optional ref: requires `hint`; never printed automatically.
- no `comments[]`, no append-only log, no local read/approved marks; history is Git.
- a task is one current object, not a long-lived comment thread.

## Bindings and reference closure

A binding (`bnd`) is the generic Desired→execution bridge: `specId`, `scope`, `formula`, `decision`, `work`, `implements`, `dependsOnContracts`, `constrains`, plus `specRevision`/`syncState`. It links a Desired slice to tasks, formulas and result contracts; it is not a second tracker.

- Both sides are YAML facts: `binding.work` lists task IDs, and each task may carry `binding: <bnd>`. Progress unions both directions and counts a task once.
- Live dogfood: `icsm-487` (`icsm:self:reconcile:v1`) points at decision `icsm-50`, implements `icsm-17`, constrains `icsm-201`, and lists ten work tasks; each one declares `binding: icsm-487`. `icsm binding show icsm-487 --json` reports 90% with the tenth task active and 100% after `icsm todo done icsm-489`.
- Reference closure: `icsm refs <id>` prints the object's outgoing reference fields (`work[0]`, `implements[0]`, `decision`, …) and its incoming referrers; `--json` returns the same view. Edges are derived from parsed YAML on each read and never written back.
- After changing `binding.work`, `decision`, `implements`, `constrains` or a linked definition, run `icsm binding sync <id> --check --json` (exit 4 = stale), then `icsm binding sync <id>` to record the canonical `specRevision` and `syncState: aligned`. `validate` warns `ICSM-R116` (stale revision) and `ICSM-R118` (one-sided `work` ↔ `task.binding` link); neither is rewritten implicitly.
- `icsm refs` and `icsm binding sync` are ordinary CLI commands.

Editing rule: template/generated work goes through commands (`icsm add`, `task add`, `task split`, MCP equivalents); broad spec changes edit `spec/**/*.yaml` directly and then validate. Result, issue and interface records remain YAML (`resultContracts`, `issueTemplates`, `interfaces`).

## Detailed references

- Design/paste archive: `icsm_doc` (MCP) or `icsm doc list/show` (maintainers).

Read only what the task needs:

- `references/subagent-loop.md` — the exact inspect → claim → edit → validate/reconcile → complete loop for delegated agents.
- `references/cli.md` — command table, exit codes, lock/claim behavior.
- `references/mcp-tools.md` — MCP tool schemas, resources, error envelope, examples.
- `references/evidence-balance.md` — MEV, evidence debt, admission, coverage and audit.
- `references/completion.md` — exact current-state completion predicates for generated work (concept space, reflection, evidence follow-up, reuse survey, catalog coverage, robustness, epochs, control/failure coverage).
- `references/lifecycle.md` — task states, transitions, claims, hard failures and review loop.
- `references/task-ports.md` — nested inputs/outputs handles and required refs.
- `references/spec-authoring.md` — stable IDs, minimal objects, mirrors, edit loop and common failures.

## Completion fields

Completing a generated task is not the same as satisfying the state coverage behind it. The task's `expects`, `result` and `icsm todo show <id>` gaps name the artifact fields to fill; close the linked object explicitly.

- The generated task carries its subject, scope, expected artifacts and, when it owes one, a result contract. Complete those fields in YAML, then finish the task.
- An `actual` task exists because a Desired item is missing a current Actual, or its observation is partial or expired. Record the real observation with `icsm add act ... --targets <id> --observed-at <iso>`, or record `--status not-observed` when the item is explicitly absent. An `observed` record makes the target `covered`; a `not-observed` record makes it `absent`. Both are observations and both make the task's `actual-observation` contract ready — submit and accept it. An absent target is still not covered: the `realization` method generates a separate `Realize/Implement/Demonstrate` task. Make the item exist and record a fresh `observed` Actual, or revise/remove the Desired item; do not record the same absence again. Do not mark the task done while the target is still `missing`, `partial` or `stale`.
- A refuting or inconclusive evidence item closes only by replacement evidence or a completed reflection record; editing the evidence result does not close it.
- A build commitment without a reuse record stays blocked by its policy gate until a complete COTS option is recorded.
- Coverage facts are YAML state, not task status. `icsm todo done` does not fill them.

Exact predicates are in `references/completion.md`. `icsm --dry-run --json` lists planned steps with an opaque correlation key, title, source and reason.

## Work boundary

Analysis vocabulary is internal. The agent surface is work: read tasks, `icsm_next` and `icsm_planning`; never choose or start an analysis method manually. Do not write method names into tasks.

The tool itself is a black box: never inspect ICSM source, build output or the installed package to settle a behavior question. See **Hard boundary**.

## Human decisions

A `human-judge` gate exists for exactly one thing: a concrete **product** decision that needs the person's authority or vision — what the product should be or do, which of several real product alternatives or trade-offs to take, the desired user-facing behavior or scope, a vision/value call, or approval of a product commitment with a tangible downside. The question must name the concrete product outcome and the real alternatives ("Which checkout behavior do we want: A or B?"), never the work around it.

**The person is not your project manager, and a `human-judge` gate is not your planning tool.** Every question about the work itself is yours to decide: what to do next, which task or blocker to pick first, how to sequence or split the work, how to structure or organize it, how to handle, debug or unblock a problem, whether an approach is acceptable, how to proceed. Derive those from the Spec, the evidence and the frontier and act; asking a person is a failure of the assignment, not a consultation.

- **Allowed `human-judge` question:** a product-visible choice only a person can make — desired behavior or scope, priority between genuine product alternatives, vision and values, acceptance of a product trade-off with a real downside, approval of a one-way product commitment.
- **Forbidden meta-question:** "what should we do next?", "which task/blocker should we resolve first?", "how should we handle this?", "how should I/we proceed?", "is this approach okay?", "what is the plan?", "how should we split or sequence this?", "where should this go?" — planning, triage, sequencing, process and uncertainty are never human questions. Registering any of them as a `human-judge` gate stalls the project and is a violation.
- **An empty frontier, an exhausted backlog, or "no ready work" is never a human question either.** Asking a person which direction to take when `icsm todo` returns nothing READY — or parking the turn with `wait` for their answer — is a deadlock, not a consultation. Work the honest edge or report the plain state; see **An empty frontier is not a question for the person**.
- **Self-check before registering:** if a competent engineer could decide it from the Spec, the evidence, or standard product practice, it is not a `human-judge` gate — decide it and record the decision/option/evidence. If you cannot phrase it as "which concrete product outcome do you want: A or B, and why it matters", it is not a human question.
- Register only a real product decision: `icsm gate add "<question>" --kind human-judge --scope <task-ids>`, add the gate id to the `requires` of every affected task, and continue other work.
- A `human-judge` gate never carries `--condition`; `open`/`failed` blocks its scoped tasks. Do not resolve it yourself — only a person may.
- `icsm tbd-list [--json]` is the read-only pending queue: human-authority decisions and option sets with a real trade-off, with the tasks each blocks and the next action. It is a projection, not a second tracker.
- Review the queue in occasional batches, one pass over the pending product decisions — never one interruption per item, and never a meta-question masquerading as one.
- After the person decides, `icsm gate resolve <id>` (or record the decision/option set) and reconcile.

## State discipline

ICSM refuses fallback semantics: unknown, missing or contradictory state is never success.

- `lifecycle` and `readiness` are written together; a partial pair fails validation and resolves to `indeterminate`. A status-only task is the legacy form.
- Never change a task's state by editing YAML; use the lifecycle commands. Illegal transitions are refused, not coerced.
- `requires` may only reference `gate`/`dec`/`ev`/`risk`/`opt`/`task`; a requirement or component is a validation error.
- `gate show <id>` reads one gate's stored status, evaluated state, gaps, blocked tasks and next action; use it before deciding how to clear a blocker.
- `gate resolve` is refused for `condition`, `timer`, `tradeoff`, `scenario` and `option-set` gates. Change the source data, run `icsm gate check`, or `gate waive` with a reason. An `outcome` gate must pass its result contract first.
- `decision accept` only works from `proposed`/`reconsider`; a rejected decision needs `icsm decision reconsider <id>` first, and a rejected option cannot be selected. `decision reject <id> --rationale "<why>"` is the explicit rejection path from `proposed`/`reconsider`.
- An inactive/unimplemented result contract, a missing `resultSubject`, or a robustness analysis without `direction` is a visible gap. Record the fact; do not invent a default.
- Dead work leaves the active Spec only through `icsm gc --apply` (preview exits 4). `icsm restore <id>` writes it back with the same ID and dead state; revival is separate (`icsm todo reopen <id>` for accepted/withdrawn/cancelled, or `icsm decision reconsider <id>`). Never delete objects by hand and never reuse an archived ID.
- Legacy reads (`status`-only tasks, inline `req.qualityScenario`, `claim.defeaters`) are migration paths, not authoring forms.
- A domain-defined contingency (for example a `dapp` pathway `fallback`) is an explicit transition; a silent runtime default is not allowed.

## Evidence cost

Evidence is not free and not a score. Before adding evidence:
- use `mev = flip*loss - cost`; `mev <= 0` means do not collect;
- require a consumer decision/Gate/Claim;
- reject blanket/matrix/document-only evidence;
- prefer a narrow observation over a full verification chain;
- for one-way decisions, record debt only with `acceptedBy` + `acceptedRisk`;
- `codeSize` may sum modules but must name code locations and a project.

Read `references/evidence-balance.md` for thresholds, debt fields and audit codes.

## Tests

All test execution is registered and budgeted. Run tests only through `icsm test run`; a direct `npm test`, `vitest`, `pytest` or `cargo test` carries no slot identity and is not recorded. This repository's npm pretest and vitest `globalSetup` guards reject direct Node test commands; other projects must wire an equivalent hook or rely on the same discipline.

- `icsm test check --json` verifies every discovered test file belongs to exactly one active/paused slot; registration errors exit 1 and block execution (`ICSM420` unregistered, `ICSM421` duplicate owner, `ICSM422` empty claim, `ICSM423` scale budget). Discovery is content-based: candidate source files are parsed with tree-sitter (TypeScript/JavaScript, Python, Rust) and a file containing a test definition is discovered even when its path or name looks like production code. There is no regex/keyword prefilter; the parser decides.
- Registration debt is reported unprompted on the next `icsm`, `icsm --dry-run`, `status` and `next`: an unmanaged test prints `warning[ICSM420]` on stderr, an over-budget slot count prints `warning[ICSM423]`, and JSON envelopes carry `testWarnings`. These warnings do not block unrelated spec work; `test check` and `test run` remain hard errors.
- `icsm test list --json` shows each slot's freshness: `fresh`/`stale`/`never`/`failed`/`unknown`. Only stale, never and failed slots need execution; a fresh passing slot is skipped unless `--force`.
- `icsm test run --stale --json` is the normal path; `icsm test run <slot-id>` targets one slot. Each run updates one Evidence per slot in place and the local run ledger; repeated executions do not accumulate duplicate evidence.
- Budgets bound execution: `budget.maxRunsPerDay` caps unchanged failing retries (`--force` overrides it; stale inputs are not retries), `tests.budget.maxRuns` caps one invocation, and the project evidence budget applies when test work is materialized. `plans[].skipped` and `plans[].deferred` state the reason; do not bypass them. `--dry-run` exits 4 when a slot would run.
- `icsm test run` is the only writer; `test list`/`test check` are read-only. When work says to run tests, run the registered slot named by its `expects` or covered subjects; do not invent a command. A new test file needs a `tst` slot first.

## Write boundary

- Read tools are always available.
- `icsm_todo_action` and `icsm_reconcile(apply=true)` require `ICSM_MCP_ALLOW_WRITE=1`; destructive `reject`/`drop` also require `confirm:true`.
- Start with `icsm_reconcile(apply=false)` (dry-run), inspect changes, then apply only when the user asked for writes.
- Task lifecycle actions require a stable task ID; never edit task status directly in YAML.
- Completion is not the same as goal satisfaction: `submit`/`accept`/`done` still pass through Gates and acceptance evidence.
- No background reconcile, no automatic commit, no hidden method selection.

## MCP tools

Read-only: `icsm_status`, `icsm_context`, `icsm_scheduler`, `icsm_doc`, `icsm_todo_list`, `icsm_task_get`, `icsm_next`, `icsm_planning`, `icsm_validate`, `icsm_audit`, `icsm_coverage`, `icsm_assurance`, `icsm_spec_query`, `icsm_binding`, `icsm_design`, `icsm_commitment`, `icsm_test` (`list`/`check`).
Local allocation: `icsm_id_new` reserves an ID in the worktree-local ledger; it never creates or edits a Spec object.
Write: `icsm_todo_action`, `icsm_task_add`, `icsm_task_depend`, `icsm_task_split`, `icsm_gate_check`, `icsm_reconcile` with `apply: true`, `icsm_test_run`.
Resources: `icsm://workflow` (machine-readable loop), `icsm://summary`, `icsm://tasks`, `icsm://scheduler`, `icsm://planning`, `icsm://results`, `icsm://reference`, `icsm://audit`, `icsm://schema`, `icsm://capabilities`.

Errors use one envelope: `{schemaVersion, ok:false, code, message, exitCode}`. `ICSM_MCP_READ_ONLY` means write permission was not granted.

## Tool selection

- Orientation: `icsm_context` (status + next + audit summary).
- Choose work: `icsm_next`, then `icsm_task_get`.
- Full frontier: `icsm_todo_list` or `icsm todo --no-claim --json`; both stay read-only. `icsm todo --json` includes the same `nextAction` shape but auto-claims when `ICSM_AGENT_ID` and `deliberation.autoClaim` are set; an active claim changes the suggestion to `icsm todo show <id>`.
- Cross-worktree coordination: `icsm todo --peers` or `icsm_todo_list { peers: true }`; only committed sibling claims are visible.
- Parallel agents: `icsm todo --shard i/n`, `icsm_todo_list { shard: "i/n" }`, or `icsm_scheduler { shards: 4 }` shows per-shard load; `icsm_context { shard: "i/n" }` or `icsm_next { shard: "i/n" }` gives each agent a deterministic, disjoint slice of open work; it is read-only and does not claim tasks.
- What was suppressed/deferred: `icsm_planning`.
- Evidence balance and debt: `icsm_audit`.
- Test registration and freshness: `icsm_test` (`list`/`check`); execution: `icsm_test_run`.
- Coverage/strength: `icsm_coverage`; claim assurance: `icsm_assurance`.
- Stable ID before authoring: `icsm_id_new`; object lookup: `icsm_spec_query`.
- Write: validate, dry-run, then action/reconcile with explicit permission.
- Discovered work: `icsm_task_add`; decomposition: `icsm_task_split`.

## Workflow authority

Current YAML Spec + Tasks and the MCP/CLI core are the workflow authority. Design and paste research inputs live in the `docs/reference.yaml` archive (`icsm doc show <id>`), not in generated Markdown; they are not a second task tracker. Do not follow old Markdown-driven workflows (`tasks.md`, change folders, comment threads) when the current CLI/MCP path is available. After a skill reload, re-read this skill and `icsm://capabilities` before acting.

## Project-local wiring

Do not install this skill or MCP server globally. Use the repository's built `dist/`:

```bash
npm run build
node dist/mcp.js
```

Project `.mcp.json` points at `dist/mcp.js`; it is local to this workspace. Set `ICSM_MCP_ALLOW_WRITE=1` only for an explicit write session. MCP sessions attach to the project daemon by default (one resident process, env isolated per session); set `ICSM_MCP_TRANSPORT=stdio` or `ICSM_NO_DAEMON=1` to run a session in its own process.

## CLI equivalents

```bash
icsm workflow --json
icsm status --json
icsm todo --no-claim --json
icsm tbd-list --json
icsm gate add "<question>" --kind human-judge --scope <task-ids>
icsm validate --json
icsm --dry-run --json
icsm --json
icsm todo start <task-id>
icsm todo submit <task-id>
icsm gc --json
icsm gc --apply --json
icsm archive list --json
icsm restore <object-id> --json
icsm todo reopen <task-id>
icsm test check --json
icsm test list --json
icsm test run --stale --json
icsm test run <slot-id> --json
icsm report-bug "what went wrong"
icsm report-bug list --open --json
```

The TUI is a human view, not an API: `icsm tui` refreshes from the Spec every 1.5s, streams recent activity and change markers, and subscribes to the per-project daemon for instant updates. Do not parse its screen. The daemon is transparent for CLI calls (set `ICSM_NO_DAEMON=1` to bypass); it changes execution location, never Spec authority.
