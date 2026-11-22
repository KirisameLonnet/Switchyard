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
- when the harness exposes MCP resources: `icsm://schema`, `icsm://workflow`, `icsm://capabilities`, `icsm://reference`
- task refs, `icsm doc show <id>`, and the references below
- documented exit codes and `--json` envelopes

MCP resources are optional. When they are unavailable, the CLI commands above carry the same contract; never read the implementation because a resource URI does not resolve.

If the public surface cannot answer a question, that is a documentation gap: report it as a task (`icsm task add` / `icsm_task_add`) naming the command and the missing fact. If the tool itself misbehaves, report it with `icsm report-bug "<symptom>"`; reports are stored locally in `~/.icsm/bugs` (override with `ICSM_BUG_DIR`) and are visible to the ICSM maintainer without polluting the current project spec. Do not reverse-engineer the tool. Reading the implementation is a boundary violation even when the package is on the same machine.

Exception: a task whose purpose is to change the ICSM implementation itself may read the repository's `src/` as code under change. Behavior questions still use the public contract; the exception never covers using implementation files as documentation or reading a globally installed copy.

`ICSM_INTERNAL` is not a public switch; current commands do not read it. Never set it, or any internal environment flag, to change behavior. Use the public command with its documented options.

## Model

| Name | Meaning |
| --- | --- |
| **Spec** | Desired state as YAML in `spec/**/*.yaml`; Git stores history. |
| **Plan** | Derived projection of Spec objects, methods and bindings; no plan file and no second authority. |
| **Todo** | Persisted tasks in `spec/tasks.yaml` and their READY/BLOCKED/INDETERMINATE/SUBMITTED frontier. |
| **Work** | Aliases over the todo lifecycle: `start`, `block`, `submit`, `accept`, `done`. |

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
4. Validate and reconcile through the same core: `icsm validate --json`, `icsm --dry-run --json`, then `icsm --json` (MCP `icsm_validate`, `icsm_reconcile`). Reuse/COTS is enforced by ICSM itself: an unclosed decision commitment or an open `intent: build` task without a complete COTS record gets a high-priority survey task and a scoped policy Gate; the build task is BLOCKED and `decision accept` refuses until a `kind: cots` option records a `description` plus `catalog`, `cost`, `expected` or `evidence`. Repo issue templates and CI are optional intake, never the trigger. EPIC `component-evaluation` steps remain open until the matched option records marketplace or dossier evidence. Generated tasks and policy Gates are expected workload — the visible result of automatic triggering, and this is correct and encouraged. Work them; never suppress or delete them to make the frontier quiet. A dry-run previews the current disk state; the real run syncs first and rebuilds the trigger context, so a previewed task may legitimately not materialize. `method list|match` show potential matches, and `method compile <method>` is a maintainer writer with no `--dry-run`; neither is part of the agent loop.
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
- `references/method-completion.md` — exact per-method completion predicates (C-K, reflection, tactics, RDM, STPA, FMEA, assurance, morphology).
- `references/lifecycle.md` — task states, transitions, claims, hard failures and review loop.
- `references/task-ports.md` — nested inputs/outputs handles and required refs.
- `references/spec-authoring.md` — stable IDs, minimal objects, mirrors, edit loop and common failures.

## Method completion fields

Completing a generated task is not the same as satisfying the method's state coverage. Close the linked object explicitly:

- C-K: make every concept expanded, keep at least one `C->K` and one `K->C` expansion, and set `shared.decision` to the accepting decision.
- Reflection: record `observed`, `expected`, `delta`, `hypothesis`, `action` and `target`; the target must actually differ from `targetBefore`.
- Tactics: give every high-importance scenario a catalog entry's `appliesTo`, and every active catalog entry non-empty `appliesTo` and `constraints` plus an adopting `decision`.
- STPA: add `mitigates: [hzd-or-uca-id]` to a requirement, option or decision. Hazards may scope components or functions. A scoped hazard also needs at least one UCA.
- FMEA: record a failure mode with `item`, `severity`, and for severity I/II a `mitigation`; otherwise the FMEA trigger remains.
- Assurance: link an `argument` (`arg.claim`) and supporting evidence; an open defeater or refuting evidence keeps the claim challenged.
- RDM: record `decision.robustness` with `basis`, `fragileContexts`, and `adaptationTrigger`; `dropConditions` also need a signpost naming the decision.

These are coverage facts in YAML, not task status. `icsm todo done` does not fill them. Exact predicates and the reflection state fields are in `references/method-completion.md`; `icsm --dry-run --json` shows planned steps and offending IDs in `methods[]`.

## Work boundary

Analysis vocabulary is internal. The agent surface is work: read tasks, `icsm_next` and `icsm_planning`; never choose or start an analysis method manually. Do not write method names into tasks.

The tool itself is a black box: never inspect ICSM source, build output or the installed package to settle a behavior question. See **Hard boundary**.

## Human decisions

Decide inferable choices yourself. Queue only decisions that need human vision or a necessary trade-off.

- Register: `icsm gate add "<question>" --kind human-judge --scope <task-ids>`, then add the gate id to the `requires` of every affected task and continue other work.
- A `human-judge` gate never carries `--condition`; `open`/`failed` blocks its scoped tasks. Do not resolve it yourself — only a person may.
- `icsm tbd-list [--json]` is the read-only pending queue. It also surfaces decisions with human authority and option sets that have a real trade-off, with the tasks each blocks and the next action. It is a projection, not a second tracker.
- After the person decides, `icsm gate resolve <id>` (or record the decision/option set) and reconcile.

## State discipline

ICSM refuses fallback semantics: unknown, missing or contradictory state is never success.

- `lifecycle` and `readiness` are written together; a partial pair fails validation and resolves to `indeterminate`. A status-only task is the legacy form.
- Never change a task's state by editing YAML; use the lifecycle commands. Illegal transitions are refused, not coerced.
- `requires` may only reference `gate`/`dec`/`ev`/`risk`/`opt`/`task`; a requirement or component is a validation error.
- `gate resolve` is refused for `condition`, `timer`, `tradeoff`, `scenario` and `option-set` gates. Change the source data, run `icsm gate check`, or `gate waive` with a reason. An `outcome` gate must pass its result contract first.
- `decision accept` only works from `proposed`/`reconsider`; a rejected decision needs `icsm decision reconsider <id>` first, and a rejected option cannot be selected.
- An inactive/unimplemented result contract, a missing `resultSubject`, or a robustness analysis without `direction` is a visible gap. Record the fact; do not invent a default.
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

## Write boundary

- Read tools are always available.
- `icsm_todo_action` and `icsm_reconcile(apply=true)` require `ICSM_MCP_ALLOW_WRITE=1`; destructive `reject`/`drop` also require `confirm:true`.
- Start with `icsm_reconcile(apply=false)` (dry-run), inspect changes, then apply only when the user asked for writes.
- Task lifecycle actions require a stable task ID; never edit task status directly in YAML.
- Completion is not the same as goal satisfaction: `submit`/`accept`/`done` still pass through Gates and acceptance evidence.
- No background reconcile, no automatic commit, no hidden method selection.

## MCP tools

Read-only: `icsm_status`, `icsm_context`, `icsm_todo_list`, `icsm_task_get`, `icsm_next`, `icsm_planning`, `icsm_validate`, `icsm_audit`, `icsm_coverage`, `icsm_assurance`, `icsm_id_new`, `icsm_spec_query`.
Write: `icsm_todo_action`, `icsm_task_add`, `icsm_task_depend`, `icsm_task_split`, `icsm_reconcile` with `apply: true`.
Resources: `icsm://workflow` (machine-readable loop), `icsm://summary`, `icsm://tasks`, `icsm://planning`, `icsm://scheduler`, `icsm://reference`, `icsm://audit`, `icsm://capabilities`.

Errors use one envelope: `{schemaVersion, ok:false, code, message, exitCode}`. `ICSM_MCP_READ_ONLY` means write permission was not granted.

## Tool selection

- Orientation: `icsm_context` (status + next + audit summary).
- Choose work: `icsm_next`, then `icsm_task_get`.
- Full frontier: `icsm_todo_list` or `icsm todo --no-claim --json`; both stay read-only. `icsm todo --json` includes the same `nextAction` shape but auto-claims when `ICSM_AGENT_ID` and `deliberation.autoClaim` are set; an active claim changes the suggestion to `icsm todo show <id>`.
- Cross-worktree coordination: `icsm todo --peers` or `icsm_todo_list { peers: true }`; only committed sibling claims are visible.
- Parallel agents: `icsm todo --shard i/n`, `icsm_todo_list { shard: "i/n" }`, or `icsm_scheduler { shards: 4 }` shows per-shard load; `icsm_context { shard: "i/n" }` or `icsm_next { shard: "i/n" }` gives each agent a deterministic, disjoint slice of open work; it is read-only and does not claim tasks.
- What was suppressed/deferred: `icsm_planning`.
- Evidence balance and debt: `icsm_audit`.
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

Project `.mcp.json` points at `dist/mcp.js`; it is local to this workspace. Set `ICSM_MCP_ALLOW_WRITE=1` only for an explicit write session.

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
icsm report-bug "what went wrong"
icsm report-bug list --open --json
```

The TUI is a human view, not an API: `icsm tui` refreshes from the Spec every 1.5s, streams recent activity and change markers, and subscribes to the per-project daemon for instant updates. Do not parse its screen. The daemon is transparent for CLI calls (set `ICSM_NO_DAEMON=1` to bypass); it changes execution location, never Spec authority.
