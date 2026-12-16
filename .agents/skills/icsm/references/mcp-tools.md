# ICSM MCP tool reference

Server: `node dist/mcp.js` (project-local `.mcp.json`). The session attaches to the project daemon by default (one resident process; each session keeps its own env and MCP server). Writes are disabled unless `ICSM_MCP_ALLOW_WRITE=1` for that session; `ICSM_MCP_TRANSPORT=stdio` or `ICSM_NO_DAEMON=1` selects a per-session process. Each proxied request has a 120s deadline (`ICSM_MCP_REQUEST_TIMEOUT_MS` overrides with a positive integer); an unanswered request returns JSON-RPC error `-32001` instead of hanging.

## Read tools

### `icsm_status`

No arguments. Returns status envelope: files, objects, counts by kind, frontier counts.

```json
{"name":"icsm_status","arguments":{}}
```

Use first to answer "what is the project state?". For a compact status + next task + audit summary, use `icsm_context`.

### `icsm_context`

Optional `shard: "i/n"` restricts the next-task choice and ready count to one deterministic shard. Compact combined read: status, highest-priority READY task, frontier counts and top five audit findings. Prefer this when you need orientation without dumping the full task list.

### `icsm_scheduler`

Optional `shards` integer (default 4); optional `peers: true` adds active claims from committed sibling worktrees/branches. Returns a read-only distribution with a top-level `nextAction` (first shard with ready work): READY/BLOCKED/INDETERMINATE/SUBMITTED counts, active total, ready task IDs, claim lease state (`active`/`expired`), and `takeoverCandidates`, `renewalCandidates` and `renewAction` (active lease expiring within an hour), `nextTask` and `nextAction` per deterministic shard. Use it to balance parallel agents without reading every task.

### `icsm_todo_list`

Optional `peers: true` includes active claims from committed sibling worktrees/branches. Optional `shard: "i/n"` returns one deterministic disjoint slice of open work. It never auto-claims, even when the project enables `deliberation.autoClaim`; claim explicitly with `icsm_todo_action`.

| Argument | Type | Meaning |
|---|---|---|
| `limit` | integer 1..500 | max entries per section |
| `shard` | string `i/n` | deterministic open-work shard |

```json
{"name":"icsm_todo_list","arguments":{"limit":20}}
```

Returns the persisted task projection with READY / BLOCKED / INDETERMINATE / SUBMITTED / DONE counts and reasons.

### `icsm_task_get`

| Argument | Type | Meaning |
|---|---|---|
| `id` | string | task stable ID |

Returns `{state, task, refs}` where state is ready/blocked/indeterminate/submitted/done/cancelled/withdrawn, task carries reasons/blockedBy/nextAction, and required refs include their related YAML. Optional refs carry only a hint.

### `icsm_next`

Optional `shard: "i/n"` restricts the choice to one deterministic shard. Returns the highest-priority READY task, `nextAction` argv (inspect when a live claim exists), resolved `refs`, frontier counts and top `consider` items. It does not claim or start the task; call `icsm_todo_action` with `start` only after confirming the choice.

### `icsm_doc`

Read the YAML design/paste archive.

| Argument | Type | Meaning |
|---|---|---|
| `id` | string? | return one document body |
| `kind` | string? | filter summaries by `design` or `paste` |
| `query` | string? | case-insensitive search over titles and bodies |
| `maxChars` | integer? | body cap for one document (default 20000) |
| `offset` | integer? | body or list start offset |
| `limit` | integer? | max list entries (default 50) |

Without `id`, returns summaries including `source` but not `body`. Read-only.

### `icsm_planning`

No arguments. Returns deferred, cap-deferred, covered and rejected work without creating tasks. Planner identifiers and method names are intentionally omitted; use the work title, source and reason.

### `icsm_validate`

No arguments. Returns structural and schema diagnostics with file, YAML path, object ID, range, and code. Errors do not mutate the project.

### `icsm_audit`

No arguments. Returns evidence-balance findings and metrics: over-evidence, evidence debt (total/open/overdue), one-way decision debt, option-set unsat/due, evidence/claim/decision ratios. Advisory; does not block writes. Use it before adding evidence or accepting a one-way decision.

### `icsm_coverage`

No arguments. Reports requirement/function/component coverage, COU applicability, evidence strength and gaps. It does not declare the goal satisfied.

### `icsm_assurance`

No arguments. Reports claim assurance: evidence coverage, open defeaters and assessment readiness.

### `icsm_test`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum `list`/`check` | `list` (default) shows registered slots with freshness; `check` enforces registration and returns `ICSM420`–`ICSM424` diagnostics, including tests found by the tree-sitter scan outside conventional paths |
| `id` | string? | show one slot with its command, paths, inputs, covers, strength, fingerprint and last run |

Read-only. Use `icsm_test_run` to execute; registration errors block execution.

### `icsm_gate`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum `list`/`show` | `list` (default) shows every gate; `show` needs `id` |
| `id` | string? | gate stable ID; passing `id` alone implies `show` |
| `open` | boolean? | list only gates whose stored status is still open |
| `task` | string? | list the `requires`/`acceptance`/policy gates of one task |

Read-only. `show` reports stored status, evaluated state, result-contract gaps, blocking tasks and next action. Manual gate actions stay CLI-only.

### `icsm_decision`

| Argument | Type | Meaning |
|---|---|---|
| `id` | string | decision stable ID |

Read-only. Reports question, status, chosen option, alternatives, rationale, assumptions, scenarios, drop conditions and commitment. Decision lifecycle actions stay CLI-only.

### `icsm_id_new`

No arguments. Allocates the next project-wide ID such as `{ "id": "icsm-136", "reserved": true }` and records it in `.icsm/id-reservations.yaml`. It does not create the object; write it through `add` or YAML. Other allocators stay above reserved IDs, so parallel sessions cannot receive the same ID.

### `icsm_spec_query`

| Argument | Type | Meaning |
|---|---|---|
| `kind` | string | stable-ID kind (`req`, `cmp`, `dec`, `task`, ...) |
| `id` | string | exact stable ID |
| `text` | string | case-insensitive text over summary JSON |
| `limit` | integer 1..500 | max objects (default 100) |

```json
{"name":"icsm_spec_query","arguments":{"kind":"req","text":"transaction"}}
```

Returns object summaries with `id`, `kind`, `file`, `yamlPath`, `summary`. Use it before editing or choosing work.

### `icsm_binding`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum? | `list` (default), `show`, `progress`, `revision`, `key` |
| `id` | string? | binding ID for `show`; optional for `progress`/`revision` (aggregate when absent) |
| `decision` | string? | `progress`/`revision`: restrict the aggregate to bindings owned by one decision |
| `specId`, `scope`, `formula`, `formulaVersion` | — | deterministic key inputs for `key` |

Without `id` and without `action`, lists bindings. `show` requires an id and returns the decision commitment, owned risks, work and sync state; `progress`/`revision` without an id aggregate every binding (optionally filtered by `decision`); `key` returns the deterministic idempotency key.

### `icsm_design`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum? | `list` (default) or `show` |
| `id` | string? | decision ID for `show` |

`show` returns one decision with its commitment, bindings and risks.

### `icsm_commitment`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum? | `list` (default) or `show` |
| `id` | string? | decision ID for `show` |
| `all` | boolean? | include closed commitments in `show` |

Lists commitment state, review points, evidence and bindings; does not accept or reopen a decision. `show` requires an id; without one it returns `ICSM_COMMITMENT_ID_REQUIRED` instead of falling back to the list.

## Write tools

Gate maintenance (`gate add|resolve|waive|fail|reopen`) and decision lifecycle (`decision accept|reject|reconsider`) are CLI-only commands: `icsm gate ...` / `icsm decision ...`. MCP exposes read-only `icsm_gate` (`list`/`show`) and `icsm_decision` (`show`), plus `icsm_gate_check` for due timer gates. Do not simulate the manual actions by editing gate/decision YAML.

### `icsm_todo_action`

| Argument | Type | Meaning |
|---|---|---|
| `action` | enum | `start`, `renew`, `submit`, `accept`, `done`, `reject`, `reopen`, `drop`, `withdraw` |
| `id` | string | task stable ID |
| `reason` | string? | required for reject/drop in normal CLI flows |
| `commit` | boolean? | Git snapshot after the action |
| `confirm` | boolean? | required for destructive `reject`/`drop` |
| `force` | boolean? | for `start` only: replace an existing claim; requires `reason` and reports `tookOverFrom` |

```json
{"name":"icsm_todo_action","arguments":{"action":"start","id":"icsm-202"}}
```

Requires `ICSM_MCP_ALLOW_WRITE=1`. `reject`/`drop` also require `confirm:true`; missing confirmation returns `ICSM_CONFIRM_REQUIRED`. Refuses submitted tasks, expired locks and external claims unless `start` explicitly uses `force:true` with a reason. Completion (`submit`/`done`) still passes Gates and acceptance evidence.

### `icsm_gate_check`

No arguments. Satisfies open unconditional timer gates whose `dueAt` has passed and reports the waiting deadlines. Requires `ICSM_MCP_ALLOW_WRITE=1`; it never resolves `condition`, `human-judge` or other manual gates.

### `icsm_task_add`

| Argument | Type | Meaning |
|---|---|---|
| `title` | string | task title |
| `description` | string? | current-state description, not a comment |
| `binding` | string? | execution binding (`bnd`) this task belongs to |
| `parent` | string? | parent task ID |
| `source` | string[]? | source objects |
| `dependsOn` | string[]? | direct dependencies |
| `requires` | string[]? | gate/acceptance references |
| `priority` | enum? | high/medium/low |
| `intent` | enum? | explore/decide/verify/reflect/commit/build |
| `status` | enum? | ready/blocked/indeterminate (initial readiness) |
| `notes` | string? | short current-state note |
| `slug` | string? | stable human-readable slug |
| `deferUntil` | string? | ISO timestamp before which the task is not ready |
| `refs` | array? | `{target, required?, hint?}` |

Requires `ICSM_MCP_ALLOW_WRITE=1`. Manual tasks are current YAML objects; there is no comment/append log.

### `icsm_task_depend`

| Argument | Type | Meaning |
|---|---|---|
| `id` | string | task stable ID |
| `dependency` | string | dependency task ID |
| `add` | boolean? | default true; false removes |

Requires `ICSM_MCP_ALLOW_WRITE=1`. This edits the persisted task's `dependsOn`; it does not add a comment.

### `icsm_task_split`

| Argument | Type | Meaning |
|---|---|---|
| `id` | string | parent task stable ID |
| `titles` | string[] 1..20 | child task titles |
| `priority` | enum? | high/medium/low inherited by children |

Requires `ICSM_MCP_ALLOW_WRITE=1`. Children inherit the parent `inputs`; the parent `outputs` gains `child.outputs`. The parent becomes blocked by open children.

### `icsm_reconcile`

| Argument | Type | Meaning |
|---|---|---|
| `apply` | boolean? | default `false` (dry-run); `true` writes tasks/commits |
| `limit` | integer 1..500 | materialization budget |

```json
{"name":"icsm_reconcile","arguments":{"apply":false,"limit":20}}
```

Start with `apply:false`. Apply only after the user asks for writes. Requires `ICSM_MCP_ALLOW_WRITE=1` when `apply:true`.

### `icsm_test_run`

| Argument | Type | Meaning |
|---|---|---|
| `id` | string? | run one slot |
| `all` | boolean? | select every active slot |
| `stale` | boolean? | select stale/never/failed slots (default selection is the same set) |
| `force` | boolean? | rerun fresh slots and explicitly override the per-slot daily budget |
| `dryRun` | boolean? | plan only; exit code 4 when a slot would run |

```json
{"name":"icsm_test_run","arguments":{"stale":true}}
```

Fresh passing slots are skipped unless `force:true`; execution stays inside `budget.maxRunsPerDay` (retries of the same unchanged failing slot) and `tests.budget.maxRuns`. A dry run is read-only; an actual run requires `ICSM_MCP_ALLOW_WRITE=1` and updates one Evidence record per slot plus `.icsm/test-runs.yaml`.

## Resources

| URI | Contents |
|---|---|
| `icsm://workflow` | machine-readable inspect → claim → edit → validate/reconcile → complete steps with CLI and MCP commands |
| `icsm://summary` | current status JSON |
| `icsm://tasks` | task projection JSON |
| `icsm://planning` | deferred/covered/rejected candidates |
| `icsm://results` | neutral result readiness per result-bearing task |
| `icsm://scheduler` | per-shard open work counts and claim state |
| `icsm://reference` | design/paste summaries; use `icsm_doc` for a body |
| `icsm://audit` | evidence-balance findings and metrics |
| `icsm://capabilities` | read/write tool availability, resource list, error envelope |
| `icsm://schema` | machine-readable JSON Schema for Spec YAML objects |

`icsm://workflow` is the fallback when the skill is not loaded: read it first, then follow `references/subagent-loop.md` for the rules behind each step.

## Error contract

```json
{
  "schemaVersion": 1,
  "ok": false,
  "code": "ICSM_MCP_READ_ONLY",
  "message": "write tools are disabled; set ICSM_MCP_ALLOW_WRITE=1 explicitly",
  "exitCode": 3
}
```

Common codes: `ICSM_MCP_READ_ONLY`, `ICSM403` usage, `PROJECT_LOCKED`, `TASK_CLAIMED_EXTERNAL`, `FILE_CHANGED_DURING_RUN`, `ICSM300` write failure. Do not retry blindly; inspect and fix the cause.
