# Task ports and refs

Tasks use **inputs** and **outputs** as hierarchical handles. This replaces ad-hoc blocking with mounted ports, while `dependsOn` remains for simple direct dependencies.

## Handles

A handle is one of:

| Handle | Meaning |
|---|---|
| `task-id` | satisfied when that task is `done` |
| `task-id.inputs` | resolve that task's `inputs` handles |
| `task-id.outputs` | resolve that task's `outputs` handles |

`outputs` may mount child outputs; a consumer mounts the parent outputs. This is the semaphore/interface shape.

```yaml
tasks:
  - id: icsm-197
    inputs: [icsm-218]
    outputs: [icsm-199.outputs, icsm-201.outputs]
  - id: icsm-199
    parent: icsm-197
    inputs: [icsm-197.inputs]   # mount the parent's upstream port
    outputs: [artifact-a1]         # any handle, or empty
  - id: icsm-201
    parent: icsm-197
    inputs: [icsm-197.inputs]
  - id: icsm-214
    inputs: [icsm-197.outputs]  # waits for both child outputs
```

Rules:
- A task is blocked while any `inputs` handle is unresolved.
- A parent with open children is blocked by those children; children do not wait for the parent task itself.
- `outputs` is a port, not a completion claim. Consumers decide what they mount.
- A task can be a composite (parent with children) or a leaf; nesting is recursive.
- `task split` (CLI or `icsm_task_split`) automatically copies the parent's `inputs` to each child and appends `child.outputs` to the parent's `outputs`.
- Multiple methods can emit independent tasks; ports are local handles, so parallel/set-based methods do not share hidden state.
- Cycles are reported as `port cycle`; missing targets as `missing port target`.

## Refs

Canonical field is `refs` (array). A single `ref` object is accepted as an alias; both are merged in order.

```yaml
refs:
  - target: spec/icsm/requirements.yaml
    required: true
  - target: icsm-175
    required: true
  - target: icsm-186
    required: false
    hint: only when changing MCP permissions
```

- Required refs resolve workspace files (YAML or other text) or object slices; they are printed automatically by `icsm todo`; `icsm todo --json`, `icsm_task_get`, `icsm_next` and `icsm_context` return resolved refs with YAML where available. Optional refs carry only a hint.
- Optional refs require a `hint`; they are not printed automatically.
- Refs are not comments and do not add task state. `status`, `description`, `inputs`, `outputs` stay normal YAML fields; there is no append-only comment log.
