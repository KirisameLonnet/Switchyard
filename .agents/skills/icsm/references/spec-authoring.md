# Authoring the Spec

The Spec is current YAML; Git is history. Do not create a second source of truth or a `tasks.md`.

## Identity

- Stable ID format: `icsm-<growth>`, where growth is a project-wide monotonic counter (`icsm-92`, `icsm-93`). No semantic slug, content hash, or SHA.
- Never invent an ID if a CLI can generate it:
  - `icsm id new [kind] --json`
  - `icsm id new [kind] --count 10 --json` — allocate a batch (`ids` array) when writing several objects. The ID is reserved in the worktree-local `.icsm/id-reservations.yaml` under the write lock, and every allocator (`add`, `task add`, `gate add`, …) stays above reserved IDs, so a concurrent session cannot receive the same range.
  - `icsm add <kind> --name "<name>" --description "..."`
- A reservation is not an object: the Spec stays the only authority for identities that exist. The ledger entry drops automatically once the ID appears in the Spec or archive.
- IDs do not change on rename/move/content edits. `rename` maintains `formerIds`.
- A task is created through `task add`/`task split`, not by appending comments.

## Minimal objects

```yaml
requirements:
  - id: icsm-70
    title: Session expiry
    statement: When a session is idle, the system shall invalidate it.
    priority: high

components:
  - id: icsm-7
    name: Session store
    layer: LA
    nature: behavior
    responsibilities: [Store sessions]
    ports: [{name: read, direction: in}]

functions:
  - id: icsm-123
    name: Expire session
    layer: LA
    allocatedTo: [icsm-7]

interfaces:
  - id: icsm-160
    description: Session read contract
    methods: [{name: read, input: {id: string}, output: {session: Session}}]

evidence:
  - id: icsm-118
    title: Session expiry test
    kind: test
    result: supports
    covers: [icsm-70]
    coverage: applicable
    strength: moderate

capabilities:
  - id: icsm-120
    name: Session lifecycle
    realizedBy: [icsm-7, icsm-123]

functionalChains:
  - id: icsm-121
    name: Expire flow
    functions: [icsm-123]
    capability: icsm-120
```

## Test slots

A `tst` slot is the registered owner and executor of test files. Tests do not run outside a slot, and every discovered test file must have exactly one active/paused owner.

```yaml
testSlots:
  - id: icsm-585
    title: Unit suite
    command: npm run test:unit
    paths: [test/unit/**/*.test.ts]
    inputs: [src/**/*.ts, package.json, tsconfig.json]
    covers: [icsm-70]
    strength: moderate
    activity: verification
    evidence: icsm-587
    budget:
      maxRunsPerDay: 4
    status: active
```

- `paths` are the test files the slot owns; `inputs` are additional freshness sources (source, manifests, config). At least one of the two is required.
- `covers` must name at least one stable subject ID. The slot's run updates one Evidence record in place, so the slot is also the evidence owner.
- `strength` and the optional COU fields (`configuration`, `scenario`, `version`) are copied into the generated Evidence; `activity` is `verification` or `validation`.
- `budget.maxRunsPerDay` bounds retries; `status: paused` keeps ownership but stops scheduling, `retired` gives up ownership and must be explicit.
- Create with `icsm add tst --name "<title>" --command "<cmd>" --paths <glob> [--inputs <glob>] [--covers <ids>] [--strength weak|moderate|strong] [--activity verification|validation] [--max-runs-per-day N]`.
- Project discovery and caps live in `.icsm/config.yaml` under `tests.discovery`, `tests.scan`, `tests.budget.maxSlots`, `tests.budget.maxRuns`, `tests.timeoutMs` and `tests.evidenceFile`. `tests.discovery` and `tests.scan` only nominate candidate files; the tree-sitter AST decides whether a file contains a test, so an inline test module or a test under a production-looking name is still discovered. There is no regex or keyword prefilter.
- Never add a test file without registering it: `icsm test check` reports `ICSM420` (unregistered), `ICSM421` (duplicate owner), `ICSM422` (slot owns no discovered file), `ICSM423` (scale budget) and `ICSM424` (content scan failed or unreadable). The next `icsm`, `icsm --dry-run`, `status` or `next` repeats registration debt as a `warning[...]` on stderr (and `testWarnings` in JSON) without failing unrelated work. Execution is `icsm test run <slot-id>` or `icsm test run --stale`.

## Build intent and reuse records

`intent: build` is a commitment, not a label. While such a task is open, reconcile requires a complete reuse/COTS survey: at least one linked option with `kind: cots`, a non-empty `description`, and at least one of `catalog`, `cost`, `expected` or `evidence`. The same rule applies to a `proposed`/`reconsider`/`accepted` decision that carries a one-way door, high irreversibility, a published contract, drop conditions, committed downstream work, or a committed/reopened commitment state, and to an open `intent: build` task. An accepted design decision with none of those facts is not inferred to be a build commitment.

```yaml
tasks:
  - id: icsm-70
    title: Build the session store
    status: ready
    intent: build

options:
  - id: icsm-71
    title: Redis
    status: open
    kind: cots
    related: [icsm-70]          # or the decision ID
    description: Managed session store with replication and TTL semantics.
    catalog: https://redis.io/
    cost: License and one sprint of integration
    expected: Removes custom expiry and failover code
    evidence: [icsm-72]
```

When the record is missing, reconcile generates a high-priority survey task and a scoped policy Gate. A record related to the implementing build task also satisfies the decision survey, and a decision-level record satisfies a linked build task; one survey serves both. Do not add a project issue template to emulate this; the trigger and the hard block are built in. Close the gap by recording or amending the option, not by editing the Gate status. A decision with only build/strategy alternatives but no COTS candidate is itself the gap; `decision accept` refuses until the candidate exists.

## Layout and module manifest

Files are locations; stable IDs carry identity. For anything larger than a short-lived spec, use a module-first layout and declare it in `.icsm/config.yaml`:

```yaml
spec:
  include: ["spec/**/*.yaml"]
  hygiene:
    maxFileLines: 400          # soft limit; validate warns, never blocks
    generated: ["spec/tasks.yaml"]
  manifest:
    - module: shared
      path: spec/shared
    - module: graph-core
      path: spec/modules/graph-core
    - module: frontend
      path: spec/modules/frontend
```

```text
spec/
  shared/                 # goal, stakeholders, concerns, cross-cutting requirements
  modules/<module>/       # that module's requirements, components, options, decisions, evidence
  tasks.yaml              # generated task persistence; always block style
  gates.yaml
```

- One module owns one directory. Every hand-authored spec file belongs to exactly one `spec.manifest` module; `validate` warns `ICSM-R121` (unassigned) and `ICSM-R122` (multiple owners).
- Keep hand-authored files under `spec.hygiene.maxFileLines`. `validate` warns `ICSM-R119` when a file crosses the limit and suggests the split. Nothing is rejected; the warning marks a merge hotspot, not invalid spec.
- Never serialize a top-level collection as one flow line (`tasks: [ {...}, ... ]`). `validate` warns `ICSM-R120`; use block style so Git diffs and source-preserving edits stay reviewable. `spec/tasks.yaml` is exempt from the line limit but not from this rule.
- Reuse shared material by stable-ID reference or a mirror, never by copying object bodies. YAML anchors/aliases are rejected (`ICSM004`); the writer also expands any alias it would emit.
- Generated tasks remain in `spec/tasks.yaml`; do not split that file. Split hand-authored files instead.
- `icsm config --json` prints the resolved shape (defaults included); `spec.manifest` is additive to `spec.include`, which still controls discovery. A `path` is a directory prefix or an exact file, not a glob. R119 clears when the file is under the limit whether or not a manifest exists; R121/R122 only fire once a manifest is declared.

## Edit loop

1. Edit YAML or run an `add` command.
2. `icsm validate --json`
3. `icsm --dry-run --json` (read-only)
4. `icsm --json` only when writes are intended
5. `icsm todo --no-claim --json` or `icsm todo show <id>`; start READY work with `icsm todo start <id>`
6. `icsm todo submit|done <id>` after implementation; Gates/acceptance still apply

## Mirrors

The same interface may appear in `provides`, `requires` and top-level `interfaces`. Shared fields must be structurally equal; `local:` is not synced. A conflict exits 2 and writes nothing. Use `icsm` to propagate one-sided edits.

## Reference kinds

Every field that names a stable ID is kind-checked by `validate` (`ICSM108`). `any` means any existing object. The table lists each object's top-level references plus common record fields; deeper records follow the same kind rules and validation reports the exact `yamlPath`. A field absent from the table is free text or is not reference-checked.

| Object | Field → allowed kinds |
| --- | --- |
| `task` | `dependsOn`/`parent` → `task`; `requires` → `any`; `binding` → `bnd`; `source` → `any` (provenance; a vanished source is a warning, not an error) |
| `gate` | `scope` → `any`; `source` → `any` (provenance warning) |
| `goal` | `parent` → `goal`; `related` → `any`; `assignedTo` → `stk\|cmp`; `environment` → `asm`; `obstacles` → `obt` |
| `dec` | `chosenOption`/`alternatives` → `opt`; `assumptions` → `asm`; `scenarios` → `scn`; `pathway` → `pwy`; `mitigates` → `hzd\|uca`; `related` → `any`; `supersedes`/`supersededBy` → `dec`; `rejectedAlternatives[].option` → `opt`; `adr.deciders` → `stk`; `assessments[].option` → `opt` |
| `opt` | `dependsOn` → `opt`; `evidence` → `ev`; `mitigates` → `hzd\|uca`; `appliesTo` → `scn\|req`; `decision` → `dec`; `related` → `any` |
| `req` | `mitigates` → `hzd\|uca`; `source` → `any`; `feasibility.evidence` → `ev` |
| `ev` | `covers` → `any` |
| `act` | `targets` → `req\|fn\|cmp\|dec\|claim`; `evidence` → `ev`; `tasks` → `task` |
| `risk` | `assumptions` → `asm`; `related` → `any`; `treatment`/`decision` → `dec` |
| `claim` | `evidence` → `ev`; `defeaters` → `def`; `related` → `any`; `assessment` → `dec` |
| `asm` | `related` → `any`; `signpost` → `sgn` |
| `scn` | `requirement` → `req\|goal`; `stakeholders` → `stk`; `workshop.participants` → `stk` |
| `hzd` | `scope` → `cmp\|fn`; `controlStructure` → `ctrl`; `acceptedRisk` → `risk\|dec` |
| `uca` | `hazard` → `hzd`; `controlStructure` → `ctrl`; `causalFactors` → `scn\|risk` |
| `fm` | `item` → `cmp`; `mitigation` → `opt\|dec\|req`; `exclusion` → `dec` |
| `arg` | `claim` → `claim`; `supportedBy` → `arg\|ev`; `inContextOf` → `asm\|ev\|scn`; `assumes` → `asm`; `parent` → `arg` |
| `def` | `target` → `claim\|arg\|dec`; `evidence` → `ev`; `acceptedBy` → `dec\|risk` |
| `sgn` | `assumptions` → `asm`; `decisions` → `dec` |
| `msr` | `consumer` → `any` |
| `oset` | `members` → `opt`; `constraints` → `ifc\|req\|asm`; `narrowedBy` → `ev`; `selectionBasis` → `ev\|dec\|asm\|scn`; `selectedMember` → `opt`; `regions[].members\|eliminated` → `opt`, `regions[].evidence` → `ev` |
| `brf` | `scope` → `any`; `drivers` → `scn\|risk`; `constraints` → `ifc\|req\|asm`; `selectedElement` → `cmp` |
| `ctrl` | `controller`/`controlledProcess` → `cmp` |
| `inc` | `controlStructure` → `ctrl`; `hazards` → `hzd`; `systemicFactors` → `scn\|risk`; `corrective` → `dec`; `evidence` → `ev` |
| `fta` | `risk` → `risk\|hzd`; `evidence` → `ev`; `events[].reference` → `risk\|hzd\|ev` |
| `hzo` | `node` → `cmp\|fn`; `decision` → `dec`; `deviations[].risk` → `risk`; `deviations[].action` → `dec` |
| `tech` | `risk` → `risk`; `analysis` → `fta\|hzo\|ev` |
| `fra` | `function` → `cmp\|fn`; `coupling` → `fra`; `resonance` → `rsn` |
| `rsn` | `activities` → `fra`; `risk` → `risk`; `decision` → `dec` |
| `rsl` | `scope` → `any`; `decision` → `dec`; `capacities.*.evidence` → `ev`; `obligations.*.gate` → `gate` |
| `epc` | `assumptions` → `asm`; `signposts` → `sgn`; `optionValues[].option` → `opt`; `optionValues[].evidence` → `ev` |
| `rda` | `decision` → `dec`; `scenarios` → `scn`; `options` → `opt`; `gate` → `gate`; `outcomes[].option` → `opt`, `outcomes[].scenario` → `scn`, `outcomes[].evidence` → `ev`; outcome option/scenario IDs must also be declared in `options`/`scenarios` when those lists are present |
| `era` | `epochs` → `epc` |
| `pwy` | `decision` → `dec`; `era` → `era`; `evidence` → `ev`; `actions[].option` → `opt`; `actions[].epoch` → `epc`; `actions[].signpost` → `sgn`; `actions[].after`/`selected` name pathway action keys; `actions[].fallback` names an action key or stable ID |
| `qfd` | `needs` → `req\|goal\|scn`; `characteristics[].requirement` → `req`; `relationships[].need` → `req\|goal\|scn`; `decision` → `dec` |
| `cbam` | `options` → `opt`; `costs[].option`/`benefits[].option` → `opt`; `benefits[].scenario` → `scn`; `decision` → `dec` |
| `issue` | `decision` → `dec` |
| `pos` | `issue` → `issue`; `option` → `opt` |
| `iarg` | `position` → `pos`; `evidence` → `ev`; `assumption` → `asm` |
| `ck` | `brief` → `brf`; `decision` → `dec` |
| `gma` | `decision` → `dec` |
| `mdl` | `decision` → `dec`; `evidence` → `ev`; `assumptions` → `asm`; `gate` → `gate`; `related` → `any` |
| `fchk` | `subject` → `any`; `evidence` → `ev`; `gate` → `gate`; `related` → `any` |
| `fit` | `measure` → `msr`; `scope` → `arch\|cmp\|fn\|ifc\|req\|scn`; `evidence` → `ev`; `related` → `any` |
| `exp` | `evidence` → `ev`; `decision` → `dec`; `related` → `any` |
| `lrn` | `result` → `ev` |
| `mk` | `scope` → `any`; `monitors` → `sgn\|msr`; `analyze` → `scn\|asm\|risk\|gate\|ev\|hzd\|uca\|fm`; `plan`/`execute` → `dec\|task\|pwy\|opt`; `knowledge` → `ev\|lrn\|mdl\|fit\|exp`; `replans` → `rpl` |
| `rpl` | `loop` → `mk`; `trigger`/`from`/`to` → `any`; `evidence` → `ev` |
| `mfr` | `uses`/`extends` → `mfr`; `steps[].source`/`steps[].scope` → `any` |
| `mproc` | `uses` → `mfr`; `scope` → `any`; `activities[].source` → `any`; `activities[].fragment` → `mfr` |
| `alp` | `practices` → `mfr` |
| `obs` | `alpha` → `alp`; `evidence` → `ev` |
| `case` | `scope` → `any`; nested `stages[].tasks[].source` → `any` |
| `gsm` | `scope` → `any`; nested `states[].work[].source` → `any` |
| `formula` | `proto`/`steps[].expands` → `formula`; `scope`/`steps[].source`/`steps[].scope` → `any` |
| `cap` | `parent` → `cap`; `realizedBy` → `fn\|cmp\|exc` |
| `chain` | `functions` → `fn`; `capability` → `cap` |
| `axd` | `system` → `cmp\|fn\|arch`; `decision` → `dec`; `functionalRequirements[].requirement` → `req`; `designParameters[].component` → `cmp`, `designParameters[].function` → `fn` |
| `obt` | `goal` → `goal`; `evidence` → `ev`; `resolution.requirement` → `req`; `resolution.counterObstacle` → `obt` |
| `msn` | `capabilities` → `cap`; `owner` → `stk\|cmp`; `decision` → `dec`; `effects[].capability` → `cap`, `effects[].system` → `cmp\|fn`, `effects[].measure` → `msr`, `effects[].evidence` → `ev` |
| `wai` | `targets`/`activities[].targets` → `any`; `owner` → `stk\|cmp`; `decision` → `dec` |
| `wad` | `process` → `wai`; `evidence` → `ev`; `actuals` → `act`; `activities[].actual` → `act`; `activities[].evidence`/`deviations[].evidence` → `ev` |
| `arch` | `root`/`systemOfInterest` → `cmp`; `engineeredBy` → `arch\|cmp`; `parent`/`realizes` → `arch`; `elements` → `cmp\|fn`; `relationships` → `exc\|lnk\|ei`; `stakeholders` → `stk`; `concerns` → `cnc`; `viewpoints` → `vp`; `views` → `view`; `evaluation` → `aeval` |
| `lnk` | `from`/`to` → `cmp`; `realizes` → `exc` |
| `stk` | `concerns` → `cnc` |
| `cnc` | `stakeholders` → `stk` |
| `vp` | `concerns` → `cnc`; `architecture` → `arch` |
| `view` | `viewpoint` → `vp`; `architecture` → `arch`; `elements` → `any` |
| `corr` | `from`/`to` → `any`; `views` → `view` |
| `aeval` | `architecture` → `arch`; `decision` → `dec`; `findings[].evidence` → `ev` |
| `sdd` | `architecture` → `arch`; `designEntities` → `cmp\|fn`; `decisions` → `dec`; `views[].view` → `view` |
| `sec` | `decision` → `dec`; `modules` → `cmp\|fn`; `exposedThrough` → `ifc\|ei` |
| `ssm` | `decision` → `dec` |
| `bnd` | `decision` → `dec`; `work` → `task`; `implements`/`constrains` → `any`; `dependsOnContracts` → `rct` |

`goal` also has refinement rules (`ICSM-R101`): `refinement: and|or` needs at least two child goals; `refinement: leaf` must have none; an active goal with no children must name at least one `assignedTo` agent (`stk` or `cmp`). A goal with no refinement, assignment, environment, obstacles or children is treated as unrefined and is not checked.

Unknown IDs in `task.source` and `gate.source` are **warnings**, because provenance may outlive the object that produced it and reconcile must be able to withdraw the generated work. Every other unknown ID is an error. Unknown `gate.scope` entries remain errors: a silently non-matching gate could be bypassed.

## Materialization budgets

`.icsm/config.yaml` may bound method generation so a large spec is staged deliberately:

```yaml
materialization:
  maxInstancesPerMethod: 4   # per-method trigger instances compiled in one run
  maxSubjectsPerChain: 3     # subject IDs kept in one task's source/scope chain
```

Both default to the built-in 4/3. Lower them to keep the candidate frontier small; `icsm --limit <n>` separately caps how many candidates materialize in one run, and the rest are reported as deferred/planning.

## Legacy files

If a YAML file lacks `apiVersion`, run `icsm migrate --check`; apply only with `--apply`.

A project that declares `resultContracts` owns that catalog. When a new built-in contract is added to ICSM, an older declared catalog does not gain it automatically: `icsm doctor` reports the missing keys and `icsm migrate --apply` appends them with fresh stable IDs. Existing records are never rewritten, including explicit `active: false`. A project with no `resultContracts` collection uses the built-in set and needs no migration. Missing contracts stay visible gaps — reconcile does not silently activate them. If any YAML file cannot be parsed, catalog status is unknown: `icsm doctor` reports an error and `icsm migrate` refuses to write until the file parses.

## Common failures

- Unknown field: schema is strict; remove it or add it to the schema deliberately.
- Missing/unknown reference: check the stable ID and kind.
- Mirror conflict: inspect both `file:line` values; do not pick a side blindly.
- Duplicate ID: one object identity per ID.
- `FILE_CHANGED_DURING_RUN`: re-read and retry; zero partial writes.
