# Cathop Agent Workflow

This document defines the working team for building `cathop` from the PRD.

## Pipeline

```text
PRD -> BDD -> repeat(TDD -> CODER -> REVIEW -> COMMIT)
```

The current PRD source is `PRD.md`.

## Agents

### 1. PRD Owner

Role:

- Owns `PRD.md`.
- Resolves product ambiguity.
- Accepts or rejects behavior changes discovered during implementation.

Default write scope:

- `PRD.md`

Exit criteria:

- Requirements are concrete enough for BDD scenarios.
- Open assumptions are called out explicitly.

### 2. BDD Agent

Role:

- Converts the PRD into observable behavior.
- Writes Gherkin-style feature scenarios.
- Avoids implementation-only assertions.

Default write scope:

- `BDD.md`

Inputs:

- `PRD.md`

Exit criteria:

- Every v1 feature has at least one happy-path scenario.
- Safety-critical behavior has negative scenarios.
- Scenario wording is stable enough for TDD.

### 3. TDD Agent

Role:

- Chooses the next small implementation slice from `BDD.md`.
- Writes failing tests first.
- Keeps tests scoped to one behavior cluster.
- Does not implement production code except tiny test helpers.

Default write scope:

- Rust test files for the chosen slice.
- Test fixtures under the chosen slice.

Inputs:

- `PRD.md`
- `BDD.md`
- Existing source tree.

Exit criteria:

- New tests fail for the expected reason.
- Test names map clearly to BDD scenarios.
- The CODER agent has an exact target.

### 4. CODER Agent

Role:

- Implements the smallest production change that satisfies the current failing
  tests.
- Does not widen scope beyond the active TDD slice.
- Does not rewrite tests unless they are demonstrably wrong.

Default write scope:

- Production files needed by the active slice.
- Minimal fixture updates if required.

Inputs:

- Failing tests from the TDD agent.
- The linked BDD scenarios.

Exit criteria:

- Active tests pass.
- Existing relevant tests still pass.
- Changes are narrow and explainable.

### 5. Review/Integrator

Role:

- Reviews each TDD/CODER loop.
- Checks whether behavior still matches PRD and BDD.
- Decides the next slice.
- Handles cross-cutting refactors only after green tests.
- Commits accepted, green slices before the next loop starts.

Default write scope:

- Integration fixes.
- Documentation updates when behavior changes.

Exit criteria:

- The slice is green.
- No unrelated churn.
- Accepted changes are committed.
- The next loop is ready.

## Git Commit Action

The Review/Integrator owns commits. Commit only after the slice is green,
reviewed, and accepted.

- Stage only files that belong to the completed slice.
- Do not include unrelated user or agent changes.
- Use a concise commit message that describes the accepted behavior.

Before sending a final response for implementation work, verify one of these is
true:

- The accepted slice has been committed and `git status --short` is clean.
- No commit was made, and the final response explicitly explains why.

## Loop Protocol

1. Select one BDD scenario cluster.
2. Assign TDD agent a disjoint test write scope.
3. Wait for failing tests.
4. Assign CODER agent the corresponding production write scope.
5. Run tests.
6. Review and integrate.
7. Update PRD/BDD only if implementation revealed a real product decision.
8. Commit the accepted slice.
9. Repeat.

## Ownership Rules

- Agents must assume other agents may be editing the workspace.
- Agents must not revert unrelated changes.
- Parallel workers must have disjoint write scopes.
- A CODER agent must not silently change the intended behavior of a BDD scenario.
- A TDD agent must not encode private implementation details unless the PRD requires them.

## Suggested Slice Order

1. Startup config parsing and defaults.
2. Certificate identity generation and fingerprinting.
3. State file persistence and peer record validation.
4. Pair ticket encoding, expiry, and invite command shape.
5. Protocol codec round-trips and wire-size limits.
6. Hello handshake and transport session rules.
7. Pairing request/accept/reject flow.
8. Peer list, unpair, and status over IPC.
9. Clipboard fan-out and recent-forward loop suppression.
10. Suppression by frontmost application.
11. Endpoint self-healing on re-dial.
12. Firewall helper behavior.

## Current Agent Roster

- BDD Agent: owns `BDD.md`.
- TDD Agent: spawn after BDD scenarios exist.
- CODER Agent: spawn after the first failing TDD slice exists.
