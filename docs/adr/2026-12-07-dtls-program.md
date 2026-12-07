# DTLS architecture program for 2026-12-07

**Program identity** `dtls-2026-12-07`. Three independent slices are accepted for implementation. Each linked plan owns its exact slice contract. The tracking issue and OmniFocus parent own live status. Issue pointers are pending at initial publication.

| Priority | Track and plan | Slice | Size | Blocking slices | Initial state |
| --- | --- | --- | --- | --- | --- |
| 1 | [Handshake fragment sizing](2026-12-07-fragment-sizing-plan.md) | SIZE-1 | One PR | None | Ready |
| 2 | [Reliable flight acknowledgments](2026-12-07-flight-acknowledgments-plan.md) | ACK-1 | One PR | None | Ready |
| 3 | [Attached DTLS 1.2 read ordering](2026-12-07-read-ordering-plan.md) | READ-1 | One PR | None | Ready |

## Implementation frontier

Start with SIZE-1, the confirmed custom-suite sizing failure. ACK-1 delivers the strongest maintenance gain. READ-1 adds independent coverage. All three can run in parallel in dedicated worktrees. SIZE-1 and READ-1 may touch the same root test file in different sections. Coordinate merge conflicts through normal exact-head validation. Neither test depends on the other’s fixture. ACK-1 consumes the existing successful write receipt and does not depend on a change to the fitter.

## Outcomes closed without code

Keep record encoding and protection-output validation with their existing owner. Keep retry scheduling and key activation with their respective handshake phases. Keep attached and detached delivery policies separate. The individual plans record the decision and exact revisit conditions. There is no separate queue refactor, encoder rewrite, protocol revision or new persistent representation in this program.

## Binding rules

One slice maps to one implementation issue, one intended PR and one OmniFocus action. The child issue pins the accepted plan revision. Compare its slice with the current default-branch contract and inspect any governing diff. Create the implementation worktree from the current default-branch head. Use the representation, evidence and stop conditions in that slice. Review with the shared baselines, certify the exact head locally, observe hosted checks on the ready head, and squash-merge. Record the completion account after merge, then reconcile the child issue, OmniFocus task and live frontier. Parent issues and tasks are pointers. Dispatch is an operator action.
