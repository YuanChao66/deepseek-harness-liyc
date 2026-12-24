---
description: "Deterministic risk-monitor domain logic: state-machine transition tables, three-valued rule evaluation, scoring, severity mapping, and recovery streaks."
kind: "package-reference"
---

# @deepseek-ai/dsh-risk-monitor-domain

English | [中文](README.zh.md)

## Summary

`@deepseek-ai/dsh-risk-monitor-domain` implements the deterministic risk-monitor domain layer: the domain objects, enums, error codes, and rule DSL schemas, metric definition validation with a controlled formula grammar, the state-machine transition tables and their lookup helpers, three-valued rule evaluation over the rule DSL AST, score and severity computation, proposal selection, and recovery-streak tracking. It is a pure library of Zod schemas, functions, and constants; it performs no I/O and registers no Cordis service, tool, or event.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Dev Note](#dev-note)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)

-----

<a id="use-this-package"></a>
## Use this package

Every transition and evaluation is a pure function. Callers read state from their own store, call the domain function, and persist the result in the same transaction.

### State machines

`applyTransition(table, from, event)` returns `{ ok: true, to, row }` for a listed transition and `{ ok: false, code: 'ILLEGAL_TRANSITION', message }` for an unlisted one. `allowedEvents(table, from)` lists the events legal in a state. The exported tables are `RISK_CYCLE_TRANSITIONS`, `PROPOSAL_TRANSITIONS`, `INSPECTION_CYCLE_TRANSITIONS`, `TASK_TRANSITIONS`, `EVENT_TRANSITIONS`, `NEW_EVENT_TRANSITIONS`, `EVENT_LIFECYCLE_TRANSITIONS`, `DELIVERY_TRANSITIONS`, and `OUTBOX_TRANSITIONS`. `taskStatusToCollectionStatus` maps a terminal task status to its collection status, and `deriveAttackEventStatus` and `deriveAttackEventSeverity` derive the AttackEvent view from linked cycles and severities.

### Attack events

`deriveLinkedAttackEventState` builds an AttackEvent view from links and their linked `RiskEvent`s and `RiskCycle`s: the highest linked severity, the linked risk event ids, and a status derived by `deriveAttackEventStatus` over all linked cycles, with `UNKNOWN` when there are no active links or cycle data is insufficient. `selectAttackAssociationCandidate` chooses the AttackEvent a rule hit associates with: an event already actively linked to the triggering RiskEvent, otherwise the latest open event of the same type within the configured window. `isActiveAttackEventLink`, `activeAttackEventLinks`, and `linkedRiskEventIds` expose link filtering.

### Proposals

`proposalCategoryOf` and `isProposalTypeInCategory` enforce the closed category-to-proposal-type mapping, and `proposalCatalogEntryFor` and `proposalCatalogAllows` validate a catalog entry against a type and target type. `isProposalTerminal` and `proposalNextOperations` expose the proposal state machine's terminal states and legal next operations without an approval or rejection path. `sameProposalIntent` compares risk event, risk cycle, category, and proposal type to decide whether a new draft replaces an earlier version or starts a new intent.

### Rule evaluation

`evaluateRuleAst(ast, context)` evaluates a rule AST node to `TRUE`, `FALSE`, or `UNKNOWN` using the three-valued semantics. The caller supplies metric observations through `RuleEvaluationContext.getMetric`; a missing, `NULL`, or `INVALID` observation yields `UNKNOWN`. `evaluateRuleOutcomes` aggregates rule results into `HIT`, `INSUFFICIENT_DATA`, or `NO_HIT`.

### Scoring and recovery

`computeScore(hitRuleScores, multiHitBonus)` returns `min(100, max(score) + bonus * (count - 1))`, or `null` for no hit. `resolveMultiHitBonus(byRiskType, riskType)` returns the configured per-risk-type bonus, defaulting to 10 and rejecting values outside the integer range 0–20. `scoreToSeverity(score, bands)` maps a score to a severity using the supplied bands (`DEFAULT_SEVERITY_BANDS` holds the frozen bands). `selectProposalRule(hitRules)` picks the highest-priority hit rule with a proposal type, breaking ties by ascending rule id. `updateRecoveryStreak` advances the consecutive no-hit streak on `NO_HIT` with `NORMAL` data quality, resets it on `HIT`, leaves it unchanged otherwise, and reports recovery when the count reaches `requiredNoHitWindows`.

### Metric definitions and formulas

`validateMetricDefinitions` validates metric definitions for duplicate keys, required units and unit matching, supported metric types, declared inputs, and dependency cycles. Non-derived metrics reference standardized events through `event:<EVENT_TYPE>[.<field>]` input references; `COUNT` and `RATE` count matching events, `RATIO` divides the counts of its first two references, and the remaining aggregations read a declared numeric field. Derived metrics declare `formulaRef` as a bounded arithmetic formula over their declared metric inputs, parsed by `parseMetricFormula` and evaluated by `evaluateMetricFormula` with exact decimal arithmetic; the parser accepts identifiers, decimal literals, `+ - * /`, and parentheses only, and rejects arbitrary JavaScript or SQL text. `parseDecimal`, `addDecimal`, `subtractDecimal`, `multiplyDecimal`, `divideDecimal`, `compareDecimal`, and `formatDecimal` provide the fixed-point decimal operations used by metric calculation; division by zero yields no value so the caller records `INVALID` quality instead of a numeric zero.

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Source map and design decisions — click to expand</summary>

| File | Responsibility |
|---|---|
| `src/common.ts` | Shared primitives: ids, instants, decimal strings, windows, data quality, collection status, source references, entity scopes |
| `src/enums.ts` | Closed enum value lists for every object, state, and query vocabulary |
| `src/errors.ts` | Tool error codes with retry flags and task failure reasons |
| `src/rules.ts` | Rule DSL AST schemas, literal and duration primitives, rule-set validation |
| `src/objects.ts` | Domain objects including `RiskEventHistory`, state enums, and category-to-proposal-type mapping |
| `src/state-machines.ts` | Transition row type, lookup helpers, all transition tables, AttackEvent derivation, task-to-collection mapping |
| `src/attack-events.ts` | AttackEvent link filtering, linked state derivation, and rule-hit association candidate selection |
| `src/proposals.ts` | Proposal category mapping, catalog checks, terminal states, legal next operations, and intent comparison |
| `src/decimal.ts` | Fixed-point decimal parsing, arithmetic, comparison, and precision formatting |
| `src/metrics.ts` | Metric formula grammar, event input references, formula evaluation, and decimal-format metric values |
| `src/scoring.ts` | Three-valued result type, severity bands, per-risk-type multi-hit bonus resolution, score and severity computation, proposal selection, recovery streak |
| `src/rule-evaluation.ts` | Metric observation and evaluation context, AST evaluation over the rule DSL |
| `src/index.ts` | Public re-exports |

Transition tables are data, not branching code, so the contract table and its implementation cannot drift. Illegal transitions return a structured result instead of throwing. Evaluation is deterministic and free of hidden state; the caller owns metric access through the context object.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Contracts package](../contracts/README.md) — tool schemas, event DTOs, admin commands, configuration schemas, and SQLite schema.
- [Package group map](../README.md) — the risk-monitor group and its package roles.
- [Package group overview](../../README.md) — the repository's package groups and release classification.

-----

<a id="dev-note"></a>
## Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

The domain package depends on `@deepseek-ai/dsh-util-values` for `assertNever`; the contracts package depends on the domain package and re-exports it. Changing a transition or evaluation rule requires updating the matching contract fixture and the domain tests in the same change.

</details>

-----

<a id="known-limitations-and-deferred-work"></a>
## Known Limitations and Deferred Work

- The Task, Delivery, Outbox, and EventLifecycle transition tables are derived contract choices: requirements 01 and 03 list transitions only for RiskCycle, Proposal, InspectionCycle, and Event status.
- The package evaluates transitions, rules, and scores as pure functions; metric collection, persistence, and recovery orchestration belong to the Host application layer.
- Business metric formulas remain TBD-003; the package ships the controlled formula grammar and event-reference semantics, not production formulas.
