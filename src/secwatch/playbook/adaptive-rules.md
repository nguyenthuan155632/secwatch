# Approved Query Refinements

Operator-approved query refinements that the agent applies on top of the core checks. Core checks always run. Apply a rule only when its applicability conditions and verified fields match current data. Otherwise fall back to the core method and say why in Method state.

## How a rule gets here

1. Each experiment ends with a `- experiment:` tracking line in the report's `## Method state` (playbook section 8).
2. Run `secwatch proposals`. A candidate is `ready` after wins in two non-overlapping windows with no `lost-coverage` result.
3. Read the Method state of the listed reports and add the rule below. Keep the override copy of this file in `~/.config/secwatch/playbook/` under version control.
4. To disable or roll back a rule, revert the commit. Git history is the audit trail.

Limits: at most three active rules, each with a unique ID. No credentials, raw identifiers, executable text, unconditional exclusions or scope changes such as a dropped `env:production` filter or a widened window.

## Rule format

| Field | Content |
| --- | --- |
| ID | The agent's `candidate-id`, written in backticks, for example `edge-404-breadth`. `secwatch proposals` marks candidates listed here as `active`. |
| Area | One of the five core areas. |
| Source and fields | Source and required fields, with verified meaning. |
| Method | The bounded grouping, aggregation, comparison or conditional exclusion. |
| Applies when | Schema, operation, population and outcome conditions. |
| Benefit | The detection or efficiency gain, measured in the two comparisons. |
| Evidence | The two report filenames, populations, measured gain and proof that suspicious coverage was retained. |
| Disable when | Measurable conditions for fallback and revalidation. |

## Active rules

None.
