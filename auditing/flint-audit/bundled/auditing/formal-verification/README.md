# Formal Verification

Check explicit properties of a supplied mathematical model. Each result records the assumptions, source mapping, search scope, solver receipt and evidence. A source mapping identifies the checked model's origin. Human review establishes whether the abstraction matches implementation behavior.

| Skill | Use it for |
|---|---|
| `property-formalization` | Translate a requirement into a typed predicate with a source mapping. |
| `proof-plan` | Choose the model, assumptions, engine, and search scope. |
| `proof-run-review` | Check the solver receipts and replay a returned model assignment. |
| `proof-report` | Explain which claims hold, under what assumptions, and what remains open. |

## Install

Register the Flint Research catalog with `codex plugin marketplace add flint-research/skills` and select `flint-formal-verification`. In Claude Code use `/plugin marketplace add flint-research/skills` followed by `/plugin install flint-formal-verification@flint-research`. Manage installed copies through the host's plugin settings.

## Local CLI

Run from the package directory with Python 3.11 or later. The default `enumerate` engine uses only the standard library.

```sh
python3 -B scripts/flint-formal-verification.py validate --model examples/counter.json
python3 -B scripts/flint-formal-verification.py prove --model examples/bounded-counter.json
```

The bounded example checks integer count and increment values from 0 through 4. A zero increment refutes strict increase. The nondecreasing property holds across those bounds.

For symbolic checking, use an environment with `z3-solver==4.16.0.0` installed from a trusted package source. The CLI detects Z3 in the same interpreter environment and records the engine version. It performs no package installs.

```sh
python3 -B scripts/flint-formal-verification.py prove --engine z3 --model examples/counter.json
```

The symbolic example proves the nondecreasing property for mathematical integers under the stated nonnegative-increment assumption. It also checks a counterexample to strict increase. Both model files map their properties to [the same reference function](examples/counter.py).

The model's directory is the default root for mapped files. Use `--source-root` to select another local directory. `--timeout-ms` is a per-property wall-clock limit, including worker startup, with a default of 2000 and a range of 1 to 5000. `--out` sets the parent directory for a new run, which defaults to `.flint/runs/`. The CLI returns 0 when it completes a review, including a counterexample or an inconclusive result. Invalid arguments, inputs or output failures exit 2. See the [model contract](references/model.md), [record contract](references/records.md), and [handling guidance](SECURITY.md).

## Result meanings

| Result | Meaning |
|---|---|
| `proven-under-assumptions` | The assumption domain is feasible and the negated property is unsatisfiable over the model. |
| `bounded-only` | The negated property is unsatisfiable in a feasible, explicitly restricted search domain. |
| `counterexample` | Exact evaluation of a local assignment satisfies the assumptions and search bounds and falsifies the property. |
| `infeasible-domain` | The assumptions together with any search bounds admit zero assignments. |
| `unknown` | The engine or replay did not establish a verdict. The receipt records which step was inconclusive. |
| `timeout` | The check reached its time budget. |
| `unsupported` | The model or engine falls outside the supported contract. |

[Flint Research website](https://flintresear.ch/)
