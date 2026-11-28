# Model contract

The CLI reads the [v1 model format](../schemas/model-1.0.json). Use one JSON document with these fields.

| Field | Meaning |
|---|---|
| `schema_version` | `"1.0"` |
| `abstraction` | What behavior the model covers and what assumptions connect it to implementation semantics. |
| `variables` | Object mapping up to 16 identifiers to `"int"` or `"bool"`. |
| `bounds` | Object mapping integer variables to inclusive search ranges `[low, high]`. Use `{}` for the full declared universe. |
| `assumptions` | Up to 24 records with `id`, `justification`, and a Boolean `predicate`. |
| `properties` | One to eight records with `id`, `description`, a Boolean `predicate`, and a `source` mapping. |

A source mapping includes `path`, `line_start`, and `line_end`. The path is POSIX-style and relative to the chosen source root. Line numbers are one-based and inclusive. Mappings are verified against local files by content digest and line count. The relationship between the file and the supplied formula needs human review.

Use an assumption for a constraint that belongs to the property semantics. Use a bound for a deliberately restricted search. Both engines check domain feasibility before crediting an unsatisfiable negation. This gate detects inconsistent premises and empty scoped domains. A property such as `implies(p, q)` may still hold because its antecedent is impossible within a feasible domain. Check that antecedent separately when it matters.

## Expressions

An atom is an integer in ±1,000,000,000, a Boolean, or an object such as `{"var":"count"}`. An operation has exactly `op` and `args` keys. Every expression is limited to 200 nodes and 24 levels below the root.

| Operations | Input sorts | Output sort |
|---|---|---|
| `add`, `sub` | Two integers | Integer |
| `neg` | One integer | Integer |
| `scale` | Literal integer coefficient, integer term | Integer |
| `lt`, `le`, `gt`, `ge` | Two integers | Boolean |
| `eq`, `ne` | Two values of the same sort | Boolean |
| `and`, `or`, `implies` | Two Booleans | Boolean |
| `not` | One Boolean | Boolean |

Integers are exact mathematical integers. Model the relevance of fixed-width overflow or rounding when deciding whether the abstraction applies to source. Quantifiers, nonlinear multiplication, floating point, arrays and executable specifications are outside this engine contract. An unsupported premise blocks all proofs in the model. Unsupported properties are reported individually.

## Engines and version references

The exhaustive engine checks at most 100,000 possible assignments, before filtering by assumptions. It requires explicit search bounds for each integer variable. The Boolean universe is inherently finite. Z3 4.16.0 receives a quantifier-free linear integer and Boolean formula generated from the validated terms. Its satisfiability answers are solver evidence. An independent proof certificate would be needed to verify unsatisfiability outside that engine.

- [Z3 arithmetic guide](https://microsoft.github.io/z3guide/docs/theories/Arithmetic/) and [tested Z3 Python release](https://pypi.org/project/z3-solver/4.16.0.0/).
- [SMT-LIB 2.6 reference](https://smt-lib.org/papers/smt-lib-reference-v2.6-r2024-09-20.pdf) and [logic examples](https://smt-lib.org/examples.shtml).
- [Solidity SMTChecker documentation](https://docs.soliditylang.org/en/latest/smtchecker.html) for a compiler-specific verification route outside this package.
