# Blindaje Precision

**Discipline: Precision** — Code Olympics Winter Championship 2026.
Team: LEGIÓN.

Blindaje Precision is a deterministic account-cascade risk analyzer for a small shop. It reads one JSON description of the shop's accounts, money flows and external dependencies, then reports how much of the business collapses if any single account is lost, and which accounts are single points of failure.

Result: **45/45**.

## How to run

Python 3, standard library only. No installation step.

```bash
python3 blindaje_precision.py demo-shop.json
```

Optional human-readable output:

```bash
python3 blindaje_precision.py demo-shop.json --format text
```

`demo-shop.json` is a worked example input. The default output is JSON.

## How to run the tests

One command, from the repository root:

```bash
python3 -m unittest -v
```

## Main decisions

- Deterministic output: sorted keys and stable ordering, so the same input always produces byte-identical JSON.
- Standard library only, so judges can run it anywhere with Python 3 and no install step.
- Hostile or malformed input is rejected with a clean error message and a non-zero exit code instead of a traceback or a silently wrong answer.
- Money is handled with exact decimal arithmetic, never binary floats, so totals and percentages do not drift.

## Edge cases handled

- Missing, malformed or oversized JSON input, and wrong field types.
- Duplicate account identifiers and references to unknown accounts.
- Cycles and self-references in the dependency graph.
- Empty shops, zero totals and accounts with no flows.
- Negative or non-finite amounts.

## AI use

AI tools were used as a declared tool during development, as allowed by the Code Olympics rules. The submitted code, tests and example are in this repository.

## Files

- `blindaje_precision.py` — the analyzer (CLI entry point).
- `test_blindaje_precision.py` — unittest test suite.
- `demo-shop.json` — example shop input.
