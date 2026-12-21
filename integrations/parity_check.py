"""
Cross-language planner parity check (Python port vs. TypeScript original).

Runs ``tests/planner-parity-dump.ts`` (which exercises
``api/lib/planner-service.ts``) and feeds the identical fixtures to
``integrations/planner.py``, then diffs the two result sets.

Usage (from the repo root, with the venv active):

    backend/.venv/Scripts/python backend/integrations/parity_check.py

Requires ``node_modules`` to be installed (npx tsx) and the Python venv.
Fixtures must be kept in sync with ``tests/planner-parity-dump.ts``.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "backend"))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
# No GEMINI_API_KEY on either side: both must take the math-optimizer path.
os.environ.pop("GEMINI_API_KEY", None)

import django  # noqa: E402

django.setup()

from integrations import planner  # noqa: E402

# Keep in sync with tests/planner-parity-dump.ts
CASES = [
    dict(
        name="basic-sm-m-l",
        order={
            "styleCode": "STYLE-TEST-001",
            "totalPieces": 100,
            "sizeBreakdown": {"S": 20, "M": 40, "L": 40},
            "sizeConsumption": {"S": 0.45, "M": 0.5, "L": 0.55},
        },
        rolls=[
            {"id": "roll-plain-1", "rollNumber": "R01", "pattern": "Plain", "currentYards": 120},
            {"id": "roll-plain-2", "rollNumber": "R02", "pattern": "Plain", "currentYards": 80},
            {"id": "roll-stripe-1", "rollNumber": "R03", "pattern": "Stripe", "currentYards": 40},
        ],
        planned={"S": 0, "M": 0, "L": 0},
        remaining=100,
        lay=20,
        table=17.0,
    ),
    dict(
        name="numeric-size-keys",
        order={
            "styleCode": "STYLE-NUM-002",
            "totalPieces": 60,
            "sizeBreakdown": {"10": 30, "2": 10, "4": 20},
            "sizeConsumption": {"10": 0.6, "2": 0.4, "4": 0.5},
        },
        rolls=[
            {"id": "a", "pattern": "Plain", "currentYards": 200},
            {"id": "b", "pattern": "plain ", "currentYards": 15},
        ],
        planned={"2": 5, "4": 0, "10": 0},
        remaining=45,
        lay=12,
        table=9.5,
    ),
    dict(
        name="fully-planned-fallback",
        order={
            "styleCode": "STYLE-DONE-003",
            "totalPieces": 30,
            "sizeBreakdown": {"XS": 10, "S": 10, "M": 10},
            "sizeConsumption": {"XS": 0.4, "S": 0.45, "M": 0.5},
        },
        rolls=[{"id": "r1", "pattern": "Jacquard", "currentYards": 500}],
        planned={"XS": 10, "S": 10, "M": 10},
        remaining=0,
        lay=30,
        table=17,
    ),
    dict(
        name="no-rolls",
        order={
            "styleCode": "STYLE-EMPTY-004",
            "totalPieces": 10,
            "sizeBreakdown": {"S": 10},
        },
        rolls=[],
        planned={},
        remaining=10,
        lay=None,
        table=None,
    ),
    dict(
        name="string-params-zero-yards",
        order={
            "styleCode": "STYLE-STR-005",
            "totalPieces": 80,
            "sizeBreakdown": {"S": 40, "L": 40},
        },
        rolls=[
            {"id": "z1", "pattern": "Plain", "currentYards": 0},
            {"id": "z2", "pattern": "Plain"},
            {"id": "z3", "pattern": "Stripe", "currentYards": 90},
        ],
        planned={"S": 0, "L": 0},
        remaining=80,
        lay="15",
        table="12.5",
    ),
    dict(
        name="partial-planning-case-folding",
        order={
            "styleCode": "STYLE-PART-006",
            "totalPieces": 200,
            "sizeBreakdown": {"S": 50, "M": 100, "L": 50},
            "sizeConsumption": {"S": 0.42, "M": 0.51, "L": 0.58},
        },
        rolls=[
            {"id": "p1", "pattern": " stripe ", "currentYards": 300},
            {"id": "p2", "pattern": "STRIPE", "currentYards": 45.5},
            {"id": "p3", "pattern": "Plain", "currentYards": 900},
        ],
        planned={"S": 20, "M": 40, "L": 0},
        remaining=90,
        lay=24,
        table=16.5,
    ),
]


def run_ts_dump() -> list:
    npx = "npx.cmd" if os.name == "nt" else "npx"
    proc = subprocess.run(
        [npx, "tsx", os.path.join("tests", "planner-parity-dump.ts")],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        shell=(os.name == "nt"),
        timeout=180,
    )
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise SystemExit(f"TypeScript fixture dump failed (exit {proc.returncode})")
    return json.loads(proc.stdout)


def compute_python_results() -> list:
    results = []
    for case in CASES:
        results.append(
            {
                "name": case["name"],
                "plan": planner.calculate_optimal_layout_plan(
                    order=case["order"],
                    available_rolls=case["rolls"],
                    planned_per_size=case["planned"],
                    remaining_qty=case["remaining"],
                    lay_count_param=case["lay"],
                    table_length_param=case["table"],
                ),
            }
        )
        results.append(
            {
                "name": f"{case['name']}::suggest",
                "plan": planner.generate_planner_suggestion(
                    {
                        "order": case["order"],
                        "availableRolls": case["rolls"],
                        "plannedPerSize": case["planned"],
                        "remainingQty": case["remaining"],
                        "layCount": case["lay"],
                        "tableLength": case["table"],
                    }
                ),
            }
        )
    return results


def main() -> int:
    expected = run_ts_dump()
    actual = compute_python_results()

    failures = 0
    if len(expected) != len(actual):
        print(f"COUNT MISMATCH: ts={len(expected)} py={len(actual)}")
        failures += 1

    for exp, act in zip(expected, actual):
        if exp["name"] != act["name"]:
            print(f"NAME MISMATCH: ts={exp['name']} py={act['name']}")
            failures += 1
        elif exp["plan"] == act["plan"]:
            print(f"PASS {exp['name']}")
        else:
            failures += 1
            print(f"FAIL {exp['name']}")
            print("  ts:", json.dumps(exp["plan"], sort_keys=True))
            print("  py:", json.dumps(act["plan"], sort_keys=True))

    print(f"parity: {len(actual) - failures}/{len(actual)} identical")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
