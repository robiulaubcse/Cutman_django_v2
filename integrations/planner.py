"""
Cut-planning suggestion service (Python port of ``api/lib/planner-service.ts``).

Two layers, mirroring the TypeScript implementation:

* ``calculate_optimal_layout_plan`` — deterministic mathematical optimizer
  (single pattern-group selection, table-length constraint, greedy fill).
* ``generate_planner_suggestion`` — Gemini-assisted generation with the
  mathematical optimizer as a guaranteed fallback.

The port deliberately reproduces JavaScript semantics (``Math.round``,
``Number(x) || default``, V8 object-key ordering, ``toFixed(1)``) so both
backends return identical plans for identical inputs.
"""
from __future__ import annotations

import json
import logging
import math
import os
import urllib.request

logger = logging.getLogger(__name__)

GEMINI_MODEL = "gemini-2.5-flash"
GEMINI_ENDPOINT = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    + GEMINI_MODEL
    + ":generateContent"
)

DEFAULT_LAY_COUNT = 20
DEFAULT_TABLE_LENGTH = 17.0
DEFAULT_SIZE_CONSUMPTION = 0.50
ESTIMATED_MARKER_LEN = 8.0
GEMINI_TIMEOUT_SECONDS = 30


# ------------------------------------------------------------------------------
# JavaScript semantics helpers
# ------------------------------------------------------------------------------
def _js_number(value, default):
    """Reproduce JS ``Number(value) || default`` (NaN and 0 fall back)."""
    try:
        result = float(value)
    except (TypeError, ValueError):
        return default
    if result == 0.0 or math.isnan(result):
        return default
    return int(result) if result.is_integer() else result


def _js_round(value: float) -> int:
    """Reproduce JS ``Math.round`` (Python's ``round()`` is banker's rounding)."""
    return math.floor(value + 0.5)


_ARRAY_INDEX_MAX = 2**32 - 2


def _array_index(key: str):
    """Return the array-index value for *key*, or ``None`` when it isn't one."""
    if not key.isascii() or not key.isdigit():
        return None
    if len(key) > 1 and key[0] == "0":
        return None
    value = int(key)
    return value if value <= _ARRAY_INDEX_MAX else None


def _js_keys(mapping: dict) -> list:
    """
    Object key order as V8 sees it: integer-like keys first (ascending
    numeric), then string keys in insertion order. Needed because numeric
    size labels (``"2"``, ``"10"``) are reordered by JavaScript engines.
    """
    indexed: list[tuple[int, str]] = []
    plain: list[str] = []
    for key in mapping:
        idx = _array_index(key)
        if idx is None:
            plain.append(key)
        else:
            indexed.append((idx, key))
    indexed.sort(key=lambda pair: pair[0])
    return [key for _, key in indexed] + plain


def _num_str(value) -> str:
    """JS ``${value}`` for numbers: ``17.0`` prints as ``17``, ``17.5`` as ``17.5``."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _compact(value) -> str:
    """``JSON.stringify``-style compact encoding (no extra whitespace)."""
    return json.dumps(value, separators=(",", ":"))


def _rolls_by_pattern(available_rolls: list) -> dict:
    """Group rolls by upper-cased pattern name (``{patternName, rolls, totalYards}``)."""
    groups: dict[str, dict] = {}
    for roll in available_rolls or []:
        raw_pattern = roll.get("pattern") or "Plain"
        key = str(raw_pattern).strip().upper()
        if key not in groups:
            groups[key] = {"patternName": raw_pattern, "rolls": [], "totalYards": 0}
        groups[key]["rolls"].append(roll)
        groups[key]["totalYards"] += _js_number(roll.get("currentYards"), 0)
    return groups


def _select_pattern_group(groups: dict, required_yards: float) -> tuple[dict, bool]:
    """
    Pick the single pattern group able to cover *required_yards*, otherwise the
    group with the most yardage. Returns ``(group, sufficient)``.
    """
    valid = [g for g in groups.values() if g["totalYards"] >= required_yards]
    if valid:
        valid.sort(key=lambda g: g["totalYards"], reverse=True)
        return valid[0], True
    all_sorted = sorted(groups.values(), key=lambda g: g["totalYards"], reverse=True)
    if all_sorted:
        return all_sorted[0], False
    return {"patternName": "Plain", "rolls": [], "totalYards": 0}, False


# ------------------------------------------------------------------------------
# Mathematical optimizer
# ------------------------------------------------------------------------------
def calculate_optimal_layout_plan(
    order,
    available_rolls,
    planned_per_size,
    remaining_qty,
    lay_count_param=None,
    table_length_param=None,
):
    """
    Local mathematical optimization algorithm for Cut Planning.

    Respects pattern group integrity, table limit constraints, and fabric
    yardage requirements.
    """
    target_lay = max(1, _js_number(lay_count_param, DEFAULT_LAY_COUNT))
    max_table_limit = max(1, _js_number(table_length_param, DEFAULT_TABLE_LENGTH))

    size_breakdown = (order or {}).get("sizeBreakdown") or {}
    size_consumption = (order or {}).get("sizeConsumption") or {}
    planned_per_size = planned_per_size or {}

    # 1. Realistic remaining quantities per size (fall back to the full
    #    breakdown when every size is already fully planned).
    needed: dict[str, int] = {}
    total_needed = 0
    for size in _js_keys(size_breakdown):
        target = _js_number(size_breakdown.get(size), 0) or 0
        planned = _js_number(planned_per_size.get(size), 0) or 0
        needed[size] = max(0, target - planned)
        total_needed += needed[size]

    if total_needed == 0:
        for size in _js_keys(size_breakdown):
            needed[size] = _js_number(size_breakdown.get(size), 0) or 0
            total_needed += needed[size]

    # 2. Exactly ONE pattern category may be used.
    pattern_groups = _rolls_by_pattern(available_rolls)

    sizes = _js_keys(needed)
    target_proportions = {
        size: (needed[size] / total_needed if total_needed > 0 else 0) for size in sizes
    }

    # 3. Search integer size ratios that fit the table length limit.
    best_ratio: dict[str, int] = {}
    best_length = 0.0
    best_error = math.inf

    for target_sum in range(1, 46):
        candidate_ratio: dict[str, int] = {}
        approx_sum = 0
        for size in sizes:
            value = _js_round(target_proportions[size] * target_sum)
            candidate_ratio[size] = value
            approx_sum += value

        if approx_sum == 0:
            continue

        candidate_len = 0.0
        for size in sizes:
            consumption = _js_number(size_consumption.get(size), DEFAULT_SIZE_CONSUMPTION)
            candidate_len += candidate_ratio[size] * consumption

        if candidate_len <= max_table_limit:
            current_error = 0.0
            for size in sizes:
                target_prop = target_proportions[size]
                actual_prop = candidate_ratio[size] / approx_sum
                current_error += abs(target_prop - actual_prop)

            if best_length == 0 or candidate_len > best_length:
                best_length = candidate_len
                best_error = current_error
                best_ratio = dict(candidate_ratio)
            elif abs(candidate_len - best_length) < 0.1 and current_error < best_error:
                best_length = candidate_len
                best_error = current_error
                best_ratio = dict(candidate_ratio)

    # 4. Greedy step: add the most under-represented size while it still fits.
    marker_len = best_length
    final_ratio = dict(best_ratio)
    while True:
        best_under_rep_size = None
        best_under_rep_score = -math.inf

        for size in sizes:
            consumption = _js_number(size_consumption.get(size), DEFAULT_SIZE_CONSUMPTION)
            if marker_len + consumption > max_table_limit:
                continue
            current_total_ratio = sum(final_ratio.values()) or 1
            current_ratio_prop = final_ratio.get(size, 0) / current_total_ratio
            score = target_proportions[size] - current_ratio_prop
            if score > best_under_rep_score:
                best_under_rep_score = score
                best_under_rep_size = size

        if best_under_rep_size is None:
            break

        final_ratio[best_under_rep_size] = final_ratio.get(best_under_rep_size, 0) + 1
        marker_len += _js_number(
            size_consumption.get(best_under_rep_size), DEFAULT_SIZE_CONSUMPTION
        )

    # 5. Guarantee at least one piece in the marker.
    if sum(final_ratio.values()) == 0 and sizes:
        prime_size = sizes[0]
        max_needed_val = -1
        for size in sizes:
            if needed[size] > max_needed_val:
                max_needed_val = needed[size]
                prime_size = size
        if prime_size:
            final_ratio[prime_size] = 1
            marker_len = _js_number(
                size_consumption.get(prime_size), DEFAULT_SIZE_CONSUMPTION
            )

    # 6. Fabric required for the target lay, and the group that can supply it.
    fabric_req_total = marker_len * target_lay
    selected_group, sufficient = _select_pattern_group(pattern_groups, fabric_req_total)

    # 7. Prefer long rolls to minimize splits/joints.
    candidate_rolls = sorted(
        selected_group["rolls"],
        key=lambda roll: -_js_number(roll.get("currentYards"), 0),
    )

    planned_roll_ids: list = []
    current_accum_yards = 0
    for roll in candidate_rolls:
        planned_roll_ids.append(roll.get("id"))
        current_accum_yards += _js_number(roll.get("currentYards"), 0)
        if current_accum_yards >= fabric_req_total:
            break

    if not planned_roll_ids and candidate_rolls:
        planned_roll_ids.append(candidate_rolls[0].get("id"))

    pattern_name = selected_group["patternName"]
    total_yards = _js_number(selected_group["totalYards"], 0) or 0
    if sufficient:
        detail = (
            f"its existing fabric ({total_yards:.1f} YDS) is sufficient to allow "
            f"{_num_str(target_lay)} layers within the {_num_str(max_table_limit)} YDS "
            f"table limit (requires {fabric_req_total:.1f} YDS)."
        )
    else:
        detail = (
            f"no other single pattern could handle the full {_num_str(target_lay)} layers "
            f"(requires {fabric_req_total:.1f} YDS). Selected pattern [{pattern_name}] "
            f"with {total_yards:.1f} available YDS."
        )

    lay_count_out = target_lay
    if isinstance(lay_count_out, float) and lay_count_out.is_integer():
        lay_count_out = int(lay_count_out)

    return {
        "selectedRollIds": planned_roll_ids,
        "markerRatio": final_ratio,
        "layCount": lay_count_out,
        "reasoning": f"Selected ONLY pattern category [{pattern_name}] because {detail}",
    }


# ------------------------------------------------------------------------------
# Gemini-assisted generation
# ------------------------------------------------------------------------------
def _build_system_instruction(selected_group: dict, parsed_table_length, parsed_lay_count):
    return f"""
        You are an expert Garment Production Planner.
        Your task is to analyze an order and its associated fabric rolls to suggest the most OPTIMAL cut plan.

        The goal is to:
        1. Minimize fabric wastage.
        2. Meet the target quantity as efficiently as possible.
        3. CRITICAL: You MUST choose rolls that have the exact same pattern category (all matches the pattern group: {selected_group['patternName']}).
        4. Verify that the combined fabric yardage of the chosen rolls is enough to support the required lay count for the table limit (Fabric required = Marker Length * Lay Count <= Sum of selected roll yardages).
        5. Respect physical constraints:
           - Maximum table width is 65 inches.
           - Marker Length should ideally be under {_num_str(parsed_table_length)} yards (the table length limit).

        Return a JSON object with:
        - selectedRollIds: string[] (IDs of the rolls to pick, which MUST belong to the pattern: {selected_group['patternName']})
        - markerRatio: Record<string, number> (The quantity per size in the marker)
        - layCount: number (Total layers of fabric to spread, set this to {_num_str(parsed_lay_count)})
        - reasoning: string (Explanation of why this plan was chosen, mentioning the pattern group: {selected_group['patternName']})
      """


def _build_prompt(order, planned_per_size, remaining_qty, parsed_table_length,
                  parsed_lay_count, selected_group, filtered_rolls):
    order = order or {}
    compact_rolls = [
        {
            "id": roll.get("id"),
            "rollNumber": roll.get("rollNumber"),
            "pattern": roll.get("pattern") or "Plain",
            "shade": roll.get("shade"),
            "width": roll.get("width"),
            "currentYards": roll.get("currentYards"),
        }
        for roll in filtered_rolls
    ]
    return f"""
        Order Information:
        - Style: {order.get('styleCode')}
        - Total Target Quantity: {order.get('totalPieces')} pcs
        - Remaining Quantity Needed: {remaining_qty} pcs
        - Size Breakdown: {_compact(order.get('sizeBreakdown') or {})}
        - Size Consumption (Yards per piece): {_compact(order.get('sizeConsumption') or {})}
        - Already Planned per Size: {_compact(planned_per_size or {})}
        - Required Table Length Limit: {_num_str(parsed_table_length)} yards
        - Target Lay Count requested: {_num_str(parsed_lay_count)}

        Available Fabric Rolls (FILTERED TO ONLY PATTERN GROUP [{selected_group['patternName']}]):
        {_compact(compact_rolls)}
      """


_RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "selectedRollIds": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
            "description": "The IDs of the rolls that will be used for this plan",
        },
        "markerRatio": {
            "type": "OBJECT",
            "description": "Quantities of each size in the marker layout",
        },
        "layCount": {
            "type": "INTEGER",
            "description": "Number of plies/lays to spread",
        },
        "reasoning": {
            "type": "STRING",
            "description": "Short explanation of why this plan was chosen",
        },
    },
    "required": ["selectedRollIds", "markerRatio", "layCount", "reasoning"],
}


def _call_gemini(system_instruction: str, prompt: str) -> dict:
    """Call the Gemini REST API and return the parsed JSON object."""
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not configured")

    payload = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "responseSchema": _RESPONSE_SCHEMA,
        },
    }
    request = urllib.request.Request(
        GEMINI_ENDPOINT,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
            "User-Agent": "aistudio-build",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=GEMINI_TIMEOUT_SECONDS) as response:
        body = json.loads(response.read().decode("utf-8"))

    text = body["candidates"][0]["content"]["parts"][0]["text"]
    return json.loads(text)


def generate_planner_suggestion(body) -> dict:
    """
    Generate a planner suggestion using Gemini AI, falling back to the
    mathematical optimizer whenever the model is unavailable or unhelpful.
    """
    body = body or {}
    order = body.get("order")
    available_rolls = body.get("availableRolls") or []
    planned_per_size = body.get("plannedPerSize")
    remaining_qty = body.get("remainingQty")
    parsed_lay_count = _js_number(body.get("layCount"), DEFAULT_LAY_COUNT)
    parsed_table_length = _js_number(body.get("tableLength"), DEFAULT_TABLE_LENGTH)

    # Restrict the candidate rolls to a single pattern group.
    pattern_groups = _rolls_by_pattern(available_rolls)
    required_fabric_estimate = ESTIMATED_MARKER_LEN * parsed_lay_count
    selected_group, _ = _select_pattern_group(pattern_groups, required_fabric_estimate)
    filtered_rolls = selected_group["rolls"]

    if os.environ.get("GEMINI_API_KEY"):
        try:
            suggestion = _call_gemini(
                _build_system_instruction(selected_group, parsed_table_length, parsed_lay_count),
                _build_prompt(
                    order, planned_per_size, remaining_qty, parsed_table_length,
                    parsed_lay_count, selected_group, filtered_rolls,
                ),
            )
            valid_ids = {roll.get("id") for roll in filtered_rolls}
            suggestion["selectedRollIds"] = [
                roll_id
                for roll_id in (suggestion.get("selectedRollIds") or [])
                if roll_id in valid_ids
            ]
            if suggestion["selectedRollIds"]:
                return suggestion
        except Exception as err:  # noqa: BLE001 - mirrors the TS catch-all + fallback
            logger.warning("[Planner AI] Gemini generation error, falling back to math optimizer: %s", err)

    return calculate_optimal_layout_plan(
        order,
        available_rolls,
        planned_per_size,
        remaining_qty,
        parsed_lay_count,
        parsed_table_length,
    )
