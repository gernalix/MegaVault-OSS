"""Order recorded skill effects with their workflow and evidence boundaries."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
import math
from pathlib import Path


BANDS = (
    ("quality_gain", "Risultato migliore"),
    ("efficiency_gain", "Stesso risultato, meno tempo e chiamate"),
    ("tie", "Parità di risultato"),
    ("efficiency_loss", "Stesso risultato, più tempo e chiamate"),
    ("quality_loss", "Risultato peggiore"),
)


def telemetry_deltas(db, comparison, case):
    """Read all matched trials for one case, preserving the order of runs."""
    result = []
    arms = ("without_skill", "with_skill")
    for trial in case["observations"]:
        rows = {
            arm: json.loads(raw)
            for arm, raw in db.execute(
                """SELECT arm,metrics_json FROM observation
                   WHERE run_id=? AND scenario=?""",
                (trial["run_id"], case["case"]),
            )
        }
        if set(rows) != set(arms):
            return []
        before, after = (rows[arm] for arm in arms)
        fields = ("duration_sec", "tool_calls")
        if any(type(row.get(key)) not in (int, float) or not math.isfinite(row[key]) or row[key] < 0
               for row in (before, after) for key in fields):
            return []
        if (before["order"] == 1) != (trial["first_arm"] == arms[0]):
            return []
        result.append({key: round(after[key] - before[key], 3) for key in fields})
    if len(result) != len(comparison["runs"]):
        return []
    return result


def efficiency_entries(db, comparison, reviews):
    if comparison["outcome"] != "tie":
        return []
    entries = []
    for case in comparison["case_outcomes"]:
        observed = telemetry_deltas(db, comparison, case)
        if not observed:
            continue
        for review in reviews:
            retained = next((row for row in review["cases"] if row["case"] == case["case"]), None)
            if retained is None:
                continue
            fields = ("duration_sec", "tool_calls")
            archived = [{field: trial[field] for field in fields} for trial in retained["delta_by_order"]]
            if archived != observed:
                continue
            lowered = all(trial[field] < 0 for trial in observed for field in fields)
            raised = all(trial[field] > 0 for trial in observed for field in fields)
            if not (lowered or raised):
                continue
            entries.append({
                "effect": "efficiency_gain" if lowered else "efficiency_loss",
                "case": case["case"],
                "telemetry_deltas": observed,
                "review_runs": [review["review_run_id"]],
            })
            break
    return entries


def interaction_ties(db, rankings, citation_reviews, inventory, active, existing):
    corrected = {row["ranking"]: row for row in citation_reviews}
    bundle_index = defaultdict(list)
    for row in inventory:
        parent = Path(row["path"]).parent.name
        files = row["files"]
        if any("sha256" not in meta for meta in files.values()):
            continue
        ordered = [(str(path), files[str(path)]["sha256"]) for path in sorted(map(Path, files))]
        digest = sha256(json.dumps(ordered).encode()).hexdigest()
        bundle_index[parent, digest].append((row["path"], row["revision"]))

    for ranking in rankings:
        rows = {row["condition"]: row for row in ranking["rows"]}
        if not rows["baseline"]["qualified"]:
            continue
        run_ids = ranking["runs"]
        identity = db.execute(
            """SELECT s.path,s.revision FROM run r JOIN skill_revision s USING(revision_id)
               WHERE r.run_id=? AND r.backend='codex-native-external'""", (run_ids[0],)
        ).fetchone()
        companion = ranking["companion"]
        matches = bundle_index[companion["name"], companion["sha256"]]
        correction = corrected.get(ranking["review_run_id"])
        relevant = rows["baseline"]["relevant_trials"]
        if correction:
            reports = {row["condition"]: row["report_successes"]
                       for row in correction["rows_with_sufficient_citations"]}
        else:
            reports = {mode: row["report_successes"] for mode, row in rows.items()}
        if rows["baseline"]["decision_successes"] != relevant or reports["baseline"] != relevant:
            continue
        for condition, placement, native_ids in (
            ("primary", identity, run_ids[::2]),
            ("companion", matches[0] if len(matches) == 1 else None, run_ids),
        ):
            measured = rows[condition]
            if (not measured["qualified"] or measured["relevant_trials"] != relevant
                    or measured["decision_successes"] != relevant or reports[condition] != relevant):
                continue
            skill = active.get(placement)
            if skill is None or (skill, placement[1], tuple(native_ids)) in existing:
                continue
            reviews = [ranking["review_run_id"]]
            if correction:
                reviews.append(correction["review_run_id"])
            yield {
                "skill": skill, "revision": placement[1], "scope": ranking["workflow"],
                "case": None, "effect": "tie", "condition": condition,
                "completion_lift_pp": 0, "control_pairs": rows[condition]["negative_controls"],
                "runs": native_ids, "pairs": relevant, "review_runs": reviews,
            }


def workflow_value(db, comparisons, telemetry, decision_effects, skills, recommendations,
                   rankings, citation_reviews, inventory_snapshot):
    active = {(row["path"], row["revision"]): row["skill"] for row in skills
              if row["availability"] == "usable_observed"}
    by_name = {(name.rsplit(":", 1)[-1], revision): name for (_, revision), name in active.items()}
    observed = []
    unresolved = []
    by_runs = defaultdict(list)
    for row in telemetry:
        by_runs[tuple(row["comparison_runs"])].append(row)

    for row in comparisons:
        base = {key: row[key] for key in (
            "skill", "revision", "scope", "runs", "completion_lift_pp", "control_pairs",
        )}
        base["review_runs"] = row["regrade_reviews"]
        base["case"] = None
        base["pairs"] = row["pairs"]
        effect = {"gain": "quality_gain", "tie": "tie", "loss": "quality_loss"}.get(row["outcome"])
        if effect is None:
            unresolved.append(base | {"effect": row["outcome"]})
            continue
        observed.append(base | {"effect": effect})
        for item in efficiency_entries(db, row, by_runs[tuple(row["runs"])]):
            observed.append(base | item | {"pairs": len(item["telemetry_deltas"])})

    existing = {(row["skill"], row["revision"], tuple(row["runs"]))
                for row in observed}
    observed.extend(interaction_ties(db, rankings, citation_reviews, inventory_snapshot, active, existing))

    for row in decision_effects:
        skill = by_name.get((row["skill"], row["revision"]))
        if skill is None or not row["decision_delta"]:
            continue
        if any(item["revision"] == row["revision"] and set(row["related_runs"]) <= set(item["runs"])
               and item["effect"] in ("quality_loss", "quality_gain") for item in observed):
            continue
        observed.append({
            "skill": skill, "revision": row["revision"], "scope": row["case"],
            "case": row["case"], "effect": "quality_gain" if row["decision_delta"] > 0 else "quality_loss",
            "decision_delta": row["decision_delta"], "checks": row["common_checks"],
            "control_pairs": row["observable_controls"], "runs": row["related_runs"],
            "pairs": len(row["related_runs"]), "review_runs": [],
            "completion_lift_pp": None,
        })

    order = {effect: index for index, (effect, _) in enumerate(BANDS)}
    def sort_key(row):
        return (row["skill"].casefold(), row["revision"], row["scope"], row["case"] or "", row["runs"])

    ordered = sorted(observed, key=lambda row: (order[row["effect"]], sort_key(row)))
    positions = {}
    effects = defaultdict(set)
    for row in ordered:
        row["position"] = positions.setdefault(row["effect"], len(positions) + 1)
        effects[row["skill"], row["revision"]].add(row["position"])

    inventory = [
        {
            "skill": item["skill"], "revision": item["revision"], "path": item["path"],
            "positions": sorted(effects[item["skill"], item["revision"]]),
            "recommendation": recommendations[(item["path"], item["revision"])]["classification"],
            "recommendation_run": recommendations[(item["path"], item["revision"])]["recommendation_run_id"],
        }
        for item in skills if item["availability"] == "usable_observed"
    ]
    inventory.sort(key=lambda row: (row["positions"] or [len(positions) + 1], row["skill"].casefold(), row["path"]))
    counts = Counter(row["effect"] for row in ordered)
    return {
        "observed_workflows": ordered,
        "mixed_or_unstable_workflows": sorted(unresolved, key=sort_key),
        "inventory": inventory,
        "counts": dict(counts),
        "revisions_with_position": sum(bool(row["positions"]) for row in inventory),
        "revisions_without_position": sum(not row["positions"] for row in inventory),
    }
