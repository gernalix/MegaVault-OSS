"""Summarize paired Codex observations for each revision in the usable inventory."""

from collections import Counter, defaultdict
from fractions import Fraction
import json
import math
from statistics import mean

from .workflow_comparisons import corrected_grades

ARMS = ("without_skill", "with_skill")
TASK_MEASURES = ("task_success", "decision_task_success", "decision_accuracy",
                 "evidence_grounded_accuracy", "tp", "fp", "fn")
TOKEN_MEASURES = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")
MEANS = {"decision_accuracy", "evidence_grounded_accuracy"}
MEASURES = (*TASK_MEASURES, *TOKEN_MEASURES, "uncached_input_tokens", "tool_calls", "duration_sec")


def measured(row):
    grading = row.get("grading") or {}
    tokens = row.get("tokens") or {}
    total, cached = (tokens.get(name) for name in ("input_tokens", "cached_input_tokens"))
    uncached = total - cached if type(total) is int and type(cached) is int and 0 <= cached <= total else None
    return {
        **{name: grading.get(name) for name in TASK_MEASURES},
        **{name: tokens.get(name) for name in TOKEN_MEASURES},
        "uncached_input_tokens": uncached,
        "tool_calls": row.get("tool_calls"),
        "duration_sec": row.get("duration_sec"),
    }


def aggregate(pairs):
    results = {}
    for metric in MEASURES:
        comparable = [(a[metric], b[metric]) for a, b in pairs
                      if all(type(value) in (int, float) and math.isfinite(value)
                             for value in (a[metric], b[metric]))]
        reducer = mean if metric in MEANS else sum
        values = [reducer(arm) for arm in zip(*comparable, strict=True)] if comparable else [None, None]
        results[metric] = {
            "pairs": len(comparable),
            "aggregation": "mean" if metric in MEANS else "sum",
            **dict(zip(ARMS, values, strict=True)),
        }
    return results


def comparable(a, b, *, negative):
    return bool(
        a and b and a.get("verified_input_sha256")
        and a["verified_input_sha256"] == b.get("verified_input_sha256")
        and a.get("skill_discovered") is False and a.get("skill_read_confirmed") is False
        and b.get("skill_discovered") is True
        and all(row["status"] == "completed" and row.get("input_integrity") is True
                and row.get("negative_control") is negative for row in (a, b))
    )


def native_pairs(db, state_inventory, active, confirmed_reads, case_reviews):
    observations = defaultdict(list)
    sampled_cases = defaultdict(lambda: defaultdict(list))
    failures = defaultdict(Counter)
    exclusions = Counter()
    regraded = defaultdict(Counter)
    unverified = Counter()
    dataset_runs = defaultdict(set)
    controls = defaultdict(Counter)
    for rid, path, rev, dataset, raw in db.execute("""
        SELECT r.run_id,s.path,s.revision,r.dataset_sha256,r.result_json
        FROM run r JOIN skill_revision s USING(revision_id) JOIN inventory_skill i USING(revision_id)
        WHERE r.backend='codex-native-external' AND i.inventory_id=?
          AND json_extract(r.config_json,'$.background_bundle') IS NULL
        ORDER BY r.run_id
    """, (state_inventory,)):
        identity = (path, rev)
        if identity not in active:
            continue
        rows = {
            (case, attempt, arm): json.loads(metrics)
            for case, attempt, arm, metrics in db.execute(
                "SELECT scenario,repeat,arm,metrics_json FROM observation WHERE run_id=?", (rid,),
            )
        }
        for (_, _, arm), row in rows.items():
            if row["status"] != "completed":
                failures[identity, arm][row["status"]] += 1
        result = json.loads(raw or "{}")
        cases = set()
        for stored in result.get("paired_relevant_observations", []):
            case, attempt = stored["case"], stored["repeat"]
            a, b = (rows.get((case, attempt, arm)) for arm in ARMS)
            if not dataset or not comparable(a, b, negative=False):
                unverified[identity] += 1
                continue
            read = b.get("skill_read_confirmed") is True or (rid, case, attempt) in confirmed_reads
            review = case_reviews.get((dataset, case))
            grading = None
            if review:
                grades = {arm: trial.get("grading") or {} for arm, trial in zip(ARMS, (a, b), strict=True)}
                verified = {row["arm"]: row for row in review.get("regraded", []) if row["run"] == rid}
                grading = corrected_grades(grades, verified)
                if grading is not None:
                    if read:
                        regraded[identity][review["run_id"]] += 1
                elif review["exclude_from_effect_summary"]:
                    exclusions[identity] += int(read)
                    continue
            pair = tuple(
                measured({**trial, "grading": grading[arm]} if grading else trial)
                for arm, trial in zip(ARMS, (a, b), strict=True)
            )
            scores = tuple(row["task_success"] for row in pair)
            if all(value in (0, 1) for value in scores):
                sampled_cases[identity][case].append({
                    "run_id": rid, "attempt": attempt, "dataset_sha256": dataset,
                    "success": dict(zip(ARMS, map(int, scores), strict=True)),
                    "read_confirmed": read,
                    "benchmark_review": review["run_id"] if grading is not None else None,
                })
            if read:
                observations[identity].append(pair)
                dataset_runs[identity].add((dataset, rid))
                cases.add(case)
        for control in result.get("negative_controls", []):
            case, attempt = control["case"], control["repeat"]
            a, b = (rows.get((case, attempt, arm)) for arm in ARMS)
            if not comparable(a, b, negative=True) or control.get("observable") is not True:
                continue
            controls[identity]["observed"] += 1
            if control.get("activated") is True or (rid, case, attempt) in confirmed_reads:
                controls[identity]["read"] += 1
            if len(cases) >= 2:
                controls[identity]["multicase"] = 1
    return observations, failures, exclusions, regraded, unverified, dataset_runs, controls, sampled_cases


def sampled_completion(scenarios):
    """Give each scenario one weight, keeping all verified pairs within it."""
    cases = []
    effects = []
    confirmed_effects = []
    total = confirmed = 0
    for scenario, pairs in sorted(scenarios.items()):
        successes = {arm: sum(row["success"][arm] for row in pairs) for arm in ARMS}
        count = len(pairs)
        reads = [row["success"] for row in pairs if row["read_confirmed"]]
        read = len(reads)
        effect = Fraction(100 * (successes["with_skill"] - successes["without_skill"]), count)
        confirmed_effect = (
            Fraction(100 * sum(row["with_skill"] - row["without_skill"] for row in reads), read)
            if read else None
        )
        cases.append({"scenario": scenario, "pairs": count, "confirmed_read_pairs": read,
                      "successes": successes, "lift_pp": float(effect),
                      "confirmed_read_lift_pp": None if confirmed_effect is None else float(confirmed_effect),
                      "observations": pairs})
        effects.append(effect)
        if confirmed_effect is not None:
            confirmed_effects.append(confirmed_effect)
        total += count
        confirmed += read
    lift = mean(effects) if effects else None
    sensitivity = []
    if len(effects) > 1:
        summed = sum(effects)
        sensitivity = [(summed - effect) / (len(effects) - 1) for effect in effects]
    return {
        "cases": cases, "pairs": total, "confirmed_read_pairs": confirmed,
        "lift_pp": float(lift) if lift is not None else None,
        "confirmed_read_lift_pp": float(mean(confirmed_effects)) if confirmed_effects else None,
        "confirmed_read_cases": len(confirmed_effects),
        "leave_one_case_out_pp": [float(min(sensitivity)), float(max(sensitivity))] if sensitivity else None,
    }


def revision_metrics(db, inventory, skills, confirmed_reads, case_reviews):
    active = {(row["path"], row["revision"]): row for row in skills
              if row["availability"] == "usable_observed"}
    observations, failures, exclusions, regraded, unverified, sources, controls, sampled = native_pairs(
        db, inventory, active, confirmed_reads, case_reviews,
    )
    records = []
    for identity, skill in active.items():
        measures = aggregate(observations[identity])
        completion = measures["task_success"]
        lift = (100 * (completion["with_skill"] - completion["without_skill"]) / completion["pairs"]
                if completion["pairs"] else None)
        records.append({
            "skill": skill["skill"], "path": identity[0], "revision": identity[1],
            "eligible_pairs": skill["positive_pairs"],
            "confirmed_read_pairs": skill["positive_pairs_with_confirmed_read"],
            "scored_pairs": len(observations[identity]),
            "reviewed_case_exclusions": exclusions[identity],
            "regraded_pairs": sum(regraded[identity].values()),
            "regrade_review_runs": sorted(regraded[identity]),
            "unverified_imported_pairs": unverified[identity],
            "negative_controls": skill["observed_negative_controls"],
            "negative_controls_with_read": skill["negative_controls_with_read"],
            "verified_negative_controls": controls[identity]["observed"],
            "verified_negative_controls_with_read": controls[identity]["read"],
            "verified_multicase_with_control": bool(controls[identity]["multicase"]),
            "runs": sorted(rid for _, rid in sources[identity]),
            "datasets": sorted({digest for digest, _ in sources[identity]}),
            "noncompleted_observations": {arm: dict(failures[identity, arm]) for arm in ARMS},
            "observed_completion_lift_pp": lift,
            "sampled_completion": sampled_completion(sampled[identity]),
            "measures": measures,
        })
    return records


def inventory_sample_ranking(metrics, workflow_inventory):
    """Order the measured samples and retain their scoped recommendations."""
    by_identity = {(row["path"], row["revision"]): row for row in workflow_inventory}
    rows = []
    for row in metrics:
        scope = by_identity[row["path"], row["revision"]]
        sample = row["sampled_completion"]
        rows.append({
            "skill": row["skill"], "path": row["path"], "revision": row["revision"],
            "cases": len(sample["cases"]), "pairs": sample["pairs"],
            "confirmed_read_pairs": sample["confirmed_read_pairs"],
            "lift_pp": sample["lift_pp"], "leave_one_case_out_pp": sample["leave_one_case_out_pp"],
            "confirmed_read_lift_pp": sample["confirmed_read_lift_pp"],
            "confirmed_read_cases": sample["confirmed_read_cases"],
            "workflow_positions": scope["positions"], "recommendation": scope["recommendation"],
            "recommendation_run": scope["recommendation_run"],
        })
    rows.sort(key=lambda row: (
        row["lift_pp"] is None, -row["lift_pp"] if row["lift_pp"] is not None else 0,
        row["skill"].casefold(), row["path"],
    ))
    positions = {}
    for index, row in enumerate(rows, 1):
        lift = row["lift_pp"]
        row["position"] = positions.setdefault(lift, index) if lift is not None else None
    return rows
