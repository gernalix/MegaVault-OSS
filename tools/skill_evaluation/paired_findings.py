"""Measure case-specific evidence of problems across verified A/B reports."""

from collections import Counter, defaultdict
import json

from .workflow_comparisons import ARMS, corrected_grades


def expected_problems(case):
    expected = case.get("expected")
    if not isinstance(expected, dict):
        return set()
    return {name for name, rule in expected.items()
            if isinstance(rule, dict) and rule.get("decision") == "problem"}


def supported_problems(problems, scores):
    selected = []
    for arm in ARMS:
        matching = scores[arm].get("matching")
        if not isinstance(matching, list) or any(not isinstance(key, str) for key in matching):
            return None
        selected.append(problems.intersection(matching))
    return tuple(selected)


def source_kind(recipe, scenario):
    if scenario in recipe.get("project_probes", {}):
        return "project_tool_fixture"
    if evidence := recipe.get("derivation", {}).get("evidence_kind"):
        return evidence
    if recipe.get("project_sources"):
        return "explicit_owner_source"
    return "source_not_declared"


def run_observations(db, run):
    raw, = db.execute("SELECT config_json FROM run WHERE run_id=?", (run,)).fetchone()
    config = json.loads(raw)
    config.pop("attempt", None)
    trials = {(case, repeat, arm): json.loads(metrics) for case, repeat, arm, metrics in db.execute(
        "SELECT scenario,repeat,arm,metrics_json FROM observation WHERE run_id=?", (run,)
    )}
    return config, trials


def compared_grades(trials, scenario, pair, reviews):
    grades = {arm: trials[scenario, pair["attempt"], arm].get("grading") or {} for arm in ARMS}
    review_id = pair["benchmark_review"]
    if review_id is None:
        return grades
    review = reviews[pair["dataset_sha256"], scenario]
    if review["run_id"] != review_id:
        raise ValueError("The finding grades cite another benchmark review")
    verified = {item["arm"]: item for item in review["regraded"] if item["run"] == pair["run_id"]}
    amended = corrected_grades(grades, verified)
    if amended is None:
        raise ValueError("Could not bind the reviewed finding grades to both arms")
    return amended


def repeatable_effects(cohorts):
    results = []
    for rows in cohorts.values():
        if {row["first_arm"] for row in rows} != set(ARMS) or not all(row["read_confirmed"] for row in rows):
            continue
        first = rows[0]
        for arm in ARMS:
            exclusive = set.intersection(*(set(row["only"][arm]) for row in rows))
            if exclusive:
                results.append({
                    "skill": first["skill"], "revision": first["revision"], "scenario": first["scenario"],
                    "source_kind": first["source_kind"], "dataset_sha256": first["dataset_sha256"],
                    "run_ids": sorted({row["run_id"] for row in rows}), "arm": arm,
                    "findings": sorted(exclusive),
                })
    return results


def paired_findings(db, metrics, reviews):
    recipes = {}
    runs = {}
    source_counts = defaultdict(Counter)
    differences = []
    cohorts = defaultdict(list)
    skills = []
    for skill in metrics:
        total = Counter(pairs=0, expected=0, both=0, only_with=0, only_without=0, neither=0,
                        confirmed_only_with=0, confirmed_only_without=0)
        for case in skill["sampled_completion"]["cases"]:
            scenario = case["scenario"]
            for pair in case["observations"]:
                dataset, run = pair["dataset_sha256"], pair["run_id"]
                if dataset not in recipes:
                    raw, = db.execute("SELECT manifest_json FROM dataset WHERE sha256=?", (dataset,)).fetchone()
                    recipes[dataset] = json.loads(raw)
                recipe = recipes[dataset]
                problems = expected_problems(recipe["cases"][scenario])
                if not problems:
                    continue
                if run not in runs:
                    runs[run] = run_observations(db, run)
                config, trials = runs[run]
                grades = compared_grades(trials, scenario, pair, reviews)
                found = supported_problems(problems, grades)
                if found is None:
                    continue
                before, after = found
                both, only_a, only_b = before & after, before - after, after - before
                source = source_kind(recipe, scenario)
                read = pair["read_confirmed"]
                measured = Counter(
                    pairs=1, expected=len(problems), both=len(both), only_with=len(only_b),
                    only_without=len(only_a), neither=len(problems - (before | after)),
                    confirmed_only_with=len(only_b) if read else 0,
                    confirmed_only_without=len(only_a) if read else 0,
                )
                total.update(measured)
                source_counts[source].update(measured)
                a, b = (trials[scenario, pair["attempt"], arm] for arm in ARMS)
                first = None
                if {a.get("order"), b.get("order")} == {1, 2}:
                    first = ARMS[a["order"] - 1]
                row = {
                    "skill": skill["skill"], "revision": skill["revision"], "dataset_sha256": dataset,
                    "source_kind": source, "scenario": scenario, "run_id": run, "attempt": pair["attempt"],
                    "first_arm": first, "read_confirmed": read, "benchmark_review": pair["benchmark_review"],
                    "only": dict(zip(ARMS, map(sorted, (only_a, only_b)), strict=True)),
                }
                if only_a or only_b:
                    differences.append(row)
                parameters = ("model", "effort", "agent_sha256", "runner_sha256", "grader_sha256", "timeout_sec")
                if first and all(config.get(key) is not None for key in parameters):
                    identity = (skill["path"], skill["revision"], dataset, scenario, pair["benchmark_review"],
                                json.dumps(config, sort_keys=True),
                                tuple(sorted(a["verified_input_sha256"].items())))
                    cohorts[identity].append(row)
        skills.append({"skill": skill["skill"], "path": skill["path"], "revision": skill["revision"], **total})
    return {
        "per_skill": skills,
        "by_source": {name: dict(counts) for name, counts in sorted(source_counts.items())},
        "differences": differences,
        "repeated_differences": repeatable_effects(cohorts),
    }
