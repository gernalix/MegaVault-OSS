"""Measure workflow-level effects from complete counterbalanced native trials."""

from collections import Counter, defaultdict
import json

ARMS = ("without_skill", "with_skill")
REQUIRED_CONFIG = (
    "model", "effort", "agent_sha256", "runner_sha256", "grader_sha256",
    "dataset_sha256", "skill_sha256", "timeout_sec",
)


def matched_configurations(db, inventory):
    cohorts = defaultdict(list)
    for rid, path, revision, digest, label, version, scope, source, raw in db.execute("""
        SELECT r.run_id,s.path,s.revision,d.sha256,d.label,d.version,
               json_extract(d.manifest_json,'$.workflow'),
               json_extract(d.manifest_json,'$.derivation.evidence_kind'),r.config_json
        FROM run r JOIN skill_revision s USING(revision_id)
        JOIN inventory_skill i USING(revision_id)
        JOIN dataset d ON r.dataset_sha256=d.sha256
        WHERE i.inventory_id=? AND r.backend='codex-native-external' AND r.status='completed'
          AND json_extract(r.config_json,'$.background_bundle') IS NULL
        ORDER BY r.run_id
    """, (inventory,)):
        config = json.loads(raw)
        attempt = config.pop("attempt", None)
        if type(attempt) is not int or any(config.get(key) is None for key in REQUIRED_CONFIG):
            continue
        if config["dataset_sha256"] != digest:
            continue
        cohorts[path, revision, digest, json.dumps(config, sort_keys=True)].append({
            "run": rid, "attempt": attempt, "planned": config.get("planned_cases"),
            "scope": scope or label, "dataset": label, "version": version, "evidence_kind": source,
        })
    return {key: runs for key, runs in cohorts.items() if len(runs) >= 2}


def corrected_grades(grades, reviews):
    if all(reviews.get(arm) and reviews[arm]["original"] == grades[arm] for arm in ARMS):
        return {arm: reviews[arm]["corrected"] for arm in ARMS}
    return None


def observations(db, run, confirmed_reads, artifacts, corrections):
    pairs = defaultdict(dict)
    for case, repeat, arm, raw in db.execute("""
        SELECT scenario,repeat,arm,metrics_json FROM observation WHERE run_id=?
    """, (run["run"],)):
        if arm not in ARMS or repeat != run["attempt"]:
            return None
        pairs[case][arm] = json.loads(raw)
    planned = run["planned"]
    if not planned or set(pairs) != set(planned):
        return None

    result = {}
    for case, pair in pairs.items():
        if set(pair) != set(ARMS):
            return None
        baseline, treatment = (pair[arm] for arm in ARMS)
        if any(row.get("status") != "completed" or row.get("input_integrity") is not True
               for row in pair.values()):
            return None
        if (baseline.get("skill_discovered") is not False or baseline.get("skill_read_confirmed") is not False
                or treatment.get("skill_discovered") is not True):
            return None
        inputs = baseline.get("verified_input_sha256")
        negative = baseline.get("negative_control")
        if (not inputs or inputs != treatment.get("verified_input_sha256") or type(negative) is not bool
                or negative != treatment.get("negative_control") or {baseline.get("order"), treatment.get("order")} != {1, 2}):
            return None
        proof = (run["run"], case, run["attempt"]) in confirmed_reads
        read = True if proof else treatment.get("skill_read_confirmed")
        grades = {arm: pair[arm].get("grading") or {} for arm in ARMS}
        regraded = corrections.get(case)
        review = None
        if regraded:
            verified = {arm: regraded.get((run["run"], arm)) for arm in ARMS}
            if corrected := corrected_grades(grades, verified):
                review = verified[ARMS[0]]["review"]
                grades = corrected
        strict = tuple(grades[arm].get("task_success") for arm in ARMS)
        decisions = tuple(grades[arm].get("decision_task_success") for arm in ARMS)
        if any(score not in (0, 1) for score in strict) or any(
                score not in (None, 0, 1) for score in decisions):
            return None
        for arm, passed in zip(ARMS, strict, strict=True):
            if (passed and not negative and "artifact_checks" in grades[arm]
                    and (run["run"], case, arm) not in artifacts):
                return None
        result[case] = {"negative": negative, "read": read, "first": baseline["order"],
                        "inputs": inputs, "strict": strict, "decisions": decisions, "regrade_review": review}
    return result


def compare(runs, measurements, excluded_cases, observable_controls):
    cases = measurements[0].keys()
    if any(rows.keys() != cases for rows in measurements):
        return None
    relevant = []
    controls = 0
    stable = True
    for case in sorted(cases):
        paired = [rows[case] for rows in measurements]
        first = paired[0]
        orders = Counter(row["first"] for row in paired)
        if orders[1] != orders[2] or any(
            row["inputs"] != first["inputs"] or row["negative"] is not first["negative"] for row in paired
        ):
            return None
        if first["negative"]:
            if any(
                row["strict"] != (1, 1) or row["read"] is not False
                or (run["run"], case, run["attempt"]) not in observable_controls
                for run, row in zip(runs, paired, strict=True)
            ):
                return None
            controls += len(paired)
            continue
        reviews = {row.get("regrade_review") for row in paired}
        if (len(reviews) != 1 or (case in excluded_cases and reviews == {None})
                or any(row["read"] is not True for row in paired)):
            return None
        for metric in ("strict", "decisions"):
            deltas = {treatment - baseline for row in paired for baseline, treatment in [row[metric]]
                      if baseline is not None and treatment is not None}
            if len(deltas) > 1:
                stable = False
        relevant.append((case, paired))
    if len(relevant) < 2 or not controls:
        return None
    return relevant, controls, stable


def outcome(totals, relevant, stable):
    if not stable:
        return "unstable"
    signs = set()
    for _, pairs in relevant:
        for pair in pairs:
            for metric in ("strict", "decisions"):
                before, after = pair[metric]
                if before is not None and after is not None and before != after:
                    signs.add(1 if after > before else -1)
    if signs == {1, -1}:
        return "mixed"
    if signs == {1}:
        return "gain"
    if signs == {-1}:
        return "loss"
    return "tie" if totals[0] == sum(len(pairs) for _, pairs in relevant) else "tie_with_failures"


def workflow_comparisons(db, inventory, runs, skills, confirmed_reads, case_reviews, artifact_checks):
    active = {(row["path"], row["revision"]): row["skill"] for row in skills
              if row["availability"] == "usable_observed"}
    artifacts = {
        (report["run_id"], case["case"], arm)
        for report in artifact_checks for case in report["cases"] for arm in ARMS
        if case["passed"][arm]
    }
    verified_controls = {
        (run["run_id"], row["case"], row["repeat"])
        for run in runs if run["backend"] == "codex-native-external"
        for row in (run["result"] or {}).get("negative_controls", [])
        if row["observable"] is True and row["activated"] is False
    }
    excluded = defaultdict(set)
    corrections = defaultdict(dict)
    for (dataset, case), review in case_reviews.items():
        if review["exclude_from_effect_summary"]:
            excluded[dataset].add(case)
        if review.get("regraded"):
            corrections[dataset][case] = {
                (item["run"], item["arm"]): {**item, "review": review["run_id"]} for item in review["regraded"]
            }
    results = []
    for (path, revision, digest, _), cohort in matched_configurations(db, inventory).items():
        skill = active.get((path, revision))
        if skill is None or len({run["attempt"] for run in cohort}) != len(cohort):
            continue
        measurements = [observations(db, run, confirmed_reads, artifacts, corrections[digest]) for run in cohort]
        if any(rows is None for rows in measurements):
            continue
        measured = compare(cohort, measurements, excluded[digest], verified_controls)
        if not measured:
            continue
        relevant, controls, stable = measured
        rows = [row for _, pairs in relevant for row in pairs]
        totals = [sum(row["strict"][i] for row in rows) for i in range(len(ARMS))]
        decisions = None
        all_decisions = {score is not None for row in rows for score in row["decisions"]}
        if len(all_decisions) != 1:
            continue
        if all_decisions == {True}:
            decisions = dict(zip(ARMS, (sum(row["decisions"][i] for row in rows) for i in range(len(ARMS))), strict=True))
        results.append({
            "skill": skill, "revision": revision, "dataset_sha256": digest,
            "dataset": cohort[0]["dataset"], "version": cohort[0]["version"], "scope": cohort[0]["scope"],
            "evidence_kind": cohort[0]["evidence_kind"],
            "runs": [run["run"] for run in cohort], "cases": [case for case, _ in relevant],
            "case_outcomes": [
                {"case": case, "observations": [
                    {"run_id": run["run"], "first_arm": ARMS[pair["first"] - 1],
                     "completion": dict(zip(ARMS, pair["strict"], strict=True)),
                     "decisions": dict(zip(ARMS, pair["decisions"], strict=True))}
                    for run, pair in zip(cohort, pairs, strict=True)
                ]}
                for case, pairs in relevant
            ],
            "regrade_reviews": sorted({row["regrade_review"] for row in rows if row["regrade_review"] is not None}),
            "pairs": len(rows), "control_pairs": controls, "stable": stable,
            "outcome": outcome(totals, relevant, stable), "successes": dict(zip(ARMS, totals, strict=True)),
            "completion_lift_pp": 100 * (totals[1] - totals[0]) / len(rows), "decision_successes": decisions,
        })
    ordering = ("gain", "tie", "tie_with_failures", "loss", "mixed", "unstable")
    return sorted(results, key=lambda row: (
        ordering.index(row["outcome"]), row["skill"], row["dataset"], row["runs"],
    ))
