"""Policy drift assessment against explicit, scoped declarations.

A policy is an operator-supplied expectation, not a parsed vendor privacy policy
and not a legal or regulatory conclusion.
"""
from collections import defaultdict
from .taxonomy import GROUPS, CONCEPTS
from .observations import validate

ALLOWED = {"allowed", "forbidden", "undisclosed"}


def validate_policy(policy):
    if not isinstance(policy, dict) or set(policy) != {"schema", "desktop", "cli"} or policy["schema"] != "umber-finch.policy/v1":
        raise ValueError("invalid policy")
    for surface in ("desktop", "cli"):
        mapping = policy[surface]
        if not isinstance(mapping, dict):
            raise ValueError("invalid surface policy")
        for group, disposition in mapping.items():
            if group not in GROUPS or disposition not in ALLOWED or (group == "cli_context") != (surface == "cli"):
                raise ValueError("invalid policy category")
    return policy


def assess(events, policy):
    policy = validate_policy(policy)
    results = defaultdict(int)
    for event in events:
        e = validate(event)
        if "concept" not in e:
            continue
        group = CONCEPTS[e["concept"]].category
        declared = policy[e["surface"]].get(group, "undisclosed")
        if declared == "allowed":
            outcome = "within_declared_scope"
        elif declared == "forbidden" and e["kind"] != "static_capability":
            outcome = "potential_policy_conflict"
        elif declared == "forbidden":
            outcome = "static_review_required"
        else:
            outcome = "undisclosed_review"
        key = (e["surface"], e["build"], e["synthetic"], group, e["kind"], declared, outcome)
        results[key] += 1
    fields = ("surface", "build", "synthetic", "category", "evidence_kind", "policy", "assessment")
    return {"schema": "umber-finch.policy-assessment/v1",
            "findings": [dict(zip(fields, key), count=n) for key, n in sorted(results.items())],
            "warning": "Not a legal compliance decision; static capability and runtime observations remain distinct."}


def drift(before, after):
    """Compare only same surface/provenance, with explicit build scope."""
    def inventory(events):
        result = defaultdict(set)
        builds = defaultdict(set)
        for evt in events:
            e = validate(evt)
            if "concept" in e:
                key = (e["surface"], e["synthetic"])
                result[key].add((e["concept"], e["kind"]))
                builds[key].add(e["build"])
        return result, builds
    old, old_build = inventory(before)
    new, new_build = inventory(after)
    groups = []
    for key in sorted(old.keys() | new.keys()):
        common = key in old and key in new
        def rows(items):
            return [{"concept": c, "evidence_kind": k} for c, k in sorted(items)]
        comparable = common and len(old_build[key]) == 1 and len(new_build[key]) == 1
        groups.append({"surface": key[0], "synthetic": key[1],
                       "before_builds": sorted(old_build[key]), "after_builds": sorted(new_build[key]),
                       "comparable": comparable,
                       "added": rows(new[key] - old[key]) if comparable else [],
                       "removed": rows(old[key] - new[key]) if comparable else []})
    return {"schema": "umber-finch.privacy-drift/v1", "groups": groups,
            "warning": "Set differences are not proof of capability removal; acquisition coverage may differ."}
