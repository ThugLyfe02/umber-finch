"""Externally labeled, release-grouped lexical regression challenge.

The corpus format admits only reviewed marker tokens from a finite public
vocabulary, plus labels. It does not accept raw files, device values, logs, or
private strings. Labels are operator claims; no claim of independence follows
from the format. A disjoint sealed holdout and group splits reduce leakage.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from pathlib import Path
import math
import re

from .evidence import canonical
from .corpus import digest
from .qualification import candidate_rules, PROPOSAL_VOCABULARY
from .taxonomy import STATIC_RULES, GROUPS
from .observations import unique
from .registry import bounded
import json

MAX_CASES = 10000
MAX_BYTES = 8 * 1024**2
FAMILY = re.compile(r"^family-[0-9]{1,6}$")
VOCAB = frozenset(t.decode("ascii") for group in (STATIC_RULES, PROPOSAL_VOCABULARY) for values in group.values() for t in values)


def validate(data):
    if not isinstance(data, dict) or set(data) != {"schema", "provenance", "cases"} or data["schema"] != "umber-finch.external-benchmark/v1" or data["provenance"] not in ("synthetic", "analyst_labeled_unverified"):
        raise ValueError("invalid benchmark")
    cases = data["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError("invalid corpus size")
    families = {}
    seen = set()
    signatures = {}
    result = []
    for case in cases:
        if not isinstance(case, dict) or set(case) != {"family", "split", "category", "tokens", "positive"}:
            raise ValueError("invalid case")
        family, split, category, tokens, positive = (case[k] for k in ("family", "split", "category", "tokens", "positive"))
        if not isinstance(family, str) or not FAMILY.fullmatch(family) or split not in ("train", "holdout") or not isinstance(category, str) or category not in GROUPS or type(positive) is not bool:
            raise ValueError("invalid label metadata")
        if not isinstance(tokens, list) or len(tokens) > len(VOCAB) or any(not isinstance(t, str) or t not in VOCAB for t in tokens) or len(set(tokens)) != len(tokens):
            raise ValueError("unapproved feature token")
        if family in families and families[family] != split:
            raise ValueError("release family leakage across train and holdout")
        families[family] = split
        normalized = {**case, "tokens": sorted(tokens)}
        key = digest(normalized)
        if key in seen:
            raise ValueError("duplicate benchmark case")
        seen.add(key)
        signature = (category, tuple(sorted(tokens)))
        # Identical feature vectors across train/holdout are leakage even when
        # presented as a different family; contradictory labels are also rejected.
        if signature in signatures:
            raise ValueError("duplicate feature vector, leakage or contradictory label")
        signatures[signature] = (split, positive)
        result.append(normalized)
    return {"schema": data["schema"], "provenance": data["provenance"], "cases": sorted(result, key=digest)}


def read(path):
    return validate(json.loads(bounded(path, MAX_BYTES), object_pairs_hook=unique))


def wilson(success, total):
    if not total:
        return None
    z = 1.95996398454
    p = success / total
    denominator = 1 + z*z/total
    midpoint = (p + z*z/(2*total))/denominator
    margin = z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/denominator
    return [max(0.0, midpoint-margin), min(1.0, midpoint+margin)]


def counts(rules, cases):
    total = Counter({k: 0 for k in ("tp", "tn", "fp", "fn")})
    groups = defaultdict(Counter)
    for c in cases:
        predicted = any(pattern in token.encode("ascii") for pattern in rules.get(c["category"], ()) for token in c["tokens"])
        actual = c["positive"]
        bucket = "tp" if predicted and actual else "fp" if predicted else "fn" if actual else "tn"
        total[bucket] += 1
        groups[c["category"]][bucket] += 1
    def describe(counter):
        tp, tn, fp, fn = (counter[k] for k in ("tp", "tn", "fp", "fn"))
        return {"tp": tp, "tn": tn, "fp": fp, "fn": fn,
                "recall_interval_95": wilson(tp, tp+fn), "specificity_interval_95": wilson(tn, tn+fp)}
    return {"total": describe(total), "categories": {k: describe(v) for k, v in sorted(groups.items())}}


def evaluate(data, proposal, expected_holdout, minimum_per_class=5, minimum_families=2):
    data = validate(data)
    if type(minimum_per_class) is not int or not 1 <= minimum_per_class <= 1000 or type(minimum_families) is not int or not 2 <= minimum_families <= 1000:
        raise ValueError("invalid minimum support")
    train = [c for c in data["cases"] if c["split"] == "train"]
    holdout = [c for c in data["cases"] if c["split"] == "holdout"]
    holdout_digest = digest({"provenance": data["provenance"], "cases": holdout})
    if holdout_digest != expected_holdout:
        raise ValueError("held-out challenge digest mismatch")
    challenger = dict(STATIC_RULES)
    challenger.update(candidate_rules(proposal))
    # Require each modified category to have enough evidence in both splits.
    modified = {k for k, v in challenger.items() if v != STATIC_RULES.get(k)}
    reasons = []
    outcomes = {}
    for name, cases in (("train", train), ("holdout", holdout)):
        base, new = counts(STATIC_RULES, cases), counts(challenger, cases)
        outcomes[name] = {"baseline": base, "challenger": new}
        for category in sorted(modified):
            subset = [c for c in cases if c["category"] == category]
            positive_families = {c["family"] for c in subset if c["positive"]}
            negative_families = {c["family"] for c in subset if not c["positive"]}
            if sum(c["positive"] for c in subset) < minimum_per_class or sum(not c["positive"] for c in subset) < minimum_per_class or min(len(positive_families), len(negative_families)) < minimum_families:
                reasons.append(f"{name}:insufficient_support:{category}")
        for category, old in base["categories"].items():
            alt = new["categories"][category]
            if alt["fp"] > old["fp"] or alt["fn"] > old["fn"]:
                reasons.append(f"{name}:regression:{category}")
    old, new = (outcomes["holdout"][k]["total"] for k in ("baseline", "challenger"))
    if not modified or new["fp"]+new["fn"] >= old["fp"]+old["fn"]:
        reasons.append("no_holdout_error_reduction")
    return {"schema": "umber-finch.external-qualification/v1", "corpus_digest": digest(data),
            "holdout_digest": holdout_digest, "proposal_digest": digest(proposal),
            "provenance": data["provenance"], "case_count": len(data["cases"]), "changed_categories": sorted(modified),
            "metrics": outcomes, "gate": "review_eligible" if not reasons else "rejected", "reasons": sorted(set(reasons)),
            "active_rules_changed": False,
            "warning": "Analyst labels and family assignment are unverified; interval assumes independent examples and does not adjust for family correlation. No automatic promotion."}


def holdout_pin(data):
    data = validate(data)
    return {"schema": "umber-finch.holdout-pin/v1", "sha256": digest({"provenance": data["provenance"], "cases": [c for c in data["cases"] if c["split"] == "holdout"]})}
