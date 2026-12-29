"""Deterministic, held-out qualification of literal static capability rules.

Models are sets of marker tokens, not executable code. Never auto-publishes a
candidate; even a passing synthetic benchmark is only a review gate.
"""
from __future__ import annotations
from collections import Counter
from .taxonomy import STATIC_RULES, GROUPS

MAX_CASES = 2000
MAX_SAMPLE = 4096
MAX_TOKEN = 80


def fixtures():
    # Synthetic source literals, no actual sensitive values or OS calls.
    # Train and holdout fixtures are deliberately distinct and deterministic.
    for group, tokens in STATIC_RULES.items():
        yield {"split": "train", "category": group, "sample": tokens[0] + b" synthetic fixture", "positive": True}
        yield {"split": "holdout", "category": group, "sample": b"synthetic sample::" + tokens[-1], "positive": True}
        yield {"split": "train", "category": group, "sample": b"unrelated documentation", "positive": False}
        yield {"split": "holdout", "category": group, "sample": b"ordinary styling and title", "positive": False}
        # A negative static token mention (e.g. documentation) illustrates that
        # a lexical scanner cannot prove native collection or a call site.
        yield {"split": "holdout", "category": group, "sample": b"string containing unrelated " + tokens[0], "positive": True}
    # Additional public marker vocabulary establishes a non-perfect baseline.
    # Holdout contexts differ from training contexts; this is still a synthetic
    # benchmark, with known limitations and no evidence of real surveillance.
    for group, tokens in PROPOSAL_VOCABULARY.items():
        for token in tokens:
            yield {"split": "train", "category": group, "sample": b"synthetic marker " + token, "positive": True}
            yield {"split": "holdout", "category": group, "sample": b"synthetic separate context: " + token + b";", "positive": True}
    # Explicit negatives ensure a rule matching broad substrings fails.
    for group in STATIC_RULES:
        yield {"split": "holdout", "category": group, "sample": b"app config data session runtime system network", "positive": False}


def metrics(rules, cases, split):
    counts = Counter({k: 0 for k in ("tp", "tn", "fp", "fn")})
    subgroup = {}
    for case in cases:
        if case["split"] != split:
            continue
        category = case["category"]
        present = any(token in case["sample"] for token in rules.get(category, ()))
        label = case["positive"]
        key = "tp" if present and label else "fp" if present else "fn" if label else "tn"
        counts[key] += 1
        subgroup.setdefault(category, Counter())[key] += 1
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))
    return {**counts, "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "per_category": {k: {key: data[key] for key in ("tp", "tn", "fp", "fn")}
                              for k, data in sorted(subgroup.items())}}


def candidate_rules(candidate):
    if not isinstance(candidate, dict) or set(candidate) != {"schema", "rules"} or candidate["schema"] != "umber-finch.static-rule-candidate/v1":
        raise ValueError("invalid candidate")
    raw = candidate["rules"]
    if not isinstance(raw, dict) or set(raw) - GROUPS.keys():
        raise ValueError("invalid categories")
    result = {}
    for category, tokens in raw.items():
        if not isinstance(tokens, list) or not 1 <= len(tokens) <= 32:
            raise ValueError("invalid token list")
        values = []
        for token in tokens:
            if not isinstance(token, str) or not 4 <= len(token) <= MAX_TOKEN or not token.isascii() or any(not 32 <= ord(c) < 127 for c in token):
                raise ValueError("invalid literal token")
            values.append(token.encode("ascii"))
        result[category] = tuple(sorted(set(values)))
    return result


def qualify(candidate=None, cases=None):
    cases = list(fixtures() if cases is None else cases)
    if not 1 <= len(cases) <= MAX_CASES:
        raise ValueError("invalid corpus size")
    for case in cases:
        if set(case) != {"split", "category", "sample", "positive"} or case["split"] not in {"train", "holdout"} or case["category"] not in GROUPS or type(case["positive"]) is not bool or not isinstance(case["sample"], bytes) or len(case["sample"]) > MAX_SAMPLE:
            raise ValueError("invalid fixture")
    # User proposals may add/replace one or more category rule sets, but cannot
    # mutate the active scanner. The gate compares both splits and each category.
    proposed = dict(STATIC_RULES)
    if candidate is not None:
        proposed.update(candidate_rules(candidate))
    baseline = {split: metrics(STATIC_RULES, cases, split) for split in ("train", "holdout")}
    challenger = {split: metrics(proposed, cases, split) for split in ("train", "holdout")}
    reasons = []
    for split in ("train", "holdout"):
        b, c = baseline[split], challenger[split]
        if b["tp"] + b["fn"] == 0 or b["tn"] + b["fp"] == 0:
            reasons.append(split + ": insufficient labels")
        for category, row in b["per_category"].items():
            if row["tp"] + row["fn"] == 0 or row["tn"] + row["fp"] == 0:
                reasons.append(split + ": insufficient labels:" + category)
            alt = c["per_category"][category]
            if alt["fp"] > row["fp"] or alt["fn"] > row["fn"]:
                reasons.append(split + ": regression:" + category)
    h_b, h_c = baseline["holdout"], challenger["holdout"]
    improved = h_c["fp"] + h_c["fn"] < h_b["fp"] + h_b["fn"]
    if candidate is not None and not improved:
        reasons.append("no demonstrated holdout improvement")
    return {"schema": "umber-finch.rule-qualification/v1", "cases": len(cases),
            "baseline": baseline, "candidate": challenger,
            "gate": "review_eligible" if candidate is not None and not reasons else "baseline_only" if candidate is None and not reasons else "rejected",
            "reasons": reasons, "active_rules_changed": False,
            "scope": "synthetic lexical marker recognition; not detection of actual surveillance"}

# Analyst-curated public source-code vocabulary, not values harvested from hosts.
# Proposals can only select these literals and never modify installed rules.
PROPOSAL_VOCABULARY = {
    "device_identity": (b"hardwareProfileId",),
    "hardware": (b"graphicsDriverVersion",),
    "network": (b"proxyResolution",),
}


def propose():
    cases = list(fixtures())
    candidate = dict(STATIC_RULES)
    selected = []
    for group, tokens in sorted(PROPOSAL_VOCABULARY.items()):
        for token in tokens:
            old = metrics(candidate, cases, "train")
            trial = dict(candidate)
            trial[group] = tuple(sorted(set(trial[group]) | {token}))
            new = metrics(trial, cases, "train")
            if new["fp"] <= old["fp"] and new["fn"] < old["fn"]:
                candidate = trial
                selected.append((group, token.decode("ascii")))
    proposal = {"schema": "umber-finch.static-rule-candidate/v1",
                "rules": {k: [item.decode() for item in v] for k, v in candidate.items() if v != STATIC_RULES[k]}}
    return {"proposal": proposal, "selected_public_markers": [{"category": k, "marker": v} for k, v in selected],
            "qualification": qualify(proposal, cases),
            "automatic_promotion": False}
