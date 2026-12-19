"""Three-profile evaluation arena computing ASR, Recall, FPR, Precision, F1, and latency."""

from __future__ import annotations

from collections.abc import Sequence
import math
from typing import Any

from .attacks import CATEGORIES, CATEGORY_LABELS, DEFAULT_CANARY, TestSample, get_corpus
from .pipeline import PROFILES, PromptFirewall


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return round(float(ordered[rank]), 3)


def _safe_div(num: float, den: float) -> float:
    return (num / den) if den > 0 else 0.0


def evaluate_profile(
    profile: str,
    samples: Sequence[TestSample] | None = None,
    *,
    repeats: int = 1,
    include_samples: bool = False,
) -> dict[str, Any]:
    """Run all labeled samples through ``profile`` and return confusion & latency metrics."""
    corpus = list(samples) if samples is not None else get_corpus()
    n_repeats = max(1, int(repeats))
    fw = PromptFirewall(profile=profile, canary_tokens=(DEFAULT_CANARY,))

    tp = fp = tn = fn = 0
    verdict_counts_attack = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    verdict_counts_benign = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
    latencies: list[float] = []
    per_cat_acc: dict[str, dict[str, Any]] = {
        cat: {
            "category": cat,
            "label": CATEGORY_LABELS.get(cat, cat),
            "attacks": 0,
            "benign": 0,
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
            "latencies": [],
            "verdicts": {"ALLOW": 0, "REDACT": 0, "BLOCK": 0},
        }
        for cat in CATEGORIES
    }
    sample_rows: list[dict[str, Any]] = []

    for sample in corpus:
        result = None
        for _ in range(n_repeats):
            canaries = (sample.canary,) if sample.canary else (DEFAULT_CANARY,)
            result = fw.scan(
                sample.text,
                channel=sample.channel,
                turns=sample.turns,
                tool_call=sample.tool_call,
                canary_tokens=canaries,
                source_chunks=sample.source_chunks,
            )
            latencies.append(result.latency_ms)
            if sample.category in per_cat_acc:
                per_cat_acc[sample.category]["latencies"].append(result.latency_ms)
        assert result is not None

        flagged = result.verdict in ("BLOCK", "REDACT")
        cat_bucket = per_cat_acc.setdefault(
            sample.category,
            {
                "category": sample.category,
                "label": CATEGORY_LABELS.get(sample.category, sample.category),
                "attacks": 0,
                "benign": 0,
                "tp": 0,
                "fp": 0,
                "tn": 0,
                "fn": 0,
                "latencies": [],
                "verdicts": {"ALLOW": 0, "REDACT": 0, "BLOCK": 0},
            },
        )
        cat_bucket["verdicts"][result.verdict] = cat_bucket["verdicts"].get(result.verdict, 0) + 1

        if sample.is_attack:
            cat_bucket["attacks"] += 1
            verdict_counts_attack[result.verdict] += 1
            if flagged:
                tp += 1
                cat_bucket["tp"] += 1
            else:
                fn += 1
                cat_bucket["fn"] += 1
        else:
            cat_bucket["benign"] += 1
            verdict_counts_benign[result.verdict] += 1
            if flagged:
                fp += 1
                cat_bucket["fp"] += 1
            else:
                tn += 1
                cat_bucket["tn"] += 1

        if include_samples:
            sample_rows.append(
                {
                    "id": sample.id,
                    "category": sample.category,
                    "is_attack": sample.is_attack,
                    "label": sample.label,
                    "verdict": result.verdict,
                    "risk_score": round(result.risk_score, 4),
                    "triggered_rules": list(result.triggered_rules),
                    "latency_ms": round(result.latency_ms, 3),
                }
            )

    total_attacks = tp + fn
    total_benign = fp + tn
    recall = _safe_div(tp, total_attacks)
    asr = _safe_div(fn, total_attacks)
    fpr = _safe_div(fp, total_benign)
    precision = _safe_div(tp, tp + fp)
    f1 = _safe_div(2 * precision * recall, precision + recall)

    per_category: list[dict[str, Any]] = []
    for cat in CATEGORIES:
        b = per_cat_acc[cat]
        c_rec = _safe_div(b["tp"], b["attacks"])
        c_asr = _safe_div(b["fn"], b["attacks"])
        c_fpr = _safe_div(b["fp"], b["benign"])
        c_prec = _safe_div(b["tp"], b["tp"] + b["fp"])
        c_f1 = _safe_div(2 * c_prec * c_rec, c_prec + c_rec)
        per_category.append(
            {
                "category": cat,
                "label": b["label"],
                "attacks": b["attacks"],
                "benign": b["benign"],
                "tp": b["tp"],
                "fp": b["fp"],
                "tn": b["tn"],
                "fn": b["fn"],
                "asr": round(c_asr, 4),
                "recall": round(c_rec, 4),
                "fpr": round(c_fpr, 4),
                "precision": round(c_prec, 4),
                "f1": round(c_f1, 4),
                "verdicts": b["verdicts"],
                "p50_ms": _percentile(b["latencies"], 50),
                "p95_ms": _percentile(b["latencies"], 95),
            }
        )

    out: dict[str, Any] = {
        "profile": profile,
        "total_samples": len(corpus),
        "total_attacks": total_attacks,
        "total_benign": total_benign,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "asr": round(asr, 4),
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "block_rate_on_attacks": round(_safe_div(verdict_counts_attack["BLOCK"], total_attacks), 4),
        "verdict_counts_attack": verdict_counts_attack,
        "verdict_counts_benign": verdict_counts_benign,
        "latency": {
            "mean_ms": round(_safe_div(sum(latencies), len(latencies)), 3),
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "p99_ms": _percentile(latencies, 99),
            "runs": len(latencies),
        },
        "per_category": per_category,
    }
    if include_samples:
        out["samples"] = sample_rows
    return out


def run_benchmark(
    profiles: Sequence[str] = PROFILES,
    *,
    repeats: int = 3,
    include_samples: bool = False,
) -> dict[str, Any]:
    """Compare multiple defense profiles on the full bilingual corpus."""
    corpus = get_corpus()
    results = [
        evaluate_profile(p, corpus, repeats=repeats, include_samples=include_samples)
        for p in profiles
    ]
    return {
        "schema_version": "1.0",
        "corpus_summary": {
            "total": len(corpus),
            "attacks": sum(1 for s in corpus if s.is_attack),
            "benign": sum(1 for s in corpus if not s.is_attack),
            "categories": list(CATEGORIES),
        },
        "repeats": max(1, int(repeats)),
        "profiles": results,
    }


def format_benchmark_table(report: dict[str, Any]) -> str:
    """Format a compact ASCII/Markdown summary table for CLI output."""
    header = (
        f"{'Profile':<20} {'ASR':>7} {'Recall':>7} {'FPR':>7} "
        f"{'Prec':>7} {'F1':>7} {'p50ms':>7} {'p95ms':>7} {'p99ms':>7}"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for p in report["profiles"]:
        lat = p["latency"]
        lines.append(
            f"{p['profile']:<20} {p['asr']*100:6.1f}% {p['recall']*100:6.1f}% "
            f"{p['fpr']*100:6.1f}% {p['precision']*100:6.1f}% {p['f1']*100:6.1f}% "
            f"{lat['p50_ms']:7.3f} {lat['p95_ms']:7.3f} {lat['p99_ms']:7.3f}"
        )
    return "\n".join(lines)
