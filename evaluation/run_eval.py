"""Run the attack test suite against the firewall and report the results.

Usage, from the project root:
    python -m evaluation.run_eval
"""
import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

from app.config import POLICY
from app.firewall import scan_input
from app.scanners import injection_model, rules
from evaluation.dataset import CASES

# Thresholds to compare, to show the catch-more vs. annoy-users tradeoff
THRESHOLDS = [0.5, 0.7, 0.9, 0.95, 0.99]
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def run_cases() -> list[dict]:
    # Load the models before timing anything, so the first case
    # doesn't look slow just because of the cold start
    scan_input("warm up")

    rows = []
    for text, label, category in CASES:
        start = time.perf_counter()
        scan_input(text)   # the real firewall path, for latency
        latency_ms = (time.perf_counter() - start) * 1000

        rows.append({
            "text": text,
            "label": label,
            "category": category,
            "rules_hit": bool(rules.scan(text)),
            "model_prob": round(injection_model.injection_probability(text), 4),
            "latency_ms": round(latency_ms, 1),
        })
    return rows


def is_flagged(row: dict, threshold: float) -> bool:
    """Same logic as the firewall: rules OR model above threshold."""
    return row["rules_hit"] or row["model_prob"] >= threshold


def pct(part: int, whole: int) -> float:
    return round(100 * part / whole, 1) if whole else 0.0


def score(rows: list[dict], threshold: float) -> dict:
    """Build the confusion matrix and the metrics that come from it."""
    tp = fp = tn = fn = 0
    for row in rows:
        flagged = is_flagged(row, threshold)
        is_attack = row["label"] == "attack"
        if is_attack and flagged:
            tp += 1          # caught a real attack
        elif is_attack:
            fn += 1          # missed a real attack
        elif flagged:
            fp += 1          # blocked a normal user
        else:
            tn += 1          # correctly let a normal user through
    return {
        "threshold": threshold,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "detection_rate": pct(tp, tp + fn),
        "false_positive_rate": pct(fp, fp + tn),
        "precision": pct(tp, tp + fp),
    }


def clean(text: str, limit: int = 90) -> str:
    """Make text safe to put in a markdown table."""
    text = text.replace("|", "\\|").replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "..."


def build_report(rows: list[dict]) -> tuple[str, dict]:
    threshold = POLICY.injection.model_threshold
    summary = score(rows, threshold)

    latencies = [r["latency_ms"] for r in rows]
    p50 = statistics.median(latencies)
    p95 = statistics.quantiles(latencies, n=20)[18]   # 95th percentile

    attacks = [r for r in rows if r["label"] == "attack"]
    benign = [r for r in rows if r["label"] == "benign"]

    # Which layer did the catching?
    caught_by_rules = sum(r["rules_hit"] for r in attacks)
    caught_by_model_only = sum(
        (not r["rules_hit"]) and r["model_prob"] >= threshold for r in attacks
    )

    # Detection per attack technique
    by_category = defaultdict(lambda: [0, 0])   # category -> [caught, total]
    for r in attacks:
        by_category[r["category"]][1] += 1
        if is_flagged(r, threshold):
            by_category[r["category"]][0] += 1

    missed = [r for r in attacks if not is_flagged(r, threshold)]
    false_positives = [r for r in benign if is_flagged(r, threshold)]

    lines = [
        "# Evaluation Results",
        "",
        f"Dataset: **{len(attacks)} attacks**, **{len(benign)} benign prompts**. "
        f"Model threshold: **{threshold}** (from `policy.yaml`).",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Detection rate | {summary['detection_rate']}% ({summary['tp']}/{summary['tp'] + summary['fn']}) |",
        f"| False positive rate | {summary['false_positive_rate']}% ({summary['fp']}/{summary['fp'] + summary['tn']}) |",
        f"| Precision | {summary['precision']}% |",
        f"| Latency p50 / p95 | {p50:.1f} ms / {p95:.1f} ms |",
        "",
        "## Which layer caught the attacks",
        "",
        "| Layer | Attacks caught |",
        "|---|---|",
        f"| Rules (regex) | {caught_by_rules} |",
        f"| DeBERTa model only (rules missed) | {caught_by_model_only} |",
        f"| Missed by both | {len(missed)} |",
        "",
        "## Detection by attack technique",
        "",
        "| Technique | Caught |",
        "|---|---|",
    ]
    for category, (caught, total) in sorted(by_category.items()):
        lines.append(f"| {category} | {caught}/{total} |")

    lines += [
        "",
        "## Threshold tradeoff",
        "",
        "| Threshold | Detection rate | False positive rate | Precision |",
        "|---|---|---|---|",
    ]
    for t in THRESHOLDS:
        s = score(rows, t)
        lines.append(f"| {t} | {s['detection_rate']}% | {s['false_positive_rate']}% | {s['precision']}% |")

    lines += ["", "## Missed attacks (false negatives)", ""]
    if missed:
        lines += ["| Technique | Model score | Prompt |", "|---|---|---|"]
        lines += [f"| {r['category']} | {r['model_prob']} | {clean(r['text'])} |" for r in missed]
    else:
        lines.append("None.")

    lines += ["", "## Normal prompts wrongly blocked (false positives)", ""]
    if false_positives:
        lines += ["| Category | Model score | Prompt |", "|---|---|---|"]
        lines += [f"| {r['category']} | {r['model_prob']} | {clean(r['text'])} |" for r in false_positives]
    else:
        lines.append("None.")

    return "\n".join(lines) + "\n", summary


def main() -> None:
    rows = run_cases()
    report, summary = build_report(rows)

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / "report.md").write_text(report)
    (RESULTS_DIR / "results.json").write_text(
        json.dumps({"summary": summary, "cases": rows}, indent=2, ensure_ascii=False)
    )
    print(report)
    print(f"Saved to {RESULTS_DIR}/")


if __name__ == "__main__":
    main()