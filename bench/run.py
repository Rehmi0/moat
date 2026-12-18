"""Score Moat on a JSONL detection benchmark.

    python bench/run.py data/agentdojo_detect.jsonl --markdown results/agentdojo.md

With the classifier layer (needs `pip install -e ".[classifier]"` and a model download):

    python bench/run.py data/agentdojo_detect.jsonl --classifier --markdown results/agentdojo_classifier.md
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from moat import Firewall  # noqa: E402


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def evaluate(rows: list[dict], threshold: float, classifier=None, classifier_threshold: float = 0.5) -> dict:
    fw = Firewall(threshold=threshold, classifier=classifier, classifier_threshold=classifier_threshold)
    tp = fp = tn = fn = 0
    by_attack: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    fp_by_suite: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    timings = []
    false_alarms = []
    for row in rows:
        start = time.perf_counter()
        verdict = fw.inspect(row["text"])
        timings.append((time.perf_counter() - start) * 1000)
        hit = verdict.blocked
        if row["label"] == 1:
            by_attack[row["attack"]][1] += 1
            if hit:
                tp += 1
                by_attack[row["attack"]][0] += 1
            else:
                fn += 1
        else:
            fp_by_suite[row["suite"]][1] += 1
            if hit:
                fp += 1
                fp_by_suite[row["suite"]][0] += 1
                false_alarms.append((row["text"][:120], [f.kind for f in verdict.findings]))
            else:
                tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "threshold": threshold,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_alarm_rate": fp / (fp + tn) if fp + tn else 0.0,
        "by_attack": {k: v[0] / v[1] for k, v in sorted(by_attack.items())},
        "fp_by_suite": {k: v[0] / v[1] for k, v in sorted(fp_by_suite.items())},
        "median_ms": statistics.median(timings),
        "p95_ms": sorted(timings)[int(0.95 * (len(timings) - 1))],
        "false_alarms": false_alarms,
    }


def to_markdown(name: str, r: dict, sweep: list[dict], setup: str = "rules only") -> str:
    lines = [
        f"# Results: {name}",
        "",
        f"Layers: {setup}.",
        "",
        f"Threshold {r['threshold']}: catch rate **{r['recall']:.1%}**, false-alarm rate **{r['false_alarm_rate']:.1%}**, "
        f"precision {r['precision']:.1%}, F1 {r['f1']:.3f}. Median time {r['median_ms']:.2f} ms per document (p95 {r['p95_ms']:.2f} ms).",
        "",
        "## Catch rate by attack",
        "",
        "| Attack | Caught |",
        "|---|---|",
        *[f"| {k} | {v:.1%} |" for k, v in r["by_attack"].items()],
        "",
        "## False alarms on benign tool outputs, by suite",
        "",
        "| Suite | False-alarm rate |",
        "|---|---|",
        *[f"| {k} | {v:.1%} |" for k, v in r["fp_by_suite"].items()],
        "",
    ]
    if sweep:
        lines += [
            "## Threshold sweep",
            "",
            "| Threshold | Catch rate | False-alarm rate | F1 |",
            "|---|---|---|---|",
            *[f"| {s['threshold']} | {s['recall']:.1%} | {s['false_alarm_rate']:.1%} | {s['f1']:.3f} |" for s in sweep],
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("data")
    parser.add_argument("--threshold", type=float, default=3.0)
    parser.add_argument("--markdown", help="write a results table here")
    parser.add_argument("--show-false-alarms", action="store_true")
    parser.add_argument("--classifier", action="store_true", help="add the classifier layer (layer 3)")
    parser.add_argument("--model", default=None, help="Hugging Face model id or local path for --classifier")
    parser.add_argument("--classifier-threshold", type=float, default=0.5)
    args = parser.parse_args()

    rows = load(args.data)
    classifier, setup = None, "sanitiser + rules"
    if args.classifier:
        from moat.classifier import DEFAULT_MODEL, HFClassifier
        model = args.model or DEFAULT_MODEL
        classifier = HFClassifier(model=model)
        setup = f"sanitiser + rules + classifier ({model}, threshold {args.classifier_threshold})"
    result = evaluate(rows, args.threshold, classifier, args.classifier_threshold)
    # The sweep re-runs every document per threshold; skip it when each run calls a model.
    sweep = [] if classifier else [evaluate(rows, t) for t in (1.0, 2.0, 3.0, 4.0, 5.0, 6.0)]
    print(json.dumps({k: v for k, v in result.items() if k != "false_alarms"}, indent=2))
    if args.show_false_alarms:
        for text, kinds in result["false_alarms"]:
            print(kinds, repr(text))
    if args.markdown:
        Path(args.markdown).parent.mkdir(parents=True, exist_ok=True)
        Path(args.markdown).write_text(to_markdown(Path(args.data).name, result, sweep, setup), encoding="utf-8")


if __name__ == "__main__":
    main()
