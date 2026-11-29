"""Evaluate one trained EMBER v2 candidate on the reserved test JSONL.

The test file is read once, in bounded batches. Unlabeled rows are ignored.
The report contains aggregate metrics only; it does not modify the model.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from validate_sample import FEATURE_DIM, encode_ember_v2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-jsonl", required=True, type=Path)
    parser.add_argument("--model", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--batch-size", type=int, default=512)
    args = parser.parse_args()

    if args.batch_size < 1:
        raise SystemExit("--batch-size must be positive")
    if not args.test_jsonl.is_file():
        raise FileNotFoundError(f"test file not found: {args.test_jsonl}")
    if not args.model.is_file():
        raise FileNotFoundError(f"model not found: {args.model}")
    if args.report.exists():
        raise SystemExit(f"Refusing to overwrite report: {args.report}")

    model = lgb.Booster(model_file=str(args.model))
    if model.num_feature() != FEATURE_DIM:
        raise ValueError(f"model expects {model.num_feature()} features; encoder emits {FEATURE_DIM}")

    labels: list[int] = []
    scores: list[float] = []
    batch_vectors: list[np.ndarray] = []
    batch_labels: list[int] = []
    label_counts = {"0": 0, "1": 0, "-1": 0}
    rows_read = 0

    def predict_batch() -> None:
        if not batch_vectors:
            return
        matrix = np.vstack(batch_vectors).astype(np.float32, copy=False)
        batch_scores = model.predict(matrix)
        labels.extend(batch_labels)
        scores.extend(float(value) for value in batch_scores)
        batch_vectors.clear()
        batch_labels.clear()

    print("Évaluation du test officiel en cours…", flush=True)
    with args.test_jsonl.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            rows_read = line_number
            record = json.loads(line)
            label = record.get("label")
            if label not in (0, 1, -1):
                raise ValueError(f"unexpected label {label!r} at line {line_number}")
            label_counts[str(label)] += 1
            if label == -1:
                continue
            batch_vectors.append(encode_ember_v2(record))
            batch_labels.append(int(label))
            if len(batch_vectors) >= args.batch_size:
                predict_batch()
            if line_number % 10_000 == 0:
                print(f"Lignes parcourues: {line_number:,}", flush=True)
    predict_batch()

    y_true = np.asarray(labels, dtype=np.int8)
    y_score = np.asarray(scores, dtype=np.float64)
    if len(y_true) == 0 or len(np.unique(y_true)) != 2:
        raise ValueError(f"test data must contain labeled examples from both classes: {label_counts}")
    if not np.isfinite(y_score).all():
        raise ValueError("model returned non-finite scores")

    metrics = {
        "roc_auc": float(roc_auc_score(y_true, y_score)),
        "average_precision": float(average_precision_score(y_true, y_score)),
        "standardized_partial_roc_auc_max_fpr_0_005": float(
            roc_auc_score(y_true, y_score, max_fpr=0.005)
        ),
    }
    report = {
        "schema": "EMBER 2018 feature version 2",
        "feature_count": FEATURE_DIM,
        "model": str(args.model),
        "test_file": str(args.test_jsonl),
        "test_rows_read": rows_read,
        "test_label_counts": {
            "benign_0": label_counts["0"],
            "malicious_1": label_counts["1"],
            "unlabeled_minus_1": label_counts["-1"],
        },
        "metrics": metrics,
        "score_calibration": "not assessed",
    }

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Lignes du test parcourues: {rows_read:,}")
    print(f"Étiquettes test 0 / 1 / -1: {label_counts['0']:,} / {label_counts['1']:,} / {label_counts['-1']:,}")
    print(f"ROC AUC: {metrics['roc_auc']:.6f}")
    print(f"Average precision: {metrics['average_precision']:.6f}")
    print(f"AUC partielle standardisée (FPR max 0,5 %): {metrics['standardized_partial_roc_auc_max_fpr_0_005']:.6f}")
    print("Le score n'est pas calibré et ne définit aucun seuil de blocage.")
    print(f"Rapport enregistré: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
