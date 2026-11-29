"""Train a small, resource-bounded EMBER v2 smoke model.

This is a pipeline check, not a production model or a final evaluation.
It collects a bounded number of labeled records from the supplied training
shards, skips unlabeled rows, deduplicates by SHA-256, and deterministically
splits by hash.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from validate_sample import encode_ember_v2


def load_balanced_records(
    paths: list[Path], per_class: int
) -> tuple[dict[int, list[tuple[str, dict]]], collections.Counter[str]]:
    records: dict[int, list[tuple[str, dict]]] = {0: [], 1: []}
    scanned: collections.Counter[str] = collections.Counter()
    seen: set[str] = set()

    for path in paths:
        if len(records[0]) >= per_class and len(records[1]) >= per_class:
            break
        if not path.is_file():
            raise FileNotFoundError(f"training shard not found: {path}")
        with path.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                scanned[str(path)] += 1
                record = json.loads(line)
                label = record.get("label")
                if label not in (0, 1) or len(records[int(label)]) >= per_class:
                    continue
                sample_hash = record.get("sha256")
                if not isinstance(sample_hash, str) or len(sample_hash) != 64:
                    raise ValueError(f"invalid or missing sha256 at {path}, line {line_number}")
                sample_hash = sample_hash.lower()
                if sample_hash in seen:
                    continue
                seen.add(sample_hash)
                records[int(label)].append((sample_hash, record))

                if len(records[0]) >= per_class and len(records[1]) >= per_class:
                    break

    return records, scanned


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--jsonl",
        required=True,
        nargs="+",
        type=Path,
        help="Training shards in order; stop scanning once both class quotas are met",
    )
    parser.add_argument("--output", required=True, type=Path, help="New model path outside the repository")
    parser.add_argument(
        "--per-class", type=int, default=4_000, help="Unique examples to collect for each labeled class"
    )
    args = parser.parse_args()

    if args.per_class < 100:
        raise SystemExit("--per-class must be at least 100")
    if args.output.exists():
        raise SystemExit(f"Refusing to overwrite existing model: {args.output}")

    records, scanned = load_balanced_records(args.jsonl, args.per_class)
    if len(records[0]) < args.per_class or len(records[1]) < args.per_class:
        print(f"Échantillons collectés: label 0={len(records[0])}, label 1={len(records[1])}")
        for shard, count in scanned.items():
            print(f"Lignes parcourues dans {shard}: {count}")
        raise SystemExit("Impossible de collecter les deux quotas; vérifie les shards fournis")

    selected = records[0] + records[1]
    hashes = [sample_hash for sample_hash, _ in selected]
    labels = [int(record["label"]) for _, record in selected]
    vectors = [encode_ember_v2(record) for _, record in selected]
    train_indices: list[int] = []
    valid_indices: list[int] = []
    for index, sample_hash in enumerate(hashes):
        bucket = int(hashlib.sha256(sample_hash.encode("ascii")).hexdigest()[:8], 16) % 5
        (valid_indices if bucket == 0 else train_indices).append(index)

    y = np.asarray(labels, dtype=np.int32)
    y_train = y[train_indices]
    y_valid = y[valid_indices]
    if len(train_indices) == 0 or len(valid_indices) == 0:
        raise SystemExit("Not enough labeled examples for both partitions; increase --records")
    if len(np.unique(y_train)) != 2 or len(np.unique(y_valid)) != 2:
        raise SystemExit("Both labels (0 and 1) must appear in training and validation; increase --records")

    X = np.vstack(vectors).astype(np.float32, copy=False)
    X_train = X[train_indices]
    X_valid = X[valid_indices]
    del X, vectors

    train_set = lgb.Dataset(X_train, label=y_train, free_raw_data=True)
    valid_set = lgb.Dataset(X_valid, label=y_valid, reference=train_set, free_raw_data=True)
    model = lgb.train(
        {
            "objective": "binary",
            "metric": "auc",
            "learning_rate": 0.1,
            "num_leaves": 31,
            "feature_fraction": 0.8,
            "bagging_fraction": 0.8,
            "bagging_freq": 1,
            "verbosity": -1,
            "seed": 42,
            "num_threads": 4,
        },
        train_set,
        num_boost_round=100,
        valid_sets=[valid_set],
        valid_names=["hash_holdout"],
        callbacks=[lgb.early_stopping(10), lgb.log_evaluation(20)],
    )

    scores = model.predict(X_valid, num_iteration=model.best_iteration)
    auc = roc_auc_score(y_valid, scores)
    average_precision = average_precision_score(y_valid, scores)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(str(args.output))

    for shard, count in scanned.items():
        print(f"Lignes parcourues dans {shard}: {count}")
    print(f"Échantillons étiquetés uniques: {len(labels)}")
    print(f"Répartition label 0 / label 1: {labels.count(0)} / {labels.count(1)}")
    print(f"Apprentissage: {len(train_indices)} | validation: {len(valid_indices)}")
    print(f"Itération retenue: {model.best_iteration}")
    print(f"Validation ROC AUC: {auc:.6f}")
    print(f"Validation average precision: {average_precision:.6f}")
    print(f"Modèle expérimental enregistré: {args.output}")
    print("Évaluation exploratoire uniquement; ce résultat ne représente pas la performance finale.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
