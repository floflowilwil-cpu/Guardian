"""Train on earlier EMBER training shards and validate on a later shard.

This is a bounded temporal generalization check, not final evaluation.
The official EMBER training code assumes rows are chronologically ordered.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from validate_sample import encode_ember_v2


def reservoir_sample(
    paths: list[Path],
    per_class: int,
    seed: int,
    excluded_hashes: set[str] | None = None,
) -> tuple[
    dict[int, list[tuple[str, dict]]],
    collections.Counter[str],
    collections.Counter[int],
]:
    """Uniformly sample each labeled class across every supplied shard."""
    records: dict[int, list[tuple[str, dict]]] = {0: [], 1: []}
    scanned: collections.Counter[str] = collections.Counter()
    totals: collections.Counter[int] = collections.Counter()
    seen: set[str] = set(excluded_hashes or ())
    rng = random.Random(seed)

    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"training shard not found: {path}")
        with path.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                scanned[str(path)] += 1
                record = json.loads(line)
                label = record.get("label")
                if label not in (0, 1):
                    continue
                sample_hash = record.get("sha256")
                if not isinstance(sample_hash, str) or len(sample_hash) != 64:
                    raise ValueError(f"invalid or missing sha256 at {path}, line {line_number}")
                sample_hash = sample_hash.lower()
                if sample_hash in seen:
                    continue
                seen.add(sample_hash)

                label = int(label)
                totals[label] += 1
                item = (sample_hash, record)
                if len(records[label]) < per_class:
                    records[label].append(item)
                else:
                    replacement = rng.randrange(totals[label])
                    if replacement < per_class:
                        records[label][replacement] = item

        print(
            f"Scanné {path.name}: {scanned[str(path)]} lignes; "
            f"exemples étiquetés uniques cumulés 0/1: {totals[0]}/{totals[1]}"
        )

    return records, scanned, totals


def matrices(records: dict[int, list[tuple[str, dict]]]) -> tuple[np.ndarray, np.ndarray, list[str], list[str]]:
    selected = records[0] + records[1]
    hashes = [sample_hash for sample_hash, _ in selected]
    labels = np.asarray([int(record["label"]) for _, record in selected], dtype=np.int32)
    features = np.vstack([encode_ember_v2(record) for _, record in selected]).astype(np.float32, copy=False)
    dates = [str(record.get("appeared", "")) for _, record in selected]
    return features, labels, hashes, dates


def report_scan(name: str, counts: collections.Counter[str]) -> None:
    for shard, count in counts.items():
        print(f"{name} — lignes parcourues dans {shard}: {count}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-jsonl", required=True, nargs="+", type=Path)
    parser.add_argument("--valid-jsonl", required=True, nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--train-per-class", type=int, default=10_000)
    parser.add_argument("--valid-per-class", type=int, default=2_000)
    args = parser.parse_args()

    if min(args.train_per_class, args.valid_per_class) < 100:
        raise SystemExit("per-class quotas must be at least 100")
    if args.output.exists():
        raise SystemExit(f"Refusing to overwrite existing model: {args.output}")

    train_records, train_scan, train_totals = reservoir_sample(
        args.train_jsonl, args.train_per_class, seed=42
    )
    train_hashes = {sample_hash for group in train_records.values() for sample_hash, _ in group}
    valid_records, valid_scan, valid_totals = reservoir_sample(
        args.valid_jsonl,
        args.valid_per_class,
        seed=43,
        excluded_hashes=train_hashes,
    )
    report_scan("Apprentissage", train_scan)
    report_scan("Validation", valid_scan)
    print(f"Exemples étiquetés uniques parcourus — label 0 / 1: {train_totals[0]} / {train_totals[1]}")
    print(f"Exemples de validation uniques parcourus — label 0 / 1: {valid_totals[0]} / {valid_totals[1]}")

    for name, groups, quota in (
        ("apprentissage", train_records, args.train_per_class),
        ("validation", valid_records, args.valid_per_class),
    ):
        if len(groups[0]) < quota or len(groups[1]) < quota:
            raise SystemExit(
                f"Quota insuffisant pour {name}: label 0={len(groups[0])}, "
                f"label 1={len(groups[1])}; attendu {quota} par classe"
            )

    X_train, y_train, train_hashes_list, train_dates = matrices(train_records)
    X_valid, y_valid, valid_hashes_list, valid_dates = matrices(valid_records)
    if set(train_hashes_list) & set(valid_hashes_list):
        raise SystemExit("SHA-256 overlap detected between training and validation")

    print(f"Échantillons apprentissage: {len(y_train)} (label 0 / 1: {np.bincount(y_train).tolist()})")
    print(f"Échantillons validation: {len(y_valid)} (label 0 / 1: {np.bincount(y_valid).tolist()})")
    print(f"Période sélectionnée apprentissage: {min(train_dates)} → {max(train_dates)}")
    print(f"Période sélectionnée validation: {min(valid_dates)} → {max(valid_dates)}")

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
        num_boost_round=500,
        valid_sets=[valid_set],
        valid_names=["later_training_shard"],
        callbacks=[lgb.early_stopping(30), lgb.log_evaluation(50)],
    )

    scores = model.predict(X_valid, num_iteration=model.best_iteration)
    auc = roc_auc_score(y_valid, scores)
    average_precision = average_precision_score(y_valid, scores)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(str(args.output))
    print(f"Itération retenue: {model.best_iteration}")
    print(f"Validation temporelle ROC AUC: {auc:.6f}")
    print(f"Validation temporelle average precision: {average_precision:.6f}")
    print(f"Modèle expérimental enregistré: {args.output}")
    print("Résultat exploratoire sur un shard d'entraînement ultérieur; test officiel toujours réservé.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
