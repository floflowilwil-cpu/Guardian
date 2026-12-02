"""Train a full-data EMBER v2 candidate using disk-backed feature matrices.

Reads only the six training shards, excludes unlabeled rows, and leaves the
official test JSONL untouched. The feature matrix is written as a float32
memory-mapped file before LightGBM training.
"""

from __future__ import annotations

import argparse
import gc
import json
import shutil
from pathlib import Path

import lightgbm as lgb
import numpy as np

from validate_sample import FEATURE_DIM, encode_ember_v2


BOOST_ROUNDS_FROM_TEMPORAL_VALIDATION = 162
MARGIN_BYTES = 1024**3
BATCH_SIZE = 1024


def count_labeled_rows(paths: list[Path]) -> tuple[int, dict[str, int]]:
    counts = {"0": 0, "1": 0, "-1": 0}
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(f"training shard not found: {path}")
        shard_counts = {"0": 0, "1": 0, "-1": 0}
        with path.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, start=1):
                label = json.loads(line).get("label")
                if label not in (0, 1, -1):
                    raise ValueError(f"unexpected label {label!r} at {path}, line {line_number}")
                shard_counts[str(label)] += 1
        print(f"Comptage {path.name}: {shard_counts}", flush=True)
        for key, value in shard_counts.items():
            counts[key] += value
    return counts["0"] + counts["1"], counts


def build_memmaps(paths: list[Path], rows: int, work_dir: Path) -> tuple[Path, Path]:
    x_path = work_dir / "X_train_ember_v2.f32"
    y_path = work_dir / "y_train_ember_v2.i8"
    x_map = np.memmap(x_path, dtype=np.float32, mode="w+", shape=(rows, FEATURE_DIM))
    y_map = np.memmap(y_path, dtype=np.int8, mode="w+", shape=(rows,))

    batch_x: list[np.ndarray] = []
    batch_y: list[int] = []
    written = 0
    next_progress = 50_000

    def flush_batch() -> None:
        nonlocal written, next_progress
        if not batch_x:
            return
        batch = np.stack(batch_x).astype(np.float32, copy=False)
        end = written + len(batch_y)
        x_map[written:end] = batch
        y_map[written:end] = batch_y
        written = end
        batch_x.clear()
        batch_y.clear()
        if written >= next_progress:
            print(f"Vectorisés: {written:,}/{rows:,}", flush=True)
            next_progress = ((written // 50_000) + 1) * 50_000

    for path in paths:
        shard_written = 0
        with path.open("r", encoding="utf-8") as source:
            for line in source:
                record = json.loads(line)
                label = record["label"]
                if label not in (0, 1):
                    continue
                batch_x.append(encode_ember_v2(record))
                batch_y.append(int(label))
                shard_written += 1
                if len(batch_x) >= BATCH_SIZE:
                    flush_batch()
        flush_batch()
        print(f"Vectorisation terminée pour {path.name}: {shard_written:,} lignes étiquetées", flush=True)

    if written != rows:
        raise RuntimeError(f"label count changed between passes: expected {rows}, wrote {written}")
    x_map.flush()
    y_map.flush()
    del x_map, y_map
    gc.collect()
    return x_path, y_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-jsonl", required=True, nargs="+", type=Path)
    parser.add_argument("--work-dir", required=True, type=Path, help="New folder for disk-backed matrices")
    parser.add_argument("--model-output", required=True, type=Path)
    parser.add_argument("--num-threads", type=int, default=4)
    args = parser.parse_args()

    if args.num_threads < 1:
        raise SystemExit("--num-threads must be positive")
    if args.work_dir.exists():
        raise SystemExit(f"Refusing to reuse or overwrite work directory: {args.work_dir}")
    if args.model_output.exists():
        raise SystemExit(f"Refusing to overwrite model: {args.model_output}")

    print("Comptage des lignes; le jeu de test n'est pas ouvert.", flush=True)
    rows, label_counts = count_labeled_rows(args.train_jsonl)
    if rows == 0 or label_counts["0"] == 0 or label_counts["1"] == 0:
        raise SystemExit(f"Training data must contain both labels: {label_counts}")

    matrix_bytes = rows * FEATURE_DIM * np.dtype(np.float32).itemsize
    available_bytes = shutil.disk_usage(Path(args.work_dir.anchor)).free
    required_bytes = matrix_bytes + MARGIN_BYTES
    print(f"Lignes étiquetées: {rows:,} ({label_counts})", flush=True)
    print(f"Matrice float32 estimée: {matrix_bytes / 1_000_000_000:.2f} GB", flush=True)
    print(f"Espace libre sur {args.work_dir.anchor}: {available_bytes / 1_000_000_000:.2f} GB", flush=True)
    if available_bytes < required_bytes:
        raise SystemExit("Insufficient free disk space for the matrix plus a 1 GB safety margin")

    args.work_dir.mkdir(parents=True)
    x_path, y_path = build_memmaps(args.train_jsonl, rows, args.work_dir)

    print("Construction du jeu LightGBM depuis la matrice mémoire mappée…", flush=True)
    x_data = np.memmap(x_path, dtype=np.float32, mode="r", shape=(rows, FEATURE_DIM))
    y_data = np.memmap(y_path, dtype=np.int8, mode="r", shape=(rows,))
    train_set = lgb.Dataset(
        x_data,
        label=y_data,
        params={"max_bin": 255},
        free_raw_data=True,
    )
    train_set.construct()
    del x_data, y_data
    gc.collect()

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
            "num_threads": args.num_threads,
        },
        train_set,
        num_boost_round=BOOST_ROUNDS_FROM_TEMPORAL_VALIDATION,
        callbacks=[lgb.log_evaluation(20)],
    )

    args.model_output.parent.mkdir(parents=True, exist_ok=True)
    model.save_model(str(args.model_output))
    metadata = {
        "schema": "EMBER 2018 feature version 2",
        "feature_count": FEATURE_DIM,
        "labeled_rows": rows,
        "label_counts": {"benign_0": label_counts["0"], "malicious_1": label_counts["1"]},
        "unlabeled_rows_excluded": label_counts["-1"],
        "lightgbm_version": lgb.__version__,
        "boosting_rounds": model.current_iteration(),
        "parameters": {
            "objective": "binary",
            "learning_rate": 0.1,
            "num_leaves": 31,
            "feature_fraction": 0.8,
            "bagging_fraction": 0.8,
            "bagging_freq": 1,
            "max_bin": 255,
            "seed": 42,
            "num_threads": args.num_threads,
        },
        "training_shards": [str(path) for path in args.train_jsonl],
        "test_data_used": False,
        "matrix_files": [str(x_path), str(y_path)],
    }
    metadata_path = args.model_output.with_suffix(args.model_output.suffix + ".metadata.json")
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"Itérations entraînées: {model.current_iteration()}")
    print(f"Modèle complet candidat: {args.model_output}")
    print(f"Métadonnées: {metadata_path}")
    print(f"Matrices mémoire mappée conservées dans: {args.work_dir}")
    print("Aucune donnée de test n'a été lue.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
