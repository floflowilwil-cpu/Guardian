"""Export the final LightGBM candidate to ONNX and check score parity.

Uses a bounded sample from labeled training records. It does not open the
reserved test JSONL and only saves the ONNX artifact after parity succeeds.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
import onnx
import onnxruntime as ort
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType

from validate_sample import FEATURE_DIM, encode_ember_v2


def load_labeled_sample(path: Path, per_class: int) -> tuple[np.ndarray, list[int]]:
    samples: dict[int, list[dict]] = {0: [], 1: []}
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            record = json.loads(line)
            label = record.get("label")
            if label not in (0, 1):
                continue
            if len(samples[int(label)]) < per_class:
                samples[int(label)].append(record)
            if len(samples[0]) >= per_class and len(samples[1]) >= per_class:
                break

    if len(samples[0]) < per_class or len(samples[1]) < per_class:
        raise ValueError(
            f"sample shard lacks required examples: label 0={len(samples[0])}, label 1={len(samples[1])}"
        )
    records = samples[0] + samples[1]
    matrix = np.vstack([encode_ember_v2(record) for record in records]).astype(np.float32, copy=False)
    labels = [int(record["label"]) for record in records]
    return matrix, labels


def make_label_batch_dimension_dynamic(model: onnx.ModelProto) -> None:
    """Correct converters that annotate the classifier label output as batch=1."""
    label_output = next((output for output in model.graph.output if output.name == "label"), None)
    if label_output is None:
        raise ValueError("converted ONNX model has no 'label' output")
    shape = label_output.type.tensor_type.shape
    if len(shape.dim) != 1:
        raise ValueError(f"expected a one-dimensional label output, got {len(shape.dim)} dimensions")
    shape.dim[0].ClearField("dim_value")
    shape.dim[0].dim_param = "batch_size"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, type=Path, help="Final LightGBM text model")
    parser.add_argument("--sample-jsonl", required=True, type=Path, help="A training shard, never the test file")
    parser.add_argument("--output", required=True, type=Path, help="New ONNX model path")
    parser.add_argument("--report", required=True, type=Path, help="New parity report path")
    parser.add_argument("--per-class", type=int, default=128)
    args = parser.parse_args()

    if args.per_class < 1:
        raise SystemExit("--per-class must be positive")
    if not args.model.is_file() or not args.sample_jsonl.is_file():
        raise FileNotFoundError("model or labeled training shard not found")
    if args.output.exists() or args.report.exists():
        raise SystemExit("Refusing to overwrite the ONNX model or parity report")

    booster = lgb.Booster(model_file=str(args.model))
    if booster.num_feature() != FEATURE_DIM:
        raise ValueError(f"LightGBM expects {booster.num_feature()} features; EMBER v2 emits {FEATURE_DIM}")
    matrix, labels = load_labeled_sample(args.sample_jsonl, args.per_class)
    lightgbm_scores = booster.predict(matrix)

    onnx_model = convert_lightgbm(
        booster,
        initial_types=[("features", FloatTensorType([None, FEATURE_DIM]))],
        target_opset=15,
        zipmap=False,
    )
    make_label_batch_dimension_dynamic(onnx_model)
    onnx.checker.check_model(onnx_model)
    session = ort.InferenceSession(
        onnx_model.SerializeToString(), providers=["CPUExecutionProvider"]
    )
    inputs = session.get_inputs()
    if len(inputs) != 1:
        raise ValueError(f"expected one ONNX input, found {len(inputs)}")
    outputs = session.run(None, {inputs[0].name: matrix})
    if len(outputs) < 2:
        raise ValueError(f"expected label and probability outputs, found {len(outputs)}")
    if np.asarray(outputs[0]).shape != (len(labels),):
        raise ValueError(f"unexpected ONNX label output shape: {np.asarray(outputs[0]).shape}")
    probabilities = np.asarray(outputs[1])
    if probabilities.shape != (len(labels), 2):
        raise ValueError(f"expected probabilities shaped {(len(labels), 2)}, got {probabilities.shape}")

    onnx_scores = probabilities[:, 1]
    max_absolute_difference = float(np.max(np.abs(lightgbm_scores - onnx_scores)))
    if not np.allclose(lightgbm_scores, onnx_scores, rtol=1e-5, atol=1e-6):
        raise ValueError(
            "ONNX and LightGBM probabilities differ beyond tolerance; "
            f"max absolute difference={max_absolute_difference:.8g}"
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    onnx.save_model(onnx_model, str(args.output))
    report = {
        "lightgbm_model": str(args.model),
        "onnx_model": str(args.output),
        "sample_source": str(args.sample_jsonl),
        "sample_count": len(labels),
        "sample_label_counts": {"0": labels.count(0), "1": labels.count(1)},
        "feature_count": FEATURE_DIM,
        "onnx_opset_target": 15,
        "max_absolute_probability_difference": max_absolute_difference,
        "allclose": True,
        "tolerance": {"rtol": 1e-5, "atol": 1e-6},
        "onnxruntime_version": ort.__version__,
        "test_data_used": False,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Exemples comparés: {len(labels)} ({labels.count(0)} bénins, {labels.count(1)} malveillants)")
    print(f"Écart absolu maximal: {max_absolute_difference:.10g}")
    print("Parité LightGBM / ONNX: confirmée")
    print(f"Modèle ONNX: {args.output}")
    print(f"Rapport: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
