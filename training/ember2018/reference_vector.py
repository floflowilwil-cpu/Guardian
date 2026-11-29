"""Write a single file's 2,381-feature vector using Elastic's EMBER extractor."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, required=True, help="PE file to extract")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON path")
    parser.add_argument("--ember-source", type=Path, required=True, help="Elastic EMBER checkout containing ember/features.py")
    args = parser.parse_args()

    import lief
    import numpy as np

    if lief.__version__.split("-")[0] != "0.9.0":
        raise RuntimeError(f"Reference parity requires LIEF 0.9.0; found {lief.__version__}")
    # EMBER 2018 uses np.int, removed by NumPy 1.24. Keep this compatibility
    # shim local to the reference process; it does not change extracted values.
    if not hasattr(np, "int"):
        np.int = int
    features_path = args.ember_source.resolve() / "ember" / "features.py"
    if not features_path.is_file():
        raise FileNotFoundError(f"EMBER feature source was not found: {features_path}")
    spec = importlib.util.spec_from_file_location("ember_reference_features", str(features_path))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load EMBER feature source: {features_path}")
    features_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(features_module)
    PEFeatureExtractor = features_module.PEFeatureExtractor

    data = args.file.read_bytes()
    extractor = PEFeatureExtractor(feature_version=2, print_feature_warning=False)
    raw_features = extractor.raw_features(data)
    values = extractor.process_raw_features(raw_features)
    if len(values) != 2381:
        raise ValueError(f"EMBER extractor returned {len(values)} features, expected 2,381")

    result = {
        "schema_id": "ember-2018.pe.v2",
        "sha256": hashlib.sha256(data).hexdigest(),
        "features": [float(value) for value in values],
        "raw": raw_features,
    }
    with args.output.open("x", encoding="utf-8", newline="\n") as destination:
        json.dump(result, destination, separators=(",", ":"), allow_nan=False)
        destination.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
