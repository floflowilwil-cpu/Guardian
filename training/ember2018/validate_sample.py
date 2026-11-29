"""Validate one precomputed EMBER 2018 record against the reference model.

This encodes EMBER feature version 2 raw JSON records in the same group order
and with the same FeatureHasher settings as Elastic's archived extractor.
It intentionally reads exactly one JSONL record and writes no dataset files.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.feature_extraction import FeatureHasher


FEATURE_DIM = 2381


def _hash_strings(values: list[str], n_features: int) -> np.ndarray:
    return FeatureHasher(n_features, input_type="string").transform([values]).toarray()[0]


def _hash_pairs(values: list[tuple[str, float]], n_features: int) -> np.ndarray:
    return FeatureHasher(n_features, input_type="pair").transform([values]).toarray()[0]


def encode_ember_v2(raw: dict) -> np.ndarray:
    """Encode precomputed raw features using EMBER v2's 2,381-column layout."""
    histogram = np.asarray(raw["histogram"], dtype=np.float32)
    histogram_sum = float(histogram.sum())
    if histogram.size != 256 or histogram_sum <= 0:
        raise ValueError("histogram must contain 256 values with a positive sum")
    histogram /= histogram_sum

    byteentropy = np.asarray(raw["byteentropy"], dtype=np.float32)
    byteentropy_sum = float(byteentropy.sum())
    if byteentropy.size != 256 or byteentropy_sum <= 0:
        raise ValueError("byteentropy must contain 256 values with a positive sum")
    byteentropy /= byteentropy_sum

    strings = raw["strings"]
    printable_count = float(strings["printables"])
    printable_divisor = printable_count if printable_count > 0 else 1.0
    string_features = np.hstack(
        [
            strings["numstrings"],
            strings["avlength"],
            printable_count,
            np.asarray(strings["printabledist"], dtype=np.float32) / printable_divisor,
            strings["entropy"],
            strings["paths"],
            strings["urls"],
            strings["registry"],
            strings["MZ"],
        ]
    ).astype(np.float32)
    if len(strings["printabledist"]) != 96:
        raise ValueError("strings.printabledist must contain 96 values")

    general_obj = raw["general"]
    general = np.asarray(
        [
            general_obj["size"],
            general_obj["vsize"],
            general_obj["has_debug"],
            general_obj["exports"],
            general_obj["imports"],
            general_obj["has_relocations"],
            general_obj["has_resources"],
            general_obj["has_signature"],
            general_obj["has_tls"],
            general_obj["symbols"],
        ],
        dtype=np.float32,
    )

    header_obj = raw["header"]
    coff = header_obj["coff"]
    optional = header_obj["optional"]
    header = np.hstack(
        [
            coff["timestamp"],
            _hash_strings([coff["machine"]], 10),
            _hash_strings(coff["characteristics"], 10),
            _hash_strings([optional["subsystem"]], 10),
            _hash_strings(optional["dll_characteristics"], 10),
            _hash_strings([optional["magic"]], 10),
            optional["major_image_version"],
            optional["minor_image_version"],
            optional["major_linker_version"],
            optional["minor_linker_version"],
            optional["major_operating_system_version"],
            optional["minor_operating_system_version"],
            optional["major_subsystem_version"],
            optional["minor_subsystem_version"],
            optional["sizeof_code"],
            optional["sizeof_headers"],
            optional["sizeof_heap_commit"],
        ]
    ).astype(np.float32)

    section_obj = raw["section"]
    sections = section_obj["sections"]
    section_general = [
        len(sections),
        sum(1 for section in sections if section["size"] == 0),
        sum(1 for section in sections if section["name"] == ""),
        sum(
            1
            for section in sections
            if "MEM_READ" in section["props"] and "MEM_EXECUTE" in section["props"]
        ),
        sum(1 for section in sections if "MEM_WRITE" in section["props"]),
    ]
    section_sizes = _hash_pairs([(s["name"], s["size"]) for s in sections], 50)
    section_entropy = _hash_pairs([(s["name"], s["entropy"]) for s in sections], 50)
    section_vsize = _hash_pairs([(s["name"], s["vsize"]) for s in sections], 50)
    entry_name = _hash_strings([section_obj["entry"]], 50)
    entry_props = [
        prop
        for section in sections
        for prop in section["props"]
        if section["name"] == section_obj["entry"]
    ]
    entry_characteristics = _hash_strings(entry_props, 50)
    section = np.hstack(
        [section_general, section_sizes, section_entropy, section_vsize, entry_name, entry_characteristics]
    ).astype(np.float32)

    imports_obj = raw["imports"]
    libraries = list({library.lower() for library in imports_obj})
    library_features = _hash_strings(libraries, 256)
    imported_functions = [
        library.lower() + ":" + function
        for library, functions in imports_obj.items()
        for function in functions
    ]
    import_features = np.hstack([library_features, _hash_strings(imported_functions, 1024)]).astype(
        np.float32
    )

    export_features = _hash_strings(raw["exports"], 128).astype(np.float32)

    directory_features = np.zeros(30, dtype=np.float32)
    for index, directory in enumerate(raw["datadirectories"][:15]):
        directory_features[2 * index] = directory["size"]
        directory_features[2 * index + 1] = directory["virtual_address"]

    vector = np.hstack(
        [
            histogram,
            byteentropy,
            string_features,
            general,
            header,
            section,
            import_features,
            export_features,
            directory_features,
        ]
    ).astype(np.float32)

    if vector.shape != (FEATURE_DIM,):
        raise ValueError(f"expected {FEATURE_DIM} features, got {vector.shape}")
    if not np.isfinite(vector).all():
        raise ValueError("feature vector contains NaN or infinite values")
    return vector


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", required=True, type=Path, help="EMBER train_features_*.jsonl")
    parser.add_argument("--model", required=True, type=Path, help="ember_model_2018.txt")
    args = parser.parse_args()

    with args.jsonl.open("r", encoding="utf-8") as source:
        first_line = source.readline()
    if not first_line:
        raise SystemExit(f"Input JSONL is empty: {args.jsonl}")

    record = json.loads(first_line)
    vector = encode_ember_v2(record)
    model = lgb.Booster(model_file=str(args.model))
    if model.num_feature() != FEATURE_DIM:
        raise ValueError(f"model expects {model.num_feature()} features, encoder emits {FEATURE_DIM}")
    score = float(model.predict(vector.reshape(1, -1))[0])
    if not math.isfinite(score):
        raise ValueError("model returned a non-finite score")

    print(f"sha256: {record.get('sha256', 'absent')}")
    print(f"label EMBER: {record.get('label', 'absent')}")
    print(f"appeared: {record.get('appeared', 'absent')}")
    print(f"dimension du vecteur: {vector.size}")
    print(f"score du modèle de référence: {score:.8f}")
    print("Note: score de référence, non calibré pour Guardian.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
