import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Tuple

DEFAULT_LEDGER_PATH = os.getenv(
    "SBOM_LEDGER_PATH",
    "/app/evidence/sbom_ledger.json",
)
MIN_EVAL_F1 = float(os.getenv("MIN_EVAL_F1", "0.90"))
ALLOWED_FRAMEWORKS = {"scikit-learn-onnx", "onnx"}

SHA256_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


def _is_aibom_enforced() -> bool:
    return os.getenv("ENFORCE_AIBOM", "true").lower() == "true"


def _valid_sha256(value) -> bool:
    return (
        isinstance(value, str)
        and SHA256_PATTERN.fullmatch(value) is not None
    )


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_path(raw_path: str) -> Path:
    # Relative artifact paths use the process working directory.
    return Path(raw_path)


def _check_file(
    raw_path,
    expected_hash: str,
    artifact: str,
) -> Tuple[bool, str]:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, (
            f"[POLICY_{artifact}_PATH_MISSING] "
            "The evidence does not specify an artifact path."
        )

    try:
        actual_hash = _compute_sha256(_artifact_path(raw_path))
    except (OSError, ValueError):
        return False, (
            f"[OPERATIONAL_{artifact}_READ] "
            "The verifier could not read the referenced local file."
        )

    if actual_hash != expected_hash.lower():
        return False, (
            f"[POLICY_{artifact}_HASH_MISMATCH] "
            "The local file hash differs from the ledger."
        )

    return True, f"[VERIFIED_{artifact}_FILE] Local file hash matches."


def verify_sbom_compliance(
    image_str: str,
    ledger_path: str = DEFAULT_LEDGER_PATH,
) -> Tuple[bool, str]:
    """
    Check an image-indexed local approval ledger.

    This function does not authenticate ledger signatures or fetch
    model bytes from the requested container image.
    """
    try:
        ledger = json.loads(
            Path(ledger_path).read_text(encoding="utf-8-sig")
        )
    except FileNotFoundError:
        return False, (
            "[OPERATIONAL_LEDGER_MISSING] Ledger file was not found."
        )
    except OSError:
        return False, (
            "[OPERATIONAL_LEDGER_READ] Ledger could not be read."
        )
    except (ValueError, UnicodeError):
        return False, (
            "[OPERATIONAL_LEDGER_INVALID] Ledger is not valid JSON."
        )

    if not isinstance(ledger, dict):
        return False, (
            "[OPERATIONAL_LEDGER_INVALID] "
            "Ledger must contain a JSON object."
        )

    record = ledger.get(image_str)
    if record is None:
        return False, (
            "[POLICY_IMAGE_UNREGISTERED] "
            "No approved evidence record exists for this image."
        )

    if not isinstance(record, dict):
        return False, (
            "[OPERATIONAL_LEDGER_INVALID] "
            "Image record must contain a JSON object."
        )

    if record.get("allowed") is not True:
        return False, (
            "[POLICY_IMAGE_NOT_APPROVED] "
            "The ledger does not explicitly approve this image."
        )

    if record.get("attestation_status") != "VERIFIED":
        return False, (
            "[POLICY_ATTESTATION_NOT_APPROVED] "
            "The ledger does not mark the attestation as verified."
        )

    sbom_hash = record.get("sbom_sha256")
    if not _valid_sha256(sbom_hash):
        return False, (
            "[POLICY_SBOM_HASH_INVALID] "
            "SBOM SHA-256 must contain exactly 64 hexadecimal characters."
        )

    sbom_file = record.get("sbom_file") or record.get("sbom_path")
    allowed, reason = _check_file(sbom_file, sbom_hash, "SBOM")
    if not allowed:
        return False, reason

    if not _is_aibom_enforced():
        return True, (
            "[ALLOWED_SBOM_CHECKED] "
            "Image approval and local SBOM hash checks passed. "
            "AIBOM checks are disabled."
        )

    aibom = record.get("aibom")
    if aibom is None:
        return False, (
            "[POLICY_AIBOM_MISSING] "
            "The image record has no AIBOM metadata."
        )

    if not isinstance(aibom, dict):
        return False, (
            "[POLICY_AIBOM_INVALID] "
            "AIBOM metadata must contain a JSON object."
        )

    for field in ("model_sha256", "dataset_sha256"):
        if not _valid_sha256(aibom.get(field)):
            return False, (
                "[POLICY_AIBOM_HASH_INVALID] "
                f"{field} must contain exactly 64 hexadecimal characters."
            )

    model_name = aibom.get("model_name")
    if not isinstance(model_name, str) or not model_name.strip():
        return False, (
            "[POLICY_MODEL_ID_MISSING] "
            "A non-empty model_name is required."
        )

    framework = aibom.get("framework")
    if (
        not isinstance(framework, str)
        or framework.lower() not in ALLOWED_FRAMEWORKS
    ):
        return False, (
            "[POLICY_FRAMEWORK_NOT_APPROVED] "
            "The declared framework is not in the approved list."
        )

    eval_f1 = aibom.get("eval_f1")
    if eval_f1 is not None:
        if (
            isinstance(eval_f1, bool)
            or not isinstance(eval_f1, (int, float))
            or not math.isfinite(eval_f1)
            or not 0 <= eval_f1 <= 1
        ):
            return False, (
                "[POLICY_F1_INVALID] "
                "Declared eval_f1 must be a finite number from 0 to 1."
            )

        if eval_f1 < MIN_EVAL_F1:
            return False, (
                "[POLICY_F1_BELOW_THRESHOLD] "
                "Declared eval_f1 is below the configured threshold."
            )

    model_file = aibom.get("model_file")
    if model_file is not None:
        allowed, reason = _check_file(
            model_file,
            aibom["model_sha256"],
            "MODEL",
        )
        if not allowed:
            return False, reason

        return True, (
            "[ALLOWED_AIBOM_LOCAL_MODEL_CHECKED] "
            "SBOM and AIBOM checks passed. "
            "The referenced local model file hash matches the ledger."
        )

    return True, (
        "[ALLOWED_AIBOM_METADATA_CHECKED] "
        "SBOM and AIBOM metadata checks passed. "
        "Actual model bytes were not checked."
    )
