import json
import logging
import os
import shutil
import subprocess
from typing import Tuple

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

try:
    from webhook.schemas import AdmissionResponse, AdmissionRequest, AdmissionReview
except ModuleNotFoundError:
    from schemas import AdmissionResponse, AdmissionRequest, AdmissionReview

try:
    from webhook.sbom_verifier import verify_sbom_compliance
except ModuleNotFoundError:
    from sbom_verifier import verify_sbom_compliance

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger("kube-vigil")

app = FastAPI(title="KubeVigil Admission Webhook", version="0.8.1")

# Trusted Sigstore signer policy (configurable via environment variables)
TRUSTED_IDENTITY = os.getenv("COSIGN_IDENTITY", "leenaks1998@gmail.com")
TRUSTED_ISSUER = os.getenv("COSIGN_OIDC_ISSUER", "https://github.com/login/oauth")


def verify_image_signature(image_str: str) -> Tuple[bool, str]:
    """
    Validate container image cryptographically via Sigstore Cosign.
    Returns (allowed, "[REASON_CODE] human-readable detail").
    """
    # Gate 1: Enforce immutable @sha256 digest
    if "@sha256:" not in image_str:
        return (
            False,
            f"[POLICY_MUTABLE_TAG] Image '{image_str}' rejected: Mutable tags disallowed. "
            f"Image must be pinned to an immutable '@sha256:<digest>'."
        )

    # Gate 2: Execute live Cosign verification against registry + Sigstore Rekor/Fulcio
    cosign_bin = shutil.which("cosign") or r"C:\Users\leena\AppData\Local\Microsoft\WinGet\Packages\Sigstore.Cosign_Microsoft.Winget.Source_8wekyb3d8bbwe\cosign-windows-amd64.exe"
    cmd = [
        cosign_bin,
        "verify",
        f"--certificate-identity={TRUSTED_IDENTITY}",
        f"--certificate-oidc-issuer={TRUSTED_ISSUER}",
        image_str,
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15
        )
    except subprocess.TimeoutExpired:
        logger.error("Cosign verification timed out for %s", image_str)
        return (
            False,
            f"[OPERATIONAL_SIGNATURE_TIMEOUT] Digest identity '{image_str}' rejected: Cryptographic verification timed out."
        )
    except Exception as e:
        logger.error("Cosign execution error for %s: %s", image_str, e)
        return (
            False,
            f"[OPERATIONAL_VERIFICATION_ERROR] Digest identity '{image_str}' rejected: Verification engine error ({e})."
        )

    if result.returncode != 0:
        error_lines = (result.stderr or "").strip().splitlines()
        err_detail = (
            error_lines[-1]
            if error_lines
            else "Cosign returned a non-zero exit code."
        )
        logger.error(
            "Cosign verification unsuccessful for %s: %s",
            image_str,
            err_detail,
        )
        return (
            False,
            "[OPERATIONAL_SIGNATURE_UNRESOLVED] "
            "Signature verification could not establish trust. "
            "The cause requires investigation."
        )

    return (
        True,
        f"[VERIFIED_SIGNATURE] Cryptographic signature verified via Sigstore for identity '{TRUSTED_IDENTITY}'."
    )


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.post("/validate")
async def validate_admission(request: Request):
    raw_body = await request.body()
    try:
        data = json.loads(raw_body)
        admission_review = AdmissionReview(**data)
    except Exception as e:
        logger.error("Failed to parse admission review request: %s", e)
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid admission review request structure."}
        )

    if admission_review.request is None:
        return JSONResponse(
            status_code=400,
            content={"error": "AdmissionReview.request is required."},
        )

    req = admission_review.request
    uid = req.uid
    logger.info("Evaluating AdmissionReview UID=%s for Resource=%s", uid, req.resource)

    pod_obj = req.object
    containers = []
    if pod_obj and pod_obj.spec:
        containers = list(pod_obj.spec.containers or []) + list(pod_obj.spec.initContainers or [])

    if not containers:
        return AdmissionReview(
            apiVersion=admission_review.apiVersion,
            kind=admission_review.kind,
            response=AdmissionResponse(
                uid=uid,
                allowed=False,
                status={
                    "code": 403,
                    "message": (
                        "[OPERATIONAL_WORKLOAD_UNSUPPORTED] "
                        "No Pod containers were available for verification."
                    ),
                },
            ),
        )

    for c in containers:
        image_str = c.image

        # Gate 1 & 2: Immutable @sha256 digest + Cosign signature verification (non-blocking)
        allowed, reason = await run_in_threadpool(verify_image_signature, image_str)
        if not allowed:
            logger.info("Admission DENIED for UID=%s: %s", uid, reason)
            return AdmissionReview(
                apiVersion=admission_review.apiVersion,
                kind=admission_review.kind,
                response=AdmissionResponse(
                    uid=uid,
                    allowed=False,
                    status={"code": 403, "message": reason}
                )
            )

        # Gate 3: SBOM & AIBOM ledger compliance verification (non-blocking)
        sbom_allowed, sbom_reason = await run_in_threadpool(verify_sbom_compliance, image_str)
        if not sbom_allowed:
            logger.info("Admission DENIED for UID=%s: %s", uid, sbom_reason)
            return AdmissionReview(
                apiVersion=admission_review.apiVersion,
                kind=admission_review.kind,
                response=AdmissionResponse(
                    uid=uid,
                    allowed=False,
                    status={"code": 403, "message": sbom_reason}
                )
            )

    logger.info("Admission ALLOWED for UID=%s: All container digests verified via Cosign and SBOM/AIBOM ledger.", uid)
    return AdmissionReview(
        apiVersion=admission_review.apiVersion,
        kind=admission_review.kind,
        response=AdmissionResponse(
            uid=uid,
            allowed=True,
            status={"code": 200, "message": "[ALLOWED_VERIFIED] All images cryptographically signed and policy-verified."}
        )
    )
