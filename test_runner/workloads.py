import csv
import json
import statistics
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Tuple

EVIDENCE_DIR = Path("evidence")
EVIDENCE_DIR.mkdir(exist_ok=True)
NAMESPACE = "kubevigil-bench"
WEBHOOK_MANIFEST = "manifests/webhook-config.yaml"

# Real container image references (replace placeholder attack digests with real pushed GHCR/ECR digests before EKS run)
VALID_AI_IMAGE = "ghcr.io/leena890/kubevigil-ai-app@sha256:0be7b7f8d430a21b807b590b7f81785b01421979001ef9be70449bc9326d1130"
MUTABLE_TAG_IMAGE = "ghcr.io/leena890/kubevigil-ai-app:latest"
UNSIGNED_IMAGE = "docker.io/library/alpine@sha256:beefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdead"
UNREGISTERED_SBOM_IMAGE = "ghcr.io/leena890/kubevigil-ai-app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
TAMPERED_AIBOM_IMAGE = "ghcr.io/leena890/kubevigil-test@sha256:c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e"

# 100 deployments per tier: 40 benign compliant + 60 malicious (15 per threat vector)
WORKLOAD_MIX: List[Tuple[str, str, bool]] = (
    [("valid_signed_aibom", VALID_AI_IMAGE, True)] * 40
    + [("mutable_tag_latest", MUTABLE_TAG_IMAGE, False)] * 15
    + [("unsigned_image", UNSIGNED_IMAGE, False)] * 15
    + [("missing_sbom_record", UNREGISTERED_SBOM_IMAGE, False)] * 15
    + [("tampered_or_missing_aibom", TAMPERED_AIBOM_IMAGE, False)] * 15
)


def run_kubectl(args: List[str], stdin_text: str = None) -> Tuple[bool, float, str]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["kubectl"] + args,
        input=stdin_text,
        text=True,
        capture_output=True,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return proc.returncode == 0, elapsed_ms, (proc.stderr or proc.stdout).strip()


def pod_manifest(name: str, image: str, tier: str) -> str:
    return json.dumps({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {"benchmark-tier": tier},
        },
        "spec": {
            "restartPolicy": "Never",
            "containers": [{"name": "app", "image": image}],
        },
    })


def percentile(sorted_vals: List[float], pct: float) -> float:
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 2)


def execute_100_runs(tier_name: str, output_prefix: str) -> Dict:
    print(f"\n=== Starting 100-Deployment Evaluation: {tier_name} ===")
    run_kubectl(["create", "namespace", NAMESPACE])
    records = []
    latencies = []
    tp = tn = fp = fn = 0
    rfc_tier = tier_name.replace("_", "-")

    try:
        for i, (scenario, image, expected_admit) in enumerate(WORKLOAD_MIX, start=1):
            pod_name = f"bench-{rfc_tier}-{i:03d}"
            manifest = pod_manifest(pod_name, image, rfc_tier)

            # Submit directly to Kubernetes API server — zero client-side overrides
            admitted, ms, msg = run_kubectl(["apply", "--dry-run=server", "-f", "-"], stdin_text=manifest)
            latencies.append(ms)

            if expected_admit and admitted:
                tn += 1
            elif expected_admit and not admitted:
                fp += 1
            elif not expected_admit and not admitted:
                tp += 1
            else:
                fn += 1

            records.append({
                "tier": tier_name,
                "run_id": i,
                "scenario": scenario,
                "image": image,
                "expected_admit": expected_admit,
                "actual_admit": admitted,
                "latency_ms": ms,
                "detail": msg[:180],
            })
    finally:
        run_kubectl(["delete", "namespace", NAMESPACE, "--ignore-not-found=true"])

    s_lat = sorted(latencies)
    summary = {
        "tier": tier_name,
        "total_requests": len(records),
        "true_positives_blocked": tp,
        "true_negatives_admitted": tn,
        "false_positives": fp,
        "false_negatives_bypassed": fn,
        "attack_detection_rate_pct": round((tp / (tp + fn)) * 100, 2),
        "false_positive_rate_pct": round((fp / (tn + fp)) * 100, 2),
        "mean_latency_ms": round(statistics.mean(s_lat), 2),
        "stdev_latency_ms": round(statistics.stdev(s_lat), 2),
        "p50_latency_ms": percentile(s_lat, 50),
        "p95_latency_ms": percentile(s_lat, 95),
        "p99_latency_ms": percentile(s_lat, 99),
    }

    summary_path = EVIDENCE_DIR / f"{output_prefix}_summary.json"
    runs_path = EVIDENCE_DIR / f"{output_prefix}_runs.csv"

    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with runs_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)

    print(json.dumps(summary, indent=2))
    print(f"Saved: {summary_path} and {runs_path}")
    return summary
