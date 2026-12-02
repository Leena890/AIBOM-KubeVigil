import argparse
import csv
import json
import random
import re
import statistics
import subprocess
import time
from pathlib import Path
from typing import Optional

EVIDENCE_DIR = Path("evidence/cloud")
EVIDENCE_DIR.mkdir(exist_ok=True)
NAMESPACE = "kubevigil-bench"
WEBHOOK_NAMESPACE = "default"
WEBHOOK_DEPLOYMENT = "kubevigil-webhook"
WEBHOOK_CONFIG_NAME = "kubevigil-webhook"
WEBHOOK_MANIFEST = "manifests/webhook-config.yaml"
KUBECTL_TIMEOUT_SEC = 30

# Controlled registry digests:
# 1. Signed image with valid CycloneDX SBOM + valid AIBOM
VALID_AI_IMAGE = "ghcr.io/leena890/kubevigil-ai-app@sha256:0be7b7f8d430a21b807b590b7f81785b01421979001ef9be70449bc9326d1130"

# 2. Signed image with valid CycloneDX SBOM but NO AIBOM (passes Mode A, blocked in Mode B)
SBOM_ONLY_IMAGE = "ghcr.io/leena890/kubevigil-test@sha256:c64c687cbea9300178b30c95835354e34c4e4febc4badfe27102879de0483b5e"

# 3. Signed image NOT registered in sbom_ledger.json (passes Gate 2 Cosign, blocked at Gate 3A SBOM)
UNREGISTERED_SIGNED_IMAGE = "ghcr.io/leena890/kubevigil-ai-app@sha256:b35cd4c99b7f9f93f062db784113968eb9672d169375812b97803a10ee5ad115"

# Base 50-deployment block (20 legitimate + 30 violations), run across 2 counterbalanced blocks = 100 per tier
BASE_BLOCK_MIX = (
    [("valid_signed_aibom", VALID_AI_IMAGE, True)] * 20
    + [("mutable_tag_latest", "ghcr.io/leena890/kubevigil-ai-app:latest", False)] * 8
    + [("unsigned_public_digest", "docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6b8c44de311d1", False)] * 7
    + [("unregistered_signed_no_sbom", UNREGISTERED_SIGNED_IMAGE, False)] * 8
    + [("unvetted_model_missing_aibom", SBOM_ONLY_IMAGE, False)] * 7
)

# Preflight smoke-test expectations:
# (scenario, image, expected_admit, mode_a_expected_outcome, mode_a_expected_code, mode_b_expected_outcome, mode_b_expected_code)
SMOKE_TEST_SPECS = [
    ("valid_signed_aibom", VALID_AI_IMAGE, True, "ADMITTED", None, "ADMITTED", None),
    ("mutable_tag_latest", "ghcr.io/leena890/kubevigil-ai-app:latest", False, "POLICY_DENIED", "POLICY_MUTABLE_TAG", "POLICY_DENIED", "POLICY_MUTABLE_TAG"),
    ("unsigned_public_digest", "docker.io/library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6b8c44de311d1", False, "OPERATIONAL_ERROR", "OPERATIONAL_SIGNATURE_UNRESOLVED", "OPERATIONAL_ERROR", "OPERATIONAL_SIGNATURE_UNRESOLVED"),
    ("unregistered_signed_no_sbom", UNREGISTERED_SIGNED_IMAGE, False, "POLICY_DENIED", "POLICY_IMAGE_UNREGISTERED", "POLICY_DENIED", "POLICY_IMAGE_UNREGISTERED"),
    ("unvetted_model_missing_aibom", SBOM_ONLY_IMAGE, False, "ADMITTED", None, "POLICY_DENIED", "POLICY_AIBOM_MISSING"),
]

REASON_CODE_RE = re.compile(r"\[([A-Z0-9_]+)\]")


def run_kubectl(args, stdin_text=None, timeout: int = KUBECTL_TIMEOUT_SEC):
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            ["kubectl"] + args,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return False, elapsed_ms, f"[OPERATIONAL_KUBECTL_TIMEOUT] kubectl timed out after {timeout}s."

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    return proc.returncode == 0, elapsed_ms, (proc.stderr or proc.stdout).strip()


def require_kubectl(args, context: str, timeout: int = KUBECTL_TIMEOUT_SEC):
    ok, _, msg = run_kubectl(args, timeout=timeout)
    if not ok:
        raise RuntimeError(f"{context} failed: {msg}")


def set_webhook_aibom_mode(enforce_aibom: bool):
    val = "true" if enforce_aibom else "false"
    print(f"Switching live webhook {WEBHOOK_DEPLOYMENT} ENFORCE_AIBOM={val} in namespace {WEBHOOK_NAMESPACE}...")
    require_kubectl(
        ["set", "env", f"deployment/{WEBHOOK_DEPLOYMENT}", f"ENFORCE_AIBOM={val}", "-n", WEBHOOK_NAMESPACE],
        f"Setting ENFORCE_AIBOM={val}",
    )
    require_kubectl(
        ["rollout", "status", f"deployment/{WEBHOOK_DEPLOYMENT}", "-n", WEBHOOK_NAMESPACE, "--timeout=60s"],
        f"Waiting for {WEBHOOK_DEPLOYMENT} rollout",
        timeout=75,
    )
    time.sleep(2)


def classify_response(ok: bool, msg: str) -> tuple[str, Optional[str]]:
    if ok:
        return "ADMITTED", None

    codes = REASON_CODE_RE.findall(msg)

    for code in codes:
        if code.startswith("OPERATIONAL_"):
            return "OPERATIONAL_ERROR", code

    if "denied the request" in msg.lower():
        for code in codes:
            if code.startswith("POLICY_"):
                return "POLICY_DENIED", code

    return "OPERATIONAL_ERROR", "OPERATIONAL_UNCLASSIFIED"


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


def percentile(sorted_vals, pct):
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 2)


def evaluate_batch(
    tier_name: str,
    enforce_webhook: bool,
    enforce_aibom: bool,
    workloads: list,
    block_id: int,
    mode_order: str,
    seed: int,
    start_index: int = 1,
):
    print(f"\n--- Running {len(workloads)}-Deployment Evaluation: {tier_name} (block={block_id}, order={mode_order}, seed={seed}) ---")
    if enforce_webhook:
        set_webhook_aibom_mode(enforce_aibom)

    records = []
    rfc_tier = tier_name.replace("_", "-")

    for offset, (scenario, image, expected_admit) in enumerate(workloads):
        run_id = start_index + offset
        pod_name = f"bench-{rfc_tier}-b{block_id}-{run_id:03d}"
        manifest = pod_manifest(pod_name, image, rfc_tier)

        ok, ms, msg = run_kubectl(["apply", "--dry-run=server", "-f", "-"], stdin_text=manifest)
        outcome, reason_code = classify_response(ok, msg)

        records.append({
            "tier": tier_name,
            "block_id": block_id,
            "mode_order": mode_order,
            "seed": seed,
            "enforce_aibom": enforce_aibom if enforce_webhook else "N/A",
            "run_id": run_id,
            "scenario": scenario,
            "image": image,
            "expected_admit": expected_admit,
            "outcome": outcome,
            "reason_code": reason_code,
            "dry_run_admission_latency_ms": ms,
            "detail": msg,
        })

    return records


def summarize_tier(tier_name: str, enforce_webhook: bool, enforce_aibom: bool, records: list, seed: int):
    latencies = []
    tp = tn = fp = fn = op_errors = 0

    for r in records:
        if r["outcome"] != "OPERATIONAL_ERROR":
            latencies.append(r["dry_run_admission_latency_ms"])

        if r["outcome"] == "ADMITTED":
            if r["expected_admit"]:
                tn += 1
            else:
                fn += 1
        elif r["outcome"] == "POLICY_DENIED":
            if r["expected_admit"]:
                fp += 1
            else:
                tp += 1
        else:
            op_errors += 1

    s_lat = sorted(latencies)
    valid_viol_total = tp + fn
    valid_legit_total = tn + fp
    return {
        "tier": tier_name,
        "measurement_boundary": "kubectl_server_dry_run_admission_roundtrip",
        "shuffle_seed": seed,
        "counterbalanced_blocks": 2,
        "enforce_aibom": enforce_aibom if enforce_webhook else None,
        "total_requests": len(records),
        "true_positives_blocked": tp,
        "true_negatives_admitted": tn,
        "false_positives": fp,
        "false_negatives_bypassed": fn,
        "operational_failures": op_errors,
        "attack_detection_rate_pct": round((tp / valid_viol_total) * 100, 2) if valid_viol_total else None,
        "false_positive_rate_pct": round((fp / valid_legit_total) * 100, 2) if valid_legit_total else None,
        "mean_dry_run_latency_ms": round(statistics.mean(s_lat), 2) if s_lat else None,
        "stdev_dry_run_latency_ms": round(statistics.stdev(s_lat), 2) if len(s_lat) > 1 else None,
        "p50_dry_run_latency_ms": percentile(s_lat, 50) if s_lat else None,
        "p95_dry_run_latency_ms": percentile(s_lat, 95) if s_lat else None,
        "p99_dry_run_latency_ms": percentile(s_lat, 99) if s_lat else None,
    }


def cleanup_environment(created_namespace: bool):
    try:
        set_webhook_aibom_mode(True)
    except Exception as e:
        print(f"Warning: Failed to restore ENFORCE_AIBOM=true during cleanup: {e}")

    try:
        require_kubectl(["apply", "-f", WEBHOOK_MANIFEST], "Restoring ValidatingWebhookConfiguration")
    except Exception as e:
        print(f"Warning: Failed to restore ValidatingWebhookConfiguration during cleanup: {e}")

    if created_namespace:
        ok, _, msg = run_kubectl(["delete", "namespace", NAMESPACE, "--ignore-not-found=true"], timeout=60)
        if not ok:
            print(f"Warning: Failed to delete created namespace {NAMESPACE}: {msg}")


def run_smoke_test():
    print("=== Running Preflight Smoke Test (Asserting Expected Outcomes & Reason Codes) ===")
    require_kubectl(["create", "namespace", NAMESPACE], f"Creating namespace {NAMESPACE}")
    created_namespace = True
    try:
        require_kubectl(["apply", "-f", WEBHOOK_MANIFEST], "Applying ValidatingWebhookConfiguration")
        smoke_workloads = [(s, img, exp) for (s, img, exp, _, _, _, _) in SMOKE_TEST_SPECS]

        for mode_label, enforce_aibom, idx_outcome, idx_code in [
            ("mode_a_sbom_only", False, 3, 4),
            ("mode_b_full_aibom", True, 5, 6),
        ]:
            recs = evaluate_batch(
                mode_label,
                enforce_webhook=True,
                enforce_aibom=enforce_aibom,
                workloads=smoke_workloads,
                block_id=0,
                mode_order="smoke_test",
                seed=0,
            )
            failures = []
            for spec, rec in zip(SMOKE_TEST_SPECS, recs):
                exp_outcome = spec[idx_outcome]
                exp_code = spec[idx_code]
                if rec["outcome"] != exp_outcome or rec["reason_code"] != exp_code:
                    failures.append(
                        f"{spec[0]}: expected ({exp_outcome}, {exp_code}), "
                        f"got ({rec['outcome']}, {rec['reason_code']}) | detail={rec['detail']}"
                    )
            if failures:
                raise RuntimeError(f"Smoke test failed in {mode_label}:\n  - " + "\n  - ".join(failures))
            print(f"PASS: All 5 preflight checks matched in {mode_label}.")
    finally:
        cleanup_environment(created_namespace)


def run_baseline_block(block_id: int, mode_order: str, seed: int, workloads: list, start_index: int) -> list:
    require_kubectl(
        ["delete", "validatingwebhookconfiguration", WEBHOOK_CONFIG_NAME, "--ignore-not-found=true"],
        "Deleting ValidatingWebhookConfiguration for baseline",
    )
    time.sleep(2)
    try:
        return evaluate_batch(
            "tier1_baseline_no_webhook",
            enforce_webhook=False,
            enforce_aibom=False,
            workloads=workloads,
            block_id=block_id,
            mode_order=mode_order,
            seed=seed,
            start_index=start_index,
        )
    finally:
        require_kubectl(
            ["apply", "-f", WEBHOOK_MANIFEST],
            "Reapplying ValidatingWebhookConfiguration after baseline",
        )
        time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description="KubeVigil 100-Deployment Counterbalanced Admission Benchmark")
    parser.add_argument("--smoke-test", action="store_true", help="Verify each scenario hits its expected reason code before benchmarking")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic shuffle seed recorded in outputs (default: 42)")
    args = parser.parse_args()

    if args.smoke_test:
        run_smoke_test()
        return

    rng = random.Random(args.seed)
    block1_workloads = list(BASE_BLOCK_MIX)
    rng.shuffle(block1_workloads)
    block2_workloads = list(BASE_BLOCK_MIX)
    rng.shuffle(block2_workloads)

    require_kubectl(["create", "namespace", NAMESPACE], f"Creating namespace {NAMESPACE}")
    created_namespace = True
    try:
        records_by_tier = {
            "tier1_baseline_no_webhook": [],
            "tier2_sbom_only": [],
            "tier3_full_kubevigil_sbom_aibom": [],
        }

        # Counterbalanced Block 1: Baseline -> Mode A (SBOM-Only) -> Mode B (SBOM+AIBOM)
        b1_order = "baseline->mode_a->mode_b"
        records_by_tier["tier1_baseline_no_webhook"].extend(
            run_baseline_block(1, b1_order, args.seed, block1_workloads, start_index=1)
        )
        records_by_tier["tier2_sbom_only"].extend(
            evaluate_batch("tier2_sbom_only", True, False, block1_workloads, 1, b1_order, args.seed, start_index=1)
        )
        records_by_tier["tier3_full_kubevigil_sbom_aibom"].extend(
            evaluate_batch("tier3_full_kubevigil_sbom_aibom", True, True, block1_workloads, 1, b1_order, args.seed, start_index=1)
        )

        # Counterbalanced Block 2: Baseline -> Mode B (SBOM+AIBOM) -> Mode A (SBOM-Only)
        b2_order = "baseline->mode_b->mode_a"
        records_by_tier["tier1_baseline_no_webhook"].extend(
            run_baseline_block(2, b2_order, args.seed, block2_workloads, start_index=51)
        )
        records_by_tier["tier3_full_kubevigil_sbom_aibom"].extend(
            evaluate_batch("tier3_full_kubevigil_sbom_aibom", True, True, block2_workloads, 2, b2_order, args.seed, start_index=51)
        )
        records_by_tier["tier2_sbom_only"].extend(
            evaluate_batch("tier2_sbom_only", True, False, block2_workloads, 2, b2_order, args.seed, start_index=51)
        )

        all_summaries = [
            summarize_tier("tier1_baseline_no_webhook", False, False, records_by_tier["tier1_baseline_no_webhook"], args.seed),
            summarize_tier("tier2_sbom_only", True, False, records_by_tier["tier2_sbom_only"], args.seed),
            summarize_tier("tier3_full_kubevigil_sbom_aibom", True, True, records_by_tier["tier3_full_kubevigil_sbom_aibom"], args.seed),
        ]
        all_records = (
            records_by_tier["tier1_baseline_no_webhook"]
            + records_by_tier["tier2_sbom_only"]
            + records_by_tier["tier3_full_kubevigil_sbom_aibom"]
        )

        for s in all_summaries:
            print(json.dumps(s, indent=2))

        with open(EVIDENCE_DIR / "benchmark_100_summary_final.json", "w", encoding="utf-8") as f:
            json.dump(all_summaries, f, indent=2)

        with open(EVIDENCE_DIR / "benchmark_100_runs_final.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(all_records[0].keys()))
            writer.writeheader()
            writer.writerows(all_records)

        print(f"\nSaved counterbalanced evidence/benchmark_100_summary_final.json and evidence/benchmark_100_runs_final.csv (seed={args.seed}, 300 total evaluations).")
    finally:
        cleanup_environment(created_namespace)


if __name__ == "__main__":
    main()
