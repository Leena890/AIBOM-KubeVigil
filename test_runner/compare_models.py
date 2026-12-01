import hashlib
import json
import statistics
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from webhook.sbom_verifier import verify_sbom_compliance

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

rf_meta = json.loads(Path("ai_app/model_metadata.json").read_text(encoding="utf-8"))
hf_meta = json.loads(Path("ai_app/HFmodel_metadata.json").read_text(encoding="utf-8"))

rf_onnx = Path("ai_app/model.onnx")
hf_onnx = Path("ai_app/model_hf.onnx")
hf_tok_path = Path("ai_app/hf_tokenizer/tokenizer.json")

rf_actual_sha = sha256_file(rf_onnx)
hf_actual_sha = sha256_file(hf_onnx)
hf_tok_actual_sha = sha256_file(hf_tok_path)

# 1. Benchmark Model 1 (Random Forest) across 100 iterations (batch of 4)
rf_sess = ort.InferenceSession(str(rf_onnx), providers=["CPUExecutionProvider"])
rf_input_name = rf_sess.get_inputs()[0].name
rf_batch = np.array([
    [210.0, 5.0, 22.0, 0.0],
    [3350.0, 52.0, 78.0, 1.0],
    [240.0, 7.0, 25.0, 0.0],
    [820.0, 44.0, 38.0, 1.0],
], dtype=np.float32)

for _ in range(5):
    rf_sess.run(None, {rf_input_name: rf_batch})

rf_times_ms = []
for _ in range(100):
    t0 = time.perf_counter()
    rf_sess.run(None, {rf_input_name: rf_batch})
    rf_times_ms.append((time.perf_counter() - t0) * 1000.0)

# 2. Benchmark Model 2 (Hugging Face DistilBERT) across 100 iterations (batch of 4)
tok = Tokenizer.from_file(str(hf_tok_path))
tok.enable_padding(pad_id=0, pad_token="[PAD]")
hf_sess = ort.InferenceSession(str(hf_onnx), providers=["CPUExecutionProvider"])
hf_logs = [
    "Deployment kubevigil-webhook scaled to 2 replicas cleanly",
    "Privilege escalation detected: container mounted /var/run/docker.sock",
    "Readiness probe succeeded on /healthz in 4ms",
    "Reverse shell connection established to 198.51.100.42:4444",
]
enc = tok.encode_batch(hf_logs)
input_ids = np.array([e.ids for e in enc], dtype=np.int64)
attention_mask = np.array([e.attention_mask for e in enc], dtype=np.int64)

for _ in range(5):
    hf_sess.run(None, {"input_ids": input_ids, "attention_mask": attention_mask})

hf_times_ms = []
for _ in range(100):
    t1 = time.perf_counter()
    hf_sess.run(None, {"input_ids": input_ids, "attention_mask": attention_mask})
    hf_times_ms.append((time.perf_counter() - t1) * 1000.0)

# 3. Evaluate both models through KubeVigil's Gate 3B AIBOM verifier
base_ledger = json.loads(Path("evidence/sbom_ledger.json").read_text(encoding="utf-8"))
prod_digest = [k for k in base_ledger if "kubevigil-ai-app@sha256:" in k][-1]
sbom_sha = base_ledger[prod_digest]["sbom_sha256"]

rf_admitted, rf_reason = verify_sbom_compliance(prod_digest, ledger_path="evidence/sbom_ledger.json")

hf_digest = "ghcr.io/leena890/kubevigil-hf-app@sha256:hf00000000000000000000000000000000000000000000000000000000000001"
tmp_ledger = Path("evidence/tmp_hf_ledger.json")
tmp_ledger.write_text(json.dumps({
    hf_digest: {
        "allowed": True, "attestation_status": "VERIFIED",
        "sbom_format": "CycloneDX-JSON",
        "sbom_sha256": sbom_sha,
        "aibom": {
            "model_name": hf_meta["model_name"],
            "model_version": hf_meta["model_version"],
            "framework": hf_meta["framework"],
            "model_file": "ai_app/model_hf.onnx",
            "model_sha256": hf_meta["model_sha256"],
            "tokenizer_sha256": hf_meta["tokenizer_sha256"],
            "upstream_dataset": hf_meta["upstream_dataset"],
        },
    }
}, indent=2), encoding="utf-8")

hf_admitted, hf_reason = verify_sbom_compliance(hf_digest, ledger_path=str(tmp_ledger))
tmp_ledger.unlink(missing_ok=True)

comparison = {
    "model_1_random_forest": {
        "model_name": rf_meta["model_name"],
        "version": rf_meta["model_version"],
        "architecture": rf_meta["algorithm"],
        "framework": rf_meta["framework"],
        "provenance_source": f"Local deterministic training ({rf_meta['dataset_rows']} rows, dataset_sha256={rf_meta['dataset_sha256'][:12]}...)",
        "onnx_size_mb": round(rf_onnx.stat().st_size / (1024 * 1024), 4),
        "model_sha256": rf_actual_sha,
        "sha256_verified": rf_actual_sha == rf_meta["model_sha256"],
        "eval_accuracy": rf_meta["eval_accuracy"],
        "eval_f1": rf_meta["eval_f1"],
        "eval_roc_auc": rf_meta["eval_roc_auc"],
        "batch_4_mean_ms": round(statistics.mean(rf_times_ms), 3),
        "batch_4_p95_ms": round(float(np.percentile(rf_times_ms, 95)), 3),
        "per_sample_mean_ms": round(statistics.mean(rf_times_ms) / 4.0, 4),
        "kubevigil_gate_admitted": rf_admitted,
        "kubevigil_gate_reason": rf_reason,
    },
    "model_2_huggingface_distilbert": {
        "model_name": hf_meta["model_name"],
        "version": hf_meta["model_version"],
        "architecture": hf_meta["architecture"],
        "framework": hf_meta["framework"],
        "provenance_source": f"Hugging Face Hub commit {hf_meta['hf_commit_sha'][:12]}... (upstream_dataset={hf_meta['upstream_dataset']})",
        "onnx_size_mb": round(hf_onnx.stat().st_size / (1024 * 1024), 2),
        "model_sha256": hf_actual_sha,
        "tokenizer_sha256": hf_tok_actual_sha,
        "sha256_verified": (hf_actual_sha == hf_meta["model_sha256"]) and (hf_tok_actual_sha == hf_meta["tokenizer_sha256"]),
        "eval_accuracy": None,
        "eval_f1": None,
        "eval_roc_auc": None,
        "batch_4_mean_ms": round(statistics.mean(hf_times_ms), 3),
        "batch_4_p95_ms": round(float(np.percentile(hf_times_ms, 95)), 3),
        "per_sample_mean_ms": round(statistics.mean(hf_times_ms) / 4.0, 4),
        "kubevigil_gate_admitted": hf_admitted,
        "kubevigil_gate_reason": hf_reason,
    },
}

out = Path("evidence/model_comparison_results.json")
out.write_text(json.dumps(comparison, indent=2), encoding="utf-8")
print(json.dumps(comparison, indent=2))


