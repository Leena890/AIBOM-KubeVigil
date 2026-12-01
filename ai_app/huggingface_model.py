import hashlib
import json
import shutil
import time
from pathlib import Path
from huggingface_hub import HfApi
from optimum.onnxruntime import ORTModelForSequenceClassification
from transformers import AutoTokenizer

REPO_ID = "distilbert/distilbert-base-uncased-finetuned-sst-2-english"
BASE_DIR = Path(__file__).resolve().parent
TMP_DIR = BASE_DIR / "_hf_tmp"
TOK_DIR = BASE_DIR / "hf_tokenizer"
ONNX_OUT = BASE_DIR / "model_hf.onnx"
META_OUT = BASE_DIR / "HFmodel_metadata.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    print(f"Fetching immutable commit SHA for {REPO_ID}...")
    commit_sha = HfApi().model_info(REPO_ID).sha

    print(f"Exporting {REPO_ID}@{commit_sha[:12]} to ONNX...")
    t0 = time.perf_counter()
    ort_model = ORTModelForSequenceClassification.from_pretrained(
        REPO_ID, revision=commit_sha, export=True
    )
    tokenizer = AutoTokenizer.from_pretrained(REPO_ID, revision=commit_sha)
    ort_model.save_pretrained(TMP_DIR)
    tokenizer.save_pretrained(TOK_DIR)
    shutil.move(str(TMP_DIR / "model.onnx"), str(ONNX_OUT))
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    export_sec = round(time.perf_counter() - t0, 2)

    sample_logs = [
        "Pod started normally and passed readiness probe on port 8000",
        "Unauthorized root shell spawned with anomalous outbound network flood",
    ]

    # Warmup + timed CPU inference
    _ = ort_model(**tokenizer(sample_logs, padding=True, return_tensors="pt"))
    t_inf = time.perf_counter()
    outputs = ort_model(**tokenizer(sample_logs, padding=True, return_tensors="pt"))
    inf_ms = round((time.perf_counter() - t_inf) * 1000, 2)
    pred_ids = outputs.logits.argmax(dim=-1).tolist()

    aibom_hf = {
        "model_name": REPO_ID,
        "model_version": "2.0.0-hf",
        "framework": "huggingface-optimum-onnx",
        "architecture": "DistilBertForSequenceClassification (67M params)",
        "license": "Apache-2.0",
        "upstream_dataset": "stanfordnlp/sst2",
        "hf_commit_sha": commit_sha,
        "onnx_size_mb": round(ONNX_OUT.stat().st_size / (1024 * 1024), 2),
        "model_sha256": sha256_file(ONNX_OUT),
        "tokenizer_sha256": sha256_file(TOK_DIR / "tokenizer.json"),
        "export_time_sec": export_sec,
        "batch_2_cpu_inf_ms": inf_ms,
        "sample_predictions": [
            {"input": sample_logs[0], "label": ort_model.config.id2label[pred_ids[0]]},
            {"input": sample_logs[1], "label": ort_model.config.id2label[pred_ids[1]]},
        ],
    }

    with open(META_OUT, "w", encoding="utf-8") as f:
        json.dump(aibom_hf, f, indent=2)

    print("\n=== ai_app/HFmodel_metadata.json ===")
    print(json.dumps(aibom_hf, indent=2))


if __name__ == "__main__":
    main()
    