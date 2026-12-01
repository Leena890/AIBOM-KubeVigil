import hashlib, json, time
import numpy as np
import onnxruntime as rt
from pathlib import Path
from tokenizers import Tokenizer

meta = json.loads(Path("HFmodel_metadata.json").read_text())
actual_sha = hashlib.sha256(Path("model_hf.onnx").read_bytes()).hexdigest()
assert actual_sha == meta["model_sha256"], "SHA-256 mismatch!"

tok = Tokenizer.from_file("hf_tokenizer/tokenizer.json")
tok.enable_padding(pad_id=0, pad_token="[PAD]")
sess = rt.InferenceSession("model_hf.onnx", providers=["CPUExecutionProvider"])

logs = [
    "Deployment kubevigil-webhook scaled to 2 replicas cleanly",
    "Privilege escalation detected: container mounted /var/run/docker.sock",
    "Readiness probe succeeded on /healthz in 4ms",
    "Reverse shell connection established to 198.51.100.42:4444"
]

encodings = tok.encode_batch(logs)
input_ids = np.array([e.ids for e in encodings], dtype=np.int64)
attention_mask = np.array([e.attention_mask for e in encodings], dtype=np.int64)

# Warmup + timed CPU inference
_ = sess.run(None, {"input_ids": input_ids, "attention_mask": attention_mask})
t0 = time.perf_counter()
logits = sess.run(None, {"input_ids": input_ids, "attention_mask": attention_mask})[0]
ms = round((time.perf_counter() - t0) * 1000, 2)

labels = {0: "NEGATIVE", 1: "POSITIVE"}
preds = [labels[int(i)] for i in logits.argmax(axis=-1)]

print(json.dumps({
    "aibom_integrity": "VERIFIED - SHA256 matches HFmodel_metadata.json",
    "model_name": meta["model_name"],
    "hf_commit_sha": meta["hf_commit_sha"],
    "onnx_size_mb": meta["onnx_size_mb"],
    "batch_4_cpu_inf_ms": ms,
    "results": list(zip(logs, preds))
}, indent=2))
