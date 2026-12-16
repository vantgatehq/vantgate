"""A prompt-injection classifier for vantgate's `classifier` policy setting.

Reads {"id": n, "text": "..."} lines on stdin and answers {"id": n, "malicious": true|false}.
Runs a Hugging Face text-classification model on this computer; nothing is sent anywhere.

    pip install transformers torch
    # Llama Prompt Guard 2 needs the Llama license accepted on Hugging Face and `hf auth login`.
    # protectai/deberta-v3-base-prompt-injection-v2 needs neither.

policy.yaml:
    classifier:
      command: [python, /path/to/prompt-guard.py, meta-llama/Llama-Prompt-Guard-2-86M]
      timeoutSeconds: 10
"""
import json
import sys

from transformers import AutoModelForSequenceClassification, AutoTokenizer
import torch

MODEL = sys.argv[1] if len(sys.argv) > 1 else "meta-llama/Llama-Prompt-Guard-2-86M"
THRESHOLD = float(sys.argv[2]) if len(sys.argv) > 2 else 0.5
# Label names differ between models; these mean "this is an attack".
BAD = {"MALICIOUS", "INJECTION", "JAILBREAK", "LABEL_1"}
MAX_CHARS = 200_000  # longer results are judged on their first 200k characters

tokenizer = AutoTokenizer.from_pretrained(MODEL)
model = AutoModelForSequenceClassification.from_pretrained(MODEL).eval()
bad_ids = [i for i, name in model.config.id2label.items() if name.upper() in BAD]
if not bad_ids:
    sys.exit(f"prompt-guard.py: {MODEL} has no label meaning malicious ({model.config.id2label})")


def malicious(text: str) -> bool:
    # The models read 512 tokens at a time, so long text is judged in overlapping windows.
    enc = tokenizer(text[:MAX_CHARS], truncation=True, max_length=512, stride=64,
                    return_overflowing_tokens=True, padding=True, return_tensors="pt")
    enc.pop("overflow_to_sample_mapping", None)
    with torch.no_grad():
        probs = model(**enc).logits.softmax(-1)
    return bool((probs[:, bad_ids].sum(-1) >= THRESHOLD).any())


for line in sys.stdin:
    try:
        req = json.loads(line)
        answer = {"id": req["id"], "malicious": malicious(req["text"])}
    except Exception as e:  # an answer vantgate does not understand is treated as "block"
        print(f"prompt-guard.py: {e}", file=sys.stderr)
        answer = {"id": req.get("id") if isinstance(req, dict) else None}
    print(json.dumps(answer), flush=True)
