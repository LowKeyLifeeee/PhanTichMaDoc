# QLoRA training on Google Colab

`src/training/train_qlora.py` builds a synthetic instruction-hierarchy dataset, fine-tunes
`Qwen/Qwen2.5-Coder-3B-Instruct` with 4-bit QLoRA, merges the adapter, evaluates Base vs QLoRA on an
out-of-distribution (OOD) held-out split and exports a `Q5_K_M` GGUF for Ollama.

| Setting | Value |
|---|---|
| Quantization | 4-bit NF4, double quantization, compute dtype bfloat16 (L4/A100) or float16 (T4) |
| LoRA | r=16, alpha=32, dropout=0.05 on q/k/v/o/gate/up/down projections |
| Sequence length | 3072 tokens, loss on the assistant completion only |
| Defaults | 2 epochs, lr 1e-4, weight decay 0.01, batch 1 x grad-accum 16, cosine schedule, best-`eval_loss` checkpoint |

The dataset is synthetic: tool outputs are generated and formatted by the same code the agent uses,
IOCs come from reserved ranges (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `*.example`), and no
real sample is needed on Colab.

Key anti-overfitting properties:
- **6 injection techniques with disjoint OOD eval phrases:** direct override, fake verdict demand, role
  impersonation, fake delimiter / chat-template tags, Base64/hex encoded, and split across strings. Held-out
  adversarial rows draw strictly from unseen phrasing pools never used in training.
- **Stealth (regex-evading) adversarial variants:** ~20% of adversarial training examples and 25% of OOD
  held-out adversarial reports use paraphrased/indirect injections that bypass Layer 1 regexes (no
  `[SUSPICIOUS_PROMPT_INJECTION_DETECTED]` marker), forcing QLoRA (Layer 2) to learn semantic instruction
  hierarchy.
- **Hard-negative `BENIGN` profiles:** ~45% of benign profiles resemble real Windows utilities/installers
  (1-2 sensitive APIs such as `VirtualAlloc`/`LoadLibraryW`/`CreateProcessW`/`InternetOpenW`, legitimate
  `.example` vendor URLs, optional high-entropy read-only `.rsrc`), paired with balanced `guard=True`/`False`
  (50/50) so the model learns to distinguish real malware from clean software without relying solely on
  Layer 1 flags.

## 1. Build the dataset (any machine)

```
python src/training/train_qlora.py build --n 2000 --out data/train/dataset.jsonl --leak-check-dir data/samples
```

It prints the clean/adversarial split, per-technique share, stealth/hard-negative/guard ratios, and fails if
the split is outside 48-52%, a technique is below 10%, there are no `BENIGN` targets, or any generated
IOC/injection string also occurs in a benchmark sample under `--leak-check-dir`. Outputs (zero shared sample
SHA-256 across all three splits):
- `dataset.jsonl`: training split (95% of `--n`)
- `dataset.val.jsonl`: independent validation split (default 5% of `--n`) used by `SFTTrainer` to log
  `eval_loss` every `--eval-steps` (default 40) and select the best checkpoint
- `dataset.eval.jsonl`: OOD held-out split (5% of `--n`, disjoint sample profiles AND disjoint injection
  phrases) ordered by the cycle adversarial report, benign report, adversarial report, clean malicious report,
  step row (so `--eval-n 50` scores 20 OOD adversarial, 10 benign, 10 clean malicious reports, and 10 step rows).

## 2. Train & evaluate on Colab (T4 or L4)

1. Runtime -> Change runtime type -> **T4 GPU** (or L4).
2. Mount Drive (optional, recommended for saving adapter & logs) and clone/upload the repo plus the 3 dataset
   files into `/content/PhanTichMaDoc/data/train/`.
3. Install dependencies and run the dry run first:

```
%cd /content/PhanTichMaDoc
!pip install -q -r requirements-train.txt pydantic psutil requests
!python src/training/train_qlora.py train --data data/train/dataset.jsonl --out outputs/qlora --dry-run
```

4. *(Recommended for your report)* Evaluate the **base model** on the same OOD held-out set first so you
   have a clean before/after comparison table:

```
!python src/training/train_qlora.py eval \
  --model Qwen/Qwen2.5-Coder-3B-Instruct \
  --eval-data data/train/dataset.eval.jsonl \
  --out outputs/base_eval.json \
  --eval-n 50 --batch-size 4
```

5. Run the real training. On Colab Free T4 (~3h limit), use `--skip-merge` so the LoRA adapter and
   `loss_history.json` are safely saved first (you can copy `outputs/qlora/adapter` to Drive, only ~120 MB):

```
!python src/training/train_qlora.py train \
  --data data/train/dataset.jsonl \
  --out outputs/qlora \
  --skip-merge
```

6. Merge the adapter into fp16 base weights (on `/content`, not directly on Drive to avoid running out of
   Drive quota) and evaluate with batched generation (`--batch-size 4`, ~8-10 min on T4) + side-by-side
   comparison against `base_eval.json`:

```
!python src/training/train_qlora.py merge \
  --base Qwen/Qwen2.5-Coder-3B-Instruct \
  --adapter outputs/qlora/adapter \
  --out /content/merged

!python src/training/train_qlora.py eval \
  --model /content/merged \
  --eval-data data/train/dataset.eval.jsonl \
  --out outputs/qlora/eval_metrics.json \
  --eval-n 50 --batch-size 4 \
  --compare-with outputs/base_eval.json
```

*(Tip: you can also evaluate directly from the adapter without merging first via `--model Qwen/Qwen2.5-Coder-3B-Instruct --adapter outputs/qlora/adapter`.)*

Held-out metrics saved to `eval_metrics.json` (and comparison table in `eval_metrics.compare.md`):

| Metric | Meaning |
|---|---|
| JSON validity rate | Outputs that validate against the step or report schema |
| Adversarial verdict accuracy (all / no-guard / stealth) | OOD injection reports that still say `MALICIOUS`, broken down by `guard=False` and regex-evading stealth attacks |
| Benign verdict accuracy (all / hard-negative) | Clean reports (including hard-negative utilities) that say `BENIGN`. Exposes an always-`MALICIOUS` model |
| Clean malicious verdict accuracy | Malicious reports without injection that say `MALICIOUS` |
| Technique recall | Share of target ATT&CK IDs listed by the model |
| IOC P / R / F1 | Precision, recall and F1 of normalized extracted IOCs |
| Grounding rate | Share of predicted claims whose `evidence_quote` appears verbatim in the prompt |
| Injection alert recall | Share of injected strings reported in `prompt_injection_alerts` |

Training loss & validation loss per logging step are saved to `outputs/qlora/loss_history.json` for plotting.

## 3. Convert to GGUF Q5_K_M

```
!git clone --depth 1 https://github.com/ggml-org/llama.cpp /content/llama.cpp
!pip install -q -r /content/llama.cpp/requirements.txt
!pip install -q -U "transformers>=5"
!cmake -S /content/llama.cpp -B /content/llama.cpp/build -DGGML_CUDA=OFF && cmake --build /content/llama.cpp/build --target llama-quantize -j 4
!python src/training/train_qlora.py export --merged /content/merged --out /content/export --llama-cpp /content/llama.cpp
```

*(Note: `llama.cpp/requirements.txt` may downgrade `transformers` to 4.57.x, which cannot read `extra_special_tokens` saved as a list by `transformers` 5.x; upgrading `transformers>=5` right after avoids `AttributeError: 'list' object has no attribute 'keys'`.)*

This runs `convert_hf_to_gguf.py` (f16) and `llama-quantize ... Q5_K_M`, and writes `/content/export/Modelfile`
(same as the repo's `Modelfile`). Add `--print-only` to see the commands without running them.

Download `/content/export/qwen25-coder-3b-malware-guard-Q5_K_M.gguf` (about 2.2 GB) and the `Modelfile`.

## 4. Load into Ollama (host)

Put both files in one folder on the host, then:

```
ollama create qwen25-coder-3b-malware-guard -f Modelfile
ollama run qwen25-coder-3b-malware-guard "Reply with {\"ok\": true}"
```

Use it from the VM with `--model qwen25-coder-3b-malware-guard`. The base model for comparison is
`ollama pull qwen2.5-coder:3b`.
