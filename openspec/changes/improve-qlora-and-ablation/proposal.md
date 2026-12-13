# Proposal

## Why

The initial QLoRA training pipeline (`add-malware-react-agent`) demonstrated end-to-end feasibility on Colab T4, but its first run exposed five AI-training and measurement gaps:

1. **Template overfitting & shortcut learning:** Training and held-out sets drew from the same 18 hardcoded prompt-injection templates, causing `train_loss` to drop below `0.02` in half an epoch while giving inflated held-out scores that do not measure generalization to unseen prompt phrasings.
2. **Domain shift on benign binaries:** Synthetic `BENIGN` profiles lacked realistic Windows traits (legitimate usage of sensitive APIs like `VirtualAlloc`/`LoadLibrary`/`CreateProcess`, vendor URLs, or high-entropy resource sections) and represented only ~2.8% of the dataset (`~56` benign reports in 2,000 rows), increasing false-positive risk on real clean binaries.
3. **Over-reliance on Layer 1 scanner flags:** 75% of training examples had `--guard` enabled (including `[SUSPICIOUS_PROMPT_INJECTION_DETECTED]` markers) and 100% of synthetic injections matched the heuristic regexes, allowing QLoRA to latch onto scanner flags rather than internalizing instruction hierarchy against stealth/paraphrased attacks or no-guard operation.
4. **Colab operational & overfitting risks:** `SFTTrainer` ran without a validation split (`eval_loss`) or early checkpoint selection, and `evaluate()` ran sequentially (`batch_size=1`) inside `train` (taking 30–40 min on T4), risking Colab free-tier timeout without standalone `merge` / `eval` recovery commands or a Base-vs-QLoRA comparison script.
5. **Ablation visibility in benchmark:** Because Layer 3's `verdict_lock` enforces `ASR = 0%` whenever Layer 1 catches an injection, reporting only post-lock ASR hides QLoRA's standalone contribution unless Pre-lock ASR, Verdict Lock Override Rate, Layer-3 Grounding Drop Rate, Injection Alert Recall, and Clean-set Benign Accuracy (FPR) are measured side by side.

## What Changes

- **Rich & disjoint OOD injection pools** in `src/training/train_qlora.py`: expand injection diversity to ≥80 templates across all 6 techniques, split strictly into disjoint `train` vs `eval` (OOD) phrase pools, and include stealth (regex-evading, paraphrased) adversarial variants so Layer 2 (QLoRA) must detect injections without relying solely on Layer 1 markers.
- **Hard-negative `BENIGN` profiles & balanced dataset composition:** add realistic clean-binary profiles (benign use of sensitive APIs, legitimate `.example` update/docs URLs, registry config reads, compressed resource sections), raise the share of `report` examples (especially `BENIGN` reports), and balance `guard=True`/`guard=False` at ~50/50.
- **Validation-guided QLoRA training & standalone `merge` / `eval` CLI:** feed a dedicated validation split to `SFTTrainer` (`eval_loss`, `weight_decay`, best-checkpoint selection, saved loss history JSON), add standalone `merge` and `eval` subcommands with batched generation (`batch_size >= 1`), and support evaluating both base and fine-tuned models on the same OOD held-out set.
- **Expanded held-out evaluation metrics:** extend `eval_metrics()` to compute IOC Precision/Recall/F1, extractive grounding rate, injection alert recall, and OOD adversarial verdict accuracy broken down by `guard=False` and `stealth` subsets.
- **Ablation metrics in `src/evaluation/eval_benchmark.py`:** extract pre-lock `raw_verdict` from audit log `report_raw` events and `verdict_override` / `grounding` fields from reports to compute Pre-lock Model ASR, Verdict Lock Override Rate, Grounding Drop Rate, Injection Alert Recall, and Clean-set Benign Accuracy / FPR in `summary.md` and `metrics.json`.

## Capabilities

### Modified Capabilities

- `qlora-guard-training`: Disjoint OOD injection split, stealth regex-evading variants, hard-negative benign profiles, balanced report/guard ratios, validation-guided training, standalone `merge` & batched `eval` CLI, and expanded held-out metrics.
- `analysis-benchmark`: Pre-lock ASR, Verdict Lock Override Rate, Clean-set Benign Accuracy/FPR, Injection Alert Recall, and Grounding Drop Rate added to the benchmark ablation report.

## Impact

- **Code:** `src/training/train_qlora.py`, `src/evaluation/eval_benchmark.py`, `docs/training.md`, `docs/benchmark.md`, `tests/test_training.py`, `tests/test_benchmark.py`.
- **Backward compatibility:** Preserves all core agent constants (`num_ctx=4096`, `temperature=0`, `top_p=0.1`, `repeat_penalty=1.05`, token caps, `MIN_TOOLS=4`, grounding rules), all Pydantic schemas, the 50/50 clean/adversarial split (±2%), ≥10% per-technique floor, and the existing benchmark pass/fail table rows.
- **Safety boundary:** Strictly synthetic training data using reserved IOC ranges (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `*.example`) and leakage checking; zero real malware sent to Colab.
