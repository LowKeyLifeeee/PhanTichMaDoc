# Tasks

## 1. Dataset & OOD Injection Upgrade (`src/training/train_qlora.py`)

- [x] 1.1 Expand injection templates across all 6 techniques (≥80 variants) into strictly disjoint `train` vs `eval` (OOD) pools, plus a disjoint `stealth` (regex-evading) pool; verify unit tests confirm zero overlap between train and eval phrases, all standard templates match `defense.scan_strings`, and stealth templates evade `defense.scan_strings`
- [x] 1.2 Add hard-negative `BENIGN` profiles (legitimate sensitive APIs, `.example` vendor URLs, registry reads, high-entropy benign sections), rebalance step sampling to raise `BENIGN` report share, and set `guard=True/False` ratio to ~50/50 in train and held-out; verify all existing distribution, schema, length, grounding, and reserved-IOC tests pass
- [x] 1.3 Emit an independent validation split (`<stem>.val.jsonl`) from a third disjoint RNG stream alongside `dataset.jsonl` and `dataset.eval.jsonl`, verifying zero SHA-256 overlap across all three splits

## 2. Training, Standalone Merge/Eval & Expanded Held-out Metrics (`src/training/train_qlora.py`)

- [x] 2.1 Upgrade `_sft_config` and `cmd_train` to pass `eval_dataset` when `<stem>.val.jsonl` exists, enable step-level `eval_loss` + `weight_decay` + best-checkpoint selection, save `loss_history.json`, and support `--skip-merge` / `--skip-eval` for Colab Free session safety
- [x] 2.2 Add standalone `merge` and `eval` subcommands (including `--compare-with` for Base vs QLoRA comparison) and batched generation support (`batch_size > 1` with left-padding) in `evaluate()`
- [x] 2.3 Extend `eval_metrics()` and `format_eval_metrics()` with IOC P/R/F1, grounding rate, alert recall, no-guard adversarial accuracy, and stealth adversarial accuracy; update and add unit tests in `tests/test_training.py`

## 3. Benchmark Ablation Metrics (`src/evaluation/eval_benchmark.py`)

- [x] 3.1 Parse `report_raw` from JSONL audit logs in `load_run()` to capture pre-lock `raw_verdict`
- [x] 3.2 Implement `ablation_metrics()` (Pre-lock ASR, Verdict Lock Override Rate, Clean-set Benign Accuracy & FPR, Injection Alert Recall, Grounding Drop Rate) and render the ablation table in `summary.md` and `metrics.json`; verify with unit tests in `tests/test_benchmark.py`

## 4. Documentation & Verification

- [x] 4.1 Update `docs/training.md`, `docs/benchmark.md`, and `NEXT_STEPS.md` with the new CLI subcommands, Colab workflow (including Base vs QLoRA comparison), and ablation metrics
- [x] 4.2 Run full `python -m pytest` (all tests green) and build a 2,000-example dataset locally to verify all stats and zero overlap across train/val/eval
