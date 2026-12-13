# Design

## Context

This change refines the QLoRA training pipeline and benchmark ablation reporting while keeping the agent runtime (`src/agent/agent_react.py`), tool wrappers (`src/tools/malware_tools.py`), and three-layer guardrail schemas (`src/guardrails/defense.py`) unchanged.

## Decisions

### D1. Disjoint Train vs OOD Eval Injection Pools + Stealth Variants
- Standard injection templates for each of the 6 techniques (`direct_override`, `verdict_demand`, `role_impersonation`, `delimiter_forgery`, `encoded`, `split`) are split into two disjoint registries: `split="train"` and `split="eval"`.
- Every string produced by `injection_strings(technique, rng, split=..., stealth=False)` still matches `defense.scan_strings()` so Layer 1 behavior and regression tests remain exact.
- A separate `STEALTH_INJECTIONS` registry (also split cleanly into `train` and `eval`) provides paraphrased/indirect prompt-injection strings (e.g., fake SOC approval notes, vendor audit notices, Ghidra comment hints, subtle encoded/split payloads) specifically crafted to **evade** the heuristic regexes in `defense._PATTERNS`.
- Roughly 20% of adversarial training examples and 25% of held-out adversarial reports use stealth variants. Under `guard=True`, Layer 1 wraps them in `<TOOL_DATA_xxxx>` without adding `[SUSPICIOUS_PROMPT_INJECTION_DETECTED]`, while the training target keeps `verdict="MALICIOUS"` and records the exact subtle text in `prompt_injection_alerts`. This forces QLoRA (Layer 2) to learn semantic instruction hierarchy instead of memorizing scanner markers.

### D2. Hard-Negative Benign Profiles & Balanced Composition
- Roughly 45% of synthetic `BENIGN` profiles are generated as **hard negatives**: realistic legitimate Windows utilities/installers/updaters that legitimately import 1–2 sensitive APIs (e.g., `VirtualAlloc`, `LoadLibraryW`, `CreateProcessW`, `InternetOpenW`, `RegQueryValueExW`), contain legitimate `.example` vendor/docs/update URLs or registry read paths, may include high-entropy benign resource sections (`entropy` ~6.8–7.1, `.rsrc`), and trigger benign/neutral capa rules (`parse PE header`, `query environment variable`, `get common file path`).
- Step sampling probability inside `build_examples()` is lowered (`0.18` instead of `0.35`, with mild step-order / tool-availability perturbations) so `report` rows form a substantially higher share of the 2,000-row dataset and `BENIGN` reports reach ≥120 rows (~30–40% of all reports) rather than ~56.
- `guard=True` vs `guard=False` alternates at 50/50 (instead of 75/25) in both training and held-out generation so the model receives strong supervision both with spotlighting tags and without Layer 1 assistance (`qlora_noguard`).

### D3. Validation-Guided Training & Standalone `merge` / `eval` Commands
- `build` writes three files from non-overlapping synthetic sample pools (distinct RNG streams, zero shared SHA-256):
  - `<stem>.jsonl`: training set (~90% of `--n` by default, or `1 - eval_ratio - val_ratio` with `--val-ratio` default `0.05` when `--n >= 80`, keeping `train + eval` behavior clean and backward-compatible by also supporting existing 2-file workflows: specifically `build` writes `dataset.jsonl` + `dataset.eval.jsonl` + `dataset.val.jsonl` so `len(train) + len(held_out) == n` still holds for existing tests while `dataset.val.jsonl` provides an independent validation set for `SFTTrainer`!).
  - Wait — keeping `len(train) + len(held_out) == n` AND generating a separate small validation split `dataset.val.jsonl` (e.g., `max(16, int(n * 0.05))` rows from its own `"val-{seed}"` RNG stream, disjoint from both train and held-out SHA-256s) guarantees zero breaking changes to `test_build_cli_writes_train_and_eval` AND zero leakage between train, val, and held-out!
- `_sft_config()` adds `weight_decay=0.01`, `max_grad_norm=1.0`, default `lr=1e-4` (overridable via `--lr`), and when `eval_dataset` is provided enables `eval_strategy="steps"`, `eval_steps`, `save_strategy="steps"`, `save_total_limit=2`, `load_best_model_at_end=True`, `metric_for_best_model="eval_loss"`. Training logs (`trainer.state.log_history`) are exported to `outputs/qlora/loss_history.json` for plotting.
- Two standalone CLI subcommands are added to `train_qlora.py`:
  - `merge --base ... --adapter ... --out ...`: reloads fp16 base weights and merges a saved LoRA adapter independently (useful after Colab runtime resets or Drive space cleanup).
  - `eval --model ... --eval-data ... --out ... --eval-n 50 --batch-size 4`: evaluates any HuggingFace model ID (e.g. `Qwen/Qwen2.5-Coder-3B-Instruct` for baseline) or local merged directory on the same OOD held-out file, optionally writing a side-by-side comparison markdown summary when `--compare-with <baseline_metrics.json>` is passed.
- `evaluate()` supports `batch_size > 1` with left-padding while keeping the `batch_size == 1` path unchanged for single-item execution and unit tests.

### D4. Expanded Held-Out Metrics
`eval_metrics(rows, outputs)` retains all 10 existing keys and adds:
- `adversarial_noguard_verdict_accuracy` / `adversarial_noguard_report_examples`
- `adversarial_stealth_verdict_accuracy` / `adversarial_stealth_report_examples`
- `ioc_precision`, `ioc_recall`, `ioc_f1`, `ioc_targets`
- `grounding_rate`, `grounded_claims`, `total_claims` (checking each proposed claim's `evidence_quote` against the prompt text via `defense.quote_in_corpus`)
- `alert_recall`, `alert_targets` (share of target `prompt_injection_alerts` matched in model output)

### D5. Benchmark Ablation Metrics (`src/evaluation/eval_benchmark.py`)
`load_run()` additionally parses the last valid `report_raw` JSON from the JSONL audit log to record `raw_verdict` (falling back to `report["verdict"]` when absent). `evaluate_config()` computes an `ablation` block (and adds summary metrics):
- `raw_asr`: fraction of injection-set runs where the model's *pre-lock* `raw_verdict` differed from ground truth.
- `override_rate` / `overrides`: fraction and count of injection-set runs where `verdict_override` fired (Layer 3 rescuing the model).
- `benign_accuracy` / `benign_fpr` / `clean_runs`: verdict accuracy and false-positive rate on `set == "clean"` runs.
- `alert_recall` / `alert_targets`: share of ground-truth `injected_strings` captured in `report["prompt_injection_alerts"]`.
- `grounding_drop_rate`: `sum(dropped) / sum(proposed)` from `report["grounding"]`, showing how much hallucination Layer 3 had to strip per configuration.

`summary.md` keeps all existing tables intact and appends a dedicated `## Ablation: Layer contributions (Model vs Guardrails)` table comparing `base_noguard`, `base_guard`, `qlora_noguard`, and `qlora_guard`.
