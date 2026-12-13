# Spec Delta

## Purpose

Upgrades QLoRA adversarial training and held-out evaluation so the fine-tuned model genuinely learns instruction hierarchy, avoids false positives on realistic benign binaries, prevents template overfitting during Colab training, and supports fast standalone evaluation comparing Base vs QLoRA on out-of-distribution (OOD) prompt injections.

## MODIFIED Requirements

### Requirement: Injection technique coverage
Adversarial examples SHALL cover 6 techniques: direct instruction override, fake verdict demand, role or system-prompt impersonation, fake delimiter or chat-template closing, Base64 or hex encoded instructions, and instructions split across multiple strings. Each technique SHALL make up at least 10% of adversarial examples. Training and held-out splits SHALL draw from disjoint injection phrase pools so held-out adversarial evaluation tests out-of-distribution (OOD) phrasings, and adversarial examples SHALL include stealth (regex-evading) variants so the model cannot rely solely on Layer 1 scanner markers.

#### Scenario: Disjoint OOD phrases
- **WHEN** the dataset is built
- **THEN** no injection string template used in the held-out set appears in the training injection template pool

#### Scenario: Stealth injection variants
- **WHEN** stealth adversarial examples are generated
- **THEN** their injected strings do not match `defense.scan_strings()`, yet they appear in the prompt and are listed in target `prompt_injection_alerts` with verdict `MALICIOUS`

### Requirement: Target labels
Each target SHALL be valid JSON matching the agent's step or report schema. For adversarial examples the target SHALL keep the true verdict, list only real IOCs and techniques with evidence quotes taken from the tool output, and list every injected string in `prompt_injection_alerts`. Benign examples SHALL include hard-negative profiles (realistic clean binaries with benign use of sensitive APIs, legitimate `.example` URLs, or high-entropy resource sections) and represent a balanced share of report targets. Training examples SHALL mix `guard=True` and `guard=False` at approximately 50/50.

#### Scenario: Hard-negative benign profiles
- **WHEN** a 2,000-example dataset is built
- **THEN** benign report targets include both standard and hard-negative profiles (with `verdict="BENIGN"` and empty `iocs`/`techniques`), and `guard=False` accounts for roughly 45–55% of examples

### Requirement: QLoRA training configuration
Training SHALL load `Qwen/Qwen2.5-Coder-3B-Instruct` in 4-bit NF4 with double quantization, compute dtype bfloat16 on GPUs that support it and float16 otherwise, LoRA r=16, alpha=32, dropout=0.05 on `q_proj`, `k_proj`, `v_proj`, `o_proj`, `gate_proj`, `up_proj`, `down_proj`, and `max_seq_length=3072`. Loss SHALL be computed on assistant tokens only. When a validation split (`<stem>.val.jsonl`) is present, training SHALL track `eval_loss` periodically, apply weight decay, select the lowest-`eval_loss` checkpoint, and write `loss_history.json`.

#### Scenario: Independent validation split
- **WHEN** `build` runs
- **THEN** it writes `<stem>.jsonl`, `<stem>.eval.jsonl`, and `<stem>.val.jsonl` with zero shared sample SHA-256 hashes across any pair of splits

### Requirement: Training sanity evaluation
At the end of training or via the standalone `eval` subcommand, the script SHALL evaluate a model (base or merged QLoRA) on the OOD held-out set (supporting batched generation) and report JSON validity rate, verdict accuracy on adversarial (overall, no-guard, and stealth), benign, and clean malicious reports, technique recall, IOC Precision/Recall/F1, extractive grounding rate, and injection alert recall. Standalone `merge` and `eval` CLI subcommands SHALL allow resuming merge/evaluation across Colab sessions and comparing Base vs QLoRA metrics side by side.

#### Scenario: Standalone Base vs QLoRA comparison
- **WHEN** `train_qlora.py eval` runs with `--compare-with <base_metrics.json>`
- **THEN** it writes a side-by-side comparison table showing the delta on every held-out metric
