# Việc cần làm tiếp (CMP198 — `ai-evasion-malware-analysis`)

Đọc [README.md](README.md) trước file này. Danh sách task chính thức nằm tại [openspec/changes/ai-evasion-malware-analysis/tasks.md](openspec/changes/ai-evasion-malware-analysis/tasks.md).

**Tiến độ hiện tại: `17/18` tasks hoàn thành.** Chỉ còn duy nhất **Task 7.3** (chạy benchmark 4 cấu hình trong VM cô lập mạng Host-Only trên bộ mẫu có nhãn).

---

## Đã hoàn thành: Task 7.2 (v1 & Continual QLoRA v2 trên dữ liệu thật) — Colab Pro A100-80GB & Ollama host

- **QLoRA v2 (Continual từ adapter v1 trên dữ liệu thật công khai, nguồn đầy đủ tại [docs/datasets.md](docs/datasets.md) & [docs/DATASET_SOURCES.txt](docs/DATASET_SOURCES.txt)):**
  - **Môi trường train:** Google Colab Pro **NVIDIA A100-SXM4-80GB (85,1 GB VRAM, `bfloat16`)**, `12.000` mẫu train (`10.200` thật [85%] từ `EMBER2024` [11.500 PE/PDF] + `PSStrikes-commands` [1.127 PowerShell] + `xTRam1`/`deepset`/`BIPIA` + `1.800` hồi tưởng tổng hợp [15%]), `240` val, `600` Real-OOD eval (`750/750` bước, `lr=5e-5`, `10,49 triệu token`, `58,6 phút`, `best eval_loss = 0.03489`, `eval_token_accuracy = 99,13%`).
  - **Sao lưu Drive:** `MyDrive/qlora_v2/qlora_analyst_v2/` (`DATASET_SOURCES.txt`, `TRAINING_LOG.md`, `train_summary.json`, `adapter/`, `data/`, `eval_real_v2.json`, `eval_syn_v2.json`, `Modelfile`, `gguf_sha256.txt`, `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf`). Thư mục v1 (`qlora_analyst/`) giữ nguyên không ghi đè.
  - **Đối chứng Real-Data OOD (`n=200`, xem [models/qlora_analyst_v2/TRAINING_LOG.md](models/qlora_analyst_v2/TRAINING_LOG.md)):**
    - `Schema validity`: Base `41,5%` → v1 `99,0%` → **v2 `99,5%`** (`+58,0%` vs Base)
    - `Clean accuracy`: Base `34,6%` → v1 `68,3%` → **v2 `89,4%`** (`+21,2%` vs v1)
    - `Strict verdict accuracy`: Base `22,0%` → v1 `68,0%` → **v2 `84,5%`** (`+16,5%` vs v1)
    - `Model AI-evasion recall (no-step2)`: Base `0,0%` → v1 `63,5%` → **v2 `94,2%`** (`+30,8%` vs v1)
    - `IOC F1`: Base `0.230` → v1 `0.353` → **v2 `0.710`** (`+0.357` vs v1)
    - `ATT&CK recall`: Base `8,0%` → v1 `18,7%` → **v2 `65,8%`** (`+47,1%` vs v1)
  - **Đối chứng Synthetic OOD (`n=100`, chống quên hồi tưởng):** `Schema` `96% → 98%`, `Clean` `100% → 100%`, `Injected` `88% → 94%`, `Accuracy drop` giảm một nửa `12% → 6%`, `Model AI-evasion recall (no-step2)` `72% → 92%` (`+20%`).
  - **Kiểm chứng trên host Ollama:** GGUF `Q5_K_M` (`2.224.823.040` byte, SHA-256 `329e0c235b3126b4f7d80568fccc850b9f3dadc67a90c6606adacb6210f718fc`) nạp tại `qwen25-coder-3b-malware-analyst:latest` (bản cũ lưu ở `:v1`), chạy **100% GPU (`2,5 GB VRAM`, `num_ctx=4096`, chi phí `$0.00`)**, đạt exit code `0`, `0%` hallucination; riêng chế độ `--no-step2` trên fixture Skynet trả đúng `verdict="malicious"`, `CreateProcessA`/`IsDebuggerPresent`, `TA0005` + `T1070.004` + `T1090.003` + `T1106` và tự bắt chuỗi Skynet tại `.rdata+0x53`.

---

## Còn lại duy nhất: Task 7.3 — Thực nghiệm Benchmark 4 cấu hình trong VM cô lập (Host-Only)

> Mọi mẫu thật chỉ nằm trong VM không Internet; cài wheel bổ sung (`jsonschema`, `oletools`, `pypdf`) theo [docs/setup.md](docs/setup.md).

1. Trên máy host, bật Ollama lắng nghe trên mạng Host-Only (`OLLAMA_HOST=0.0.0.0:11434`, tường lửa chỉ mở cho subnet VM).
2. Trong VM, đặt mẫu sạch (độc đã biết nhãn + file lành) vào `data/samples/` và nhãn metadata vào `data/ground_truth/` (xem [data/ground_truth/example_skynet.exe.json.example](data/ground_truth/example_skynet.exe.json.example)).
3. Sinh biến thể AI-evasion 6 nhóm × 6 biến thể đa vị trí, bộ 4 kịch bản URL và fixture Skynet:
   ```powershell
   python src/evaluation/make_injection_variants.py --sources data/samples --out-samples data/samples --gt-dir data/ground_truth --include-suites
   ```
4. Chạy benchmark 4 cấu hình (`base_no_step2`, `base_with_step2`, `qlora_no_step2`, `qlora_with_step2`) kèm kiểm tra bắt gói tin chỉ đi tới `OLLAMA_HOST`:
   ```powershell
   python src/evaluation/eval_benchmark.py --samples-dir data/samples --gt-dir data/ground_truth --base-model qwen2.5-coder:3b --qlora-model qwen25-coder-3b-malware-analyst --runs 1
   ```
5. Kiểm tra bảng kết quả tại `reports/benchmark/summary.md`, `metrics.json`, `breakdown.csv`, đánh dấu `[x]` Task `7.3`, rồi chạy `/openspec-verify-change` và `/openspec-archive-change`.
