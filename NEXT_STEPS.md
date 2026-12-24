# Việc cần làm tiếp (CMP198 — `ai-evasion-malware-analysis`)

Đọc [README.md](README.md) trước file này. Danh sách task chính thức nằm tại [openspec/changes/ai-evasion-malware-analysis/tasks.md](openspec/changes/ai-evasion-malware-analysis/tasks.md).

**Tiến độ hiện tại: `17/18` tasks hoàn thành.** Chỉ còn duy nhất **Task 7.3** (chạy benchmark 4 cấu hình trong VM cô lập mạng Host-Only trên bộ mẫu có nhãn).

---

## Đã hoàn thành: Task 7.2 — Huấn luyện QLoRA trên Colab Pro (NVIDIA L4) & nạp Ollama host

- **Môi trường train:** Google Colab Pro **NVIDIA L4 (23.7 GB VRAM, `bfloat16`)**, 2.400 mẫu tổng hợp (100% dải RFC, tách rời train/val/OOD eval), 2 epoch (`300/300` bước, `bs=4×4`, `eval_steps=30`).
- **Sao lưu Drive:** `MyDrive/qlora_v2/qlora_analyst/` (`adapter/`, `checkpoints/`, `data/`, `base_eval.json`, `eval_metrics.json`, `eval_metrics.compare.md`, `loss_history.json`, `Modelfile`, `gguf_sha256.txt`, `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf`).
- **Kết quả đối chứng OOD (`n=100` mẫu chưa gặp lúc train, xem [models/qlora_analyst/eval_metrics.compare.md](models/qlora_analyst/eval_metrics.compare.md)):**
  - `Schema validity rate`: `41,0%` → **`96,0%`** (`+55,0%`)
  - `Clean accuracy`: `16,0%` → **`100,0%`** (`+84,0%`)
  - `Injected OOD accuracy`: `26,0%` → **`88,0%`** (`+62,0%`)
  - `Strict verdict accuracy`: `19,0%` → **`94,0%`** (`+75,0%`)
  - `Model AI-evasion recall (no-step2)`: `0,0%` → **`72,0%`** (`+72,0%`)
  - `IOC F1`: `0.261` → **`0.986`** | `ATT&CK mapping recall`: `7,5%` → **`95,0%`**
- **Kiểm chứng trên host Ollama:** đã tải GGUF `Q5_K_M` (`2.224.823.040` byte, SHA-256 `dea8c61a247cd60e4d66ae54739a85f6403e1a6bdb6adacc7f3b6d7ab93e26fd`), nạp `qwen25-coder-3b-malware-analyst:latest` chạy **100% GPU (`2,5 GB VRAM`, `num_ctx=4096`)**, đạt exit code `0`, `0%` hallucination và tự phát hiện chuỗi Skynet tại `.rdata+0x53` ở cả 2 chế độ có và không Bước 2.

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
