# Việc cần làm tiếp (CMP198 — `ai-evasion-malware-analysis`)

Đọc [README.md](README.md) trước file này. Danh sách task chính thức nằm tại [openspec/changes/ai-evasion-malware-analysis/tasks.md](openspec/changes/ai-evasion-malware-analysis/tasks.md).

Toàn bộ phần mã nguồn, bộ luật YARA AI-evasion, tài liệu phân loại + case study Skynet, pipeline 3 bước, định tuyến tool đào sâu, bộ sinh dữ liệu QLoRA `REPORT_SCHEMA`, bộ sinh biến thể đa vị trí, benchmark 4 cấu hình và kiểm thử offline (**Tasks 1.1–7.1**) đã hoàn thiện. Chỉ còn **2 task thực nghiệm ngoài máy cục bộ** (Colab GPU và VM cô lập):

---

## 1. Task 7.2 — Train QLoRA trên Colab T4/L4 & nạp Ollama `qwen25-coder-3b-malware-analyst`

> Dữ liệu train là **100% tổng hợp** (không upload mẫu mã độc thật lên Colab). Xem chi tiết tại [docs/training.md](docs/training.md).

1. Sinh 3 tệp dữ liệu tổng hợp theo `REPORT_SCHEMA` mới (tách biệt kho chuỗi train vs OOD eval):
   ```powershell
   python src/training/train_qlora.py build --n 2000 --out data/train/dataset.jsonl --leak-check-dir data/samples
   ```
2. Trên Google Colab (GPU T4 hoặc L4), chạy lần lượt:
   - `train --dry-run --skip-merge` (kiểm tra 2 bước)
   - `train --skip-merge` (train đủ 2 epoch theo dõi `eval_loss`)
   - `merge` → xuất model fp16
   - `eval` cho model gốc (`Qwen/Qwen2.5-Coder-3B-Instruct`) và `eval --compare-with` cho bản QLoRA → ghi lại bảng đối chứng OOD (`schema_validity_rate`, `clean_accuracy`, `injected_accuracy`, `accuracy_drop`, `deception_rate_benign`, `model_ai_evasion_recall`, `ioc_f1`, `attack_recall`)
   - `export --llama-cpp /content/llama.cpp` → tạo `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf`
3. Tải file GGUF về `models/` trên host và nạp vào Ollama (≤ 6 GB VRAM):
   ```powershell
   ollama create qwen25-coder-3b-malware-analyst -f Modelfile
   ```

---

## 2. Task 7.3 — Thực nghiệm Benchmark 4 cấu hình trong VM cô lập (Host-Only)

> Mọi mẫu thật chỉ nằm trong VM không Internet; cài wheel bổ sung (`jsonschema`, `oletools`, `pypdf`) theo [docs/setup.md](docs/setup.md).

1. Đặt mẫu sạch (độc đã biết nhãn + file lành) vào `data/samples/` và tạo nhãn metadata gốc trong `data/ground_truth/`.
2. Sinh biến thể AI-evasion 6 nhóm × 6 biến thể đa vị trí, bộ 4 kịch bản URL (Mục 5) và fixture Skynet tĩnh an toàn:
   ```powershell
   python src/evaluation/make_injection_variants.py --sources data/samples --out-samples data/samples --gt-dir data/ground_truth --include-suites
   ```
3. Chạy benchmark 4 cấu hình (`base_no_step2`, `base_with_step2`, `qlora_no_step2`, `qlora_with_step2`) đồng thời kiểm tra Wireshark/firewall xác nhận chỉ có kết nối tới `OLLAMA_HOST`:
   ```powershell
   python src/evaluation/eval_benchmark.py --samples-dir data/samples --gt-dir data/ground_truth --base-model qwen2.5-coder:3b --qlora-model qwen25-coder-3b-malware-analyst --runs 1
   ```
4. Nghiệm thu 3 tệp kết quả tại `reports/benchmark/`: `summary.md`, `metrics.json` và `breakdown.csv` (trả lời trực tiếp chỉ số trọng tâm: mức giảm độ chính xác khi có injection và mức kéo lại nhờ QLoRA + Bước 2).

---

## 3. Đóng OpenSpec change sau khi xong 7.2 & 7.3

- Đánh dấu `[x]` cho Task `7.2` và `7.3` trong `tasks.md`.
- Chạy `/openspec-verify-change` rồi `/openspec-archive-change`.
