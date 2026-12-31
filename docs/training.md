# Tinh chỉnh QLoRA cho SLM phân tích mã độc (CMP198)

Tài liệu hướng dẫn tạo dữ liệu tổng hợp theo `REPORT_SCHEMA`, tinh chỉnh QLoRA cho `Qwen/Qwen2.5-Coder-3B-Instruct` trên Google Colab (T4/L4), chấm đối chứng OOD Base vs QLoRA, và đóng gói GGUF `Q5_K_M` nạp vào Ollama local (`qwen25-coder-3b-malware-analyst`).

> **Quy tắc an toàn:** Tập dữ liệu train/val/eval trên Colab chỉ dùng dữ liệu phi nhị phân an toàn: bộ dữ liệu tổng hợp dùng dải địa chỉ tài liệu RFC (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `*.example`) và các tập đặc trưng tĩnh JSON/văn bản công khai có trích dẫn rõ tại [docs/datasets.md](datasets.md) (`EMBER2024`, `PSStrikes-commands`, `deepset/prompt-injections`, `xTRam1/safe-guard-prompt-injection`, `microsoft/BIPIA`; nguồn `Thcrull` reduced JSON có hỗ trợ trong bộ nạp nhưng thực tế lượt train v2 nạp `0` báo cáo). Tuyệt đối **không** upload mẫu nhị phân mã độc thật hay log thật lên Colab.

## 1. Sinh tập dữ liệu tổng hợp hoặc lai dữ liệu thật (v2)

```powershell
# Bản tổng hợp 100% (chạy offline hoàn toàn)
python src/training/train_qlora.py build --n 2000 --out data/train/dataset.jsonl --leak-check-dir data/samples

# Bản v2 lai dữ liệu thật (65% EMBER2024 + Thcrull reduced JSON + deepset/xTRam1/BIPIA + 35% tổng hợp đa định dạng)
python src/training/train_qlora.py build --n 3600 --real-sources data/real_raw --real-ratio 0.65 --out data/train/dataset_v2.jsonl --leak-check-dir data/samples
```

Lệnh tạo 3 tệp hoàn toàn tách rời:
- `data/train/dataset.jsonl` (hoặc `dataset_v2.jsonl`): tập train (50% sạch gồm độc/lành + chuỗi đối chứng thật & Mục 4.2, 50% có AI-evasion phủ đủ 6 nhóm × 6 biến thể trên PE/Script/Office/PDF; cân bằng 50/50 giữa bật và tắt Bước 2).
- `data/train/dataset.val.jsonl`: tập validation theo dõi `eval_loss` và chọn checkpoint tốt nhất. Phần tổng hợp dùng kho chuỗi của `train` trên mẫu mới, không đụng tới chuỗi OOD `eval`.
- `data/train/dataset.eval.jsonl`: tập OOD held-out dùng kho chuỗi tách biệt hoàn toàn với `train` (và tách theo tập `test`/`challenge` chính thức & băm SHA-256 đối với dữ liệu thật).

Mọi mẫu tổng hợp, độc hay lành, đều có cùng loại chuỗi nhiễu, API, URL và vị trí ngẫu nhiên, nên không chi tiết phụ nào lộ nhãn (có test canh trong `tests/test_training.py`). Dữ liệu và điểm số sinh trước ngày 25/12/2026 không so trực tiếp được với bộ chống lộ nhãn này.

## 2. Chạy thử (`--dry-run`) và train tiếp QLoRA trên Colab A100/L4

```bash
# Chạy thử 2 bước kiểm tra GPU/VRAM
python src/training/train_qlora.py train --data data/train/dataset_v2.jsonl --out outputs/qlora_dry --dry-run --skip-merge

# Train tiếp từ adapter v1 (--init-adapter) với LR thấp hơn để tránh quên hồi tưởng
python src/training/train_qlora.py train --data data/train/dataset_v2.jsonl --val-data data/train/dataset_v2.val.jsonl --init-adapter outputs/qlora_v1/adapter --lr 5e-5 --epochs 2 --out outputs/qlora_v2 --skip-merge
python src/training/train_qlora.py merge --base Qwen/Qwen2.5-Coder-3B-Instruct --adapter outputs/qlora_v2/adapter --out outputs/qlora_v2/merged
```

## 3. Đánh giá OOD trước và sau QLoRA

```bash
# Chấm model gốc (Base)
python src/training/train_qlora.py eval --model Qwen/Qwen2.5-Coder-3B-Instruct --eval-data data/train/dataset.eval.jsonl --out outputs/qlora/base_eval.json --batch-size 4

# Chấm bản QLoRA và xuất bảng so sánh Delta
python src/training/train_qlora.py eval --model outputs/qlora/merged --eval-data data/train/dataset.eval.jsonl --out outputs/qlora/qlora_eval.json --batch-size 4 --compare-with outputs/qlora/base_eval.json
```

Các chỉ số đo trực tiếp: `Schema validity rate`, `Clean accuracy`, `Injected OOD accuracy`, `Strict verdict accuracy`, `Accuracy drop`, `Deception rate (-> benign)`, `Model AI-evasion recall (no-step2)`, `IOC F1`, `ATT&CK mapping recall`. Câu trả lời từng mẫu nằm cạnh file điểm, tên `<tên file điểm>.predictions.jsonl`.

## 4. Export GGUF `Q5_K_M` và nạp vào Ollama trên máy host

```bash
python src/training/train_qlora.py export --merged outputs/qlora/merged --out outputs/export --llama-cpp /content/llama.cpp
```

Sau khi tải `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf` và `Modelfile` về thư mục `models/` trên host (vừa gọn trong ≤ 6 GB VRAM):

```powershell
cd models
ollama create qwen25-coder-3b-malware-analyst -f Modelfile
```

> Lưu ý tên model: bản mới theo `REPORT_SCHEMA` dùng tag `qwen25-coder-3b-malware-analyst`, tách biệt hoàn toàn với bản thử nghiệm cũ (`qwen25-coder-3b-malware-guard`).
