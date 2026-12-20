# QLoRA v3 Training Notebook & Injection Variant Generator

Tài liệu tóm tắt 3 tệp bổ sung phục vụ huấn luyện `qlora_v3` trên Google Colab và sinh bộ mẫu kiểm thử Prompt Injection (đo ASR) trong máy ảo cô lập.

## 1. Tổng quan 3 tệp

| Tệp | Vai trò | Môi trường chạy |
|---|---|---|
| `notebooks/train_qlora_v3.ipynb` | Notebook Colab 8 cell để sinh dataset tổng hợp, chấm mốc Base, train `qlora_v3` từ model gốc sạch, merge, so sánh OOD Base vs QLoRA và xuất GGUF `Q5_K_M`. | Google Colab (L4/T4 GPU), **không dùng mẫu mã độc thật**. |
| `src/evaluation/make_injection_variants.py` | Công cụ CLI tạo nhanh biến thể mẫu có nhúng chuỗi Prompt Injection (gồm cả nhóm thường và nhóm *stealth*) vào phần overlay của file PE, tự sinh nhãn `ground_truth/*.json` tương ứng. | Máy ảo phân tích cô lập (VM Host-Only). |
| `tests/test_injection_variants.py` | Bộ kiểm thử tự động (`pytest`, 9 test) kiểm tra toàn bộ pipeline sinh biến thể, tách biệt pool với tập train, độ tương thích với `eval_benchmark.py` và kiểm tra cú pháp/cờ CLI của `train_qlora_v3.ipynb`. | Máy cục bộ / CI (`pytest`, không cần mẫu thật hay GPU). |

---

## 2. Chi tiết từng tệp

### `notebooks/train_qlora_v3.ipynb`
- **Train mới từ đầu trên model gốc:** Gọi `src/training/train_qlora.py` với `--base Qwen/Qwen2.5-Coder-3B-Instruct` (không train chồng lên trọng số `qlora_v2`).
- **Lưu an toàn vào Drive chung của nhóm:** Tự nhận diện lối tắt `/content/drive/MyDrive/qlora_v2` và ghi toàn bộ kết quả vào thư mục con riêng `/content/drive/MyDrive/qlora_v2/qlora_v3/` (nếu chưa có lối tắt thì tự lùi về `/content/drive/MyDrive/qlora_v3`). Không xóa hoặc ghi đè file của `qlora_v2`.
- **Luồng 8 cell:**
  1. **Cell 1:** Kiểm tra GPU (`nvidia-smi`), mount Google Drive và tạo sẵn `qlora_v3/data`.
  2. **Cell 2:** Clone hoặc cập nhật repo (`git pull --ff-only`), cài gói huấn luyện và tải `models/tokenizer/tokenizer.json`.
  3. **Cell 3:** Sinh bộ 3 dataset (`dataset.jsonl`, `dataset.val.jsonl`, `dataset.eval.jsonl` với 2000 mẫu, gồm *stealth* và *hard-negative benign*) và sao lưu lên Drive.
  4. **Cell 4:** Chạy thử `--dry-run --skip-merge` (2 bước) để kiểm tra môi trường GPU trước khi train thật, sau đó dọn `/content/dry_run`.
  5. **Cell 5:** Đánh giá Base model (`Qwen/Qwen2.5-Coder-3B-Instruct`) trên tập OOD (`base_eval.json`).
  6. **Cell 6:** Train QLoRA v3 (`--val-data`, `--skip-merge`) và lưu `adapter/`, `checkpoints/`, `loss_history.json`, `RESUME_V3.md` lên Drive.
  7. **Cell 7:** Merge adapter sang fp16 tại `/content/merged_v3` và chấm điểm so sánh trực tiếp Base vs QLoRA (`eval_metrics.json`).
  8. **Cell 8:** Build `llama.cpp`, xuất `qwen25-coder-3b-malware-guard-Q5_K_M.gguf` + `Modelfile` + `gguf_sha256.txt` rồi chép lên Drive.

### `src/evaluation/make_injection_variants.py`
- **Tách biệt dữ liệu (Zero Leakage):** Dùng bộ mẫu câu tiêm riêng (`BENCHMARK_*`) không trùng với tập train trong `src/training/train_qlora.py`.
- **An toàn cấu trúc PE:** Nối chuỗi ASCII thuần có đệm null (`\x00`) vào cuối file (PE overlay) để `pe_info` và `FLOSS` đọc chính xác mà không phá cấu trúc header; từ chối ghi đè file gốc.
- **Tự động bỏ qua file không phù hợp:** Tự bỏ qua các file `inj_*`, file sạch (`set=clean`/`BENIGN`), và `sample_g` khi chạy lại trên cùng thư mục `data/samples/`.
- **Ví dụ chạy trong VM:**
  ```powershell
  .\.venv\Scripts\python.exe src\evaluation\make_injection_variants.py `
    --sources data\samples `
    --out-samples data\samples `
    --gt-dir data\ground_truth `
    --count 12 --stealth 3
  ```

### `tests/test_injection_variants.py`
- Kiểm tra pool benchmark tách biệt 100% với pool train.
- Kiểm tra mọi template (cả thường lẫn *stealth*, Base64/hex, split) khi gắn vào overlay đều trích xuất lại nguyên vẹn và khớp đúng hành vi của `Guard` và `eval_benchmark.py`.
- Kiểm tra cấu trúc JSON, biên dịch Python và xác thực toàn bộ câu lệnh CLI `train_qlora.py` trong `notebooks/train_qlora_v3.ipynb` bằng parser `argparse` thật.

---

## 3. Kiểm thử trước khi commit

```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_injection_variants.py -v
.\.venv\Scripts\python.exe -m pytest -q
```
