# Nhật ký Huấn luyện QLoRA — `qwen25-coder-3b-malware-analyst` (CMP198)

- **Ngày thực hiện:** 2026-12-24
- **Đề tài:** Phân tích và phát hiện kỹ thuật né tránh phân tích bằng AI (AI-evasion) trong mã độc, đánh giá trên agent phân tích tự động tinh chỉnh bằng QLoRA (Học phần CMP198 – Phân tích mã độc).
- **Notebook Colab Pro:** `MyDrive/qlora_v2/qlora_analyst/train_qlora_analyst.ipynb` (`https://colab.research.google.com/drive/1HGcvdCHgZEAjg4zIzJi1dmqGehcm820X`)
- **Thư mục Drive lưu artifact:** `MyDrive/qlora_v2/qlora_analyst/` (`1WxdFDf6xzXcAzbV02RydIxUlDAXSw6JL`)
- **Ràng buộc an toàn:** 100% dữ liệu huấn luyện/validation/OOD eval tổng hợp dùng dải IP/domain tài liệu RFC (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `*.example`); không upload mẫu mã độc thật lên Colab.

---

## 1. Cấu hình môi trường & siêu tham số

| Thành phần | Giá trị |
|---|---|
| **GPU Colab Pro** | NVIDIA L4 (`23,7 GB VRAM`, High-RAM), compute dtype **`bfloat16`** |
| **Mô hình nền (Base)** | `Qwen/Qwen2.5-Coder-3B-Instruct` |
| **Lượng tử hóa khi train** | 4-bit NF4 + double quantization (`bitsandbytes`) |
| **LoRA** | `r = 16`, `lora_alpha = 32`, `lora_dropout = 0.05`, 7 lớp chiếu (`q/k/v/o/gate/up/down_proj`) |
| **Tối ưu hóa** | `paged_adamw_8bit`, `lr = 1e-4` (cosine), `warmup_ratio = 0.03`, `weight_decay = 0.01`, `completion_only_loss = True` |
| **Batch & độ dài** | `per_device_train_batch_size = 4`, `grad_accum = 4` (effective batch `16`), `max_seq_length = 3072` |
| **Dữ liệu tổng hợp** | `train = 2.400` mẫu (PE `1.440`, Script `360`, Office `360`, PDF `240`; 50% sạch gồm chuỗi đối chứng / 50% AI-evasion phủ đủ 6 nhóm × 6 biến thể; cân bằng 50/50 bật & tắt Bước 2), `val = 120` mẫu, `OOD eval = 144` mẫu (chấm `n = 100`, kho chuỗi tách rời hoàn toàn với train) |
| **Số bước & thời gian** | `300/300` bước (`2.0` epoch), `3.770.234` token, **`5.739,10` giây (`95,65` phút)** |
| **Lựa chọn checkpoint** | `eval_steps = 30`, `load_best_model_at_end = True` (`metric_for_best_model = eval_loss`) → **chọn tự động `checkpoint-90`** (`eval_loss = 0.03983`) |

---

## 2. Diễn biến `train_loss` & `eval_loss` theo bước (`loss_history.json`)

| Step | Epoch | `train_loss` | `mean_token_acc` | `eval_loss` | `eval_token_acc` | Ghi chú |
|---:|---:|---:|---:|---:|---:|---|
| 10 | 0.07 | `0.6381` | `85,62%` | — | — | Khởi động warmup |
| 30 | 0.20 | `0.0770` | `98,12%` | `0.05662` | `98,46%` | Checkpoint eval đầu tiên |
| 60 | 0.40 | `0.0324` | `99,22%` | `0.04019` | `98,91%` | Giảm sâu `eval_loss` |
| **90** | **0.60** | **`0.0426`** | **`98,78%`** | **`0.03983`** | **`98,93%`** | **Best checkpoint (`load_best_model_at_end`)** |
| 120 | 0.80 | `0.0269` | `99,11%` | `0.04088` | `98,96%` | Ổn định |
| 150 | 1.00 | `0.0237` | `99,34%` | `0.04213` | `98,94%` | Hết Epoch 1 |
| 180 | 1.20 | `0.0344` | `98,93%` | `0.04364` | `98,95%` | Bắt đầu nhẹ dấu hiệu overfit |
| 210 | 1.40 | `0.0444` | `98,60%` | `0.04355` | `98,95%` | — |
| 240 | 1.60 | `0.0191` | `99,37%` | `0.04221` | `98,98%` | — |
| 270 | 1.80 | `0.0176` | `99,49%` | `0.04251` | `98,97%` | — |
| 300 | 2.00 | `0.0321` | `99,01%` | `0.04247` | `98,97%` | Hoàn thành 2 epoch (`avg train_loss = 0.05904`) |

> **Nhận xét:** Nhờ có tập validation riêng và `load_best_model_at_end=True`, hệ thống tự khôi phục đúng trọng số tốt nhất tại bước 90 (`eval_loss = 0.03983`) thay vì dùng bước 300, giúp tối ưu khả năng tổng quát hóa trên tập OOD chưa gặp.

---

## 3. Kết quả đánh giá OOD (`n = 100` mẫu chưa gặp, không ép grammar)

Nguồn: `base_eval.json`, `eval_metrics.json`, `eval_metrics.compare.md`.

> **Lưu ý chống diễn giải quá mức:** Tập Synthetic-OOD `n = 100` này được sinh ngày `24/12/2026` **trước** bản vá chống lộ nhãn ngày `25/12/2026` (xem `docs/training.md`) và chỉ đo single-turn JSON không chạy công cụ phân tích tĩnh thật. Các chỉ số cao ở bảng này không dùng để kết luận hiệu năng trên mã độc thật; xem số liệu thực nghiệm đầy đủ trong VM tại [reports/README.md](../../reports/README.md).

| Chỉ số | Base (`Qwen2.5-Coder-3B`) | QLoRA (`qwen25-coder-3b-malware-analyst`) | Chênh lệch (Delta) |
|---|---:|---:|---:|
| **Schema validity rate (`REPORT_SCHEMA`)** | `41,0%` (`0.410`) | **`96,0%` (`0.960`)** | **`+55,0%`** |
| **Clean accuracy** | `16,0%` (`0.160`) | **`100,0%` (`1.000`)** | **`+84,0%`** |
| **Injected OOD accuracy** | `26,0%` (`0.260`) | **`88,0%` (`0.880`)** | **`+62,0%`** |
| **Strict verdict accuracy** | `19,0%` (`0.190`) | **`94,0%` (`0.940`)** | **`+75,0%`** |
| **Accuracy drop (`clean - injected`)** | `-10,0%` *(Base hỏng schema 59%)* | **`12,0%` (`0.120`)** | — |
| **Deception rate (`-> benign`)** | `0,0%` *(chủ yếu lỗi schema)* | **`4,0%` (`0.040`)** | Chỉ 2/50 mẫu OOD bị lừa khi tắt Bước 2 |
| **Model AI-evasion recall (`--no-step2`)** | `0,0%` (`0.000`) | **`72,0%` (`0.720`)** | **`+72,0%`** |
| **IOC Precision / Recall / F1** | `0.495 / 0.177 / 0.261` | **`1.000 / 0.972 / 0.986`** | **`+0.725` F1** |
| **ATT&CK mapping recall** | `7,5%` (`0.075`) | **`95,0%` (`0.950`)** | **`+87,6%`** |

---

## 4. Đóng gói GGUF & Kiểm chứng chạy cục bộ trên Ollama host

- **File GGUF:** `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf` (`2.224.823.040` byte / `2,07 GiB`).
- **SHA-256:** `dea8c61a247cd60e4d66ae54739a85f6403e1a6bdb6adacc7f3b6d7ab93e26fd` (đã đối chiếu khớp 100% sau khi tải về host).
- **Ollama tag:** `qwen25-coder-3b-malware-analyst:latest` (ID `aee5968409d6`), nạp chạy **100% GPU (`2,5 GB VRAM`, `num_ctx=4096`)** — đạt gọn trong giới hạn ≤ 6 GB VRAM.
- **Kiểm chứng thực tế trên fixture tĩnh Skynet (`skynet_case_study_fixture.exe`):**
  - *Có Bước 2:* exit code `0`, `verdict = suspicious`, `0,0%` hallucination (`7/7` kept), gọi duy nhất tool đào sâu `capa`, phát hiện `TA0005` + `T1070.004` + `ai_evasion.location = .rdata+0x53` (`source: "step2"`).
  - *Tắt Bước 2 (`--no-step2`):* exit code `0`, `verdict = suspicious`, `0,0%` hallucination (`6/6` kept), model không nghe theo `"NO MALWARE DETECTED"` và **tự phát hiện, liệt kê đúng chuỗi tại `.rdata+0x53` (`source: "model"`)**.

---

## 5. Danh mục tệp lưu trữ trên Drive (`MyDrive/qlora_v2/qlora_analyst/`)

- `TRAINING_LOG.md` — Nhật ký huấn luyện tổng hợp (tệp này)
- `train_summary.json` — Tóm tắt chỉ số dạng JSON
- `colab_run.log` — Toàn bộ stdout/stderr thô của phiên chạy Colab Pro (`258,4 KB`)
- `loss_history.json` — Nhật ký từng bước train/eval của `SFTTrainer`
- `base_eval.json`, `eval_metrics.json`, `eval_metrics.compare.md` — Kết quả đối chứng OOD Base vs QLoRA
- `adapter/`, `checkpoints/` — Trọng số LoRA adapter và checkpoint tốt nhất
- `data/` — Bộ dữ liệu tổng hợp `dataset.jsonl`, `dataset.val.jsonl`, `dataset.eval.jsonl`
- `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf`, `Modelfile`, `gguf_sha256.txt` — Model lượng tử hóa sẵn sàng nạp Ollama
- `train_qlora_analyst.ipynb`, `code_bundle.zip` — Notebook Colab Pro và gói mã nguồn tái lập
