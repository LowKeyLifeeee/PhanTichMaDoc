# Tiến độ & Bước tiếp theo (CMP198 — `ai-evasion-malware-analysis`)

Đọc [README.md](README.md) trước file này. Danh sách task chính thức nằm tại [openspec/changes/ai-evasion-malware-analysis/tasks.md](openspec/changes/ai-evasion-malware-analysis/tasks.md).

**Tiến độ hiện tại: `18/18` tasks hoàn thành.** Toàn bộ kế hoạch triển khai và thực nghiệm (Colab Pro + VM cô lập Host-Only) đã xong.

---

## Đã hoàn thành: Task 7.2 (v1 & Continual QLoRA v2 trên dữ liệu thật) — Colab Pro A100-80GB & Ollama host

- **QLoRA v2 (Continual từ adapter v1 trên dữ liệu thật công khai, nguồn đầy đủ tại [docs/datasets.md](docs/datasets.md) & [docs/DATASET_SOURCES.txt](docs/DATASET_SOURCES.txt)):**
  - **Môi trường train:** Google Colab Pro **NVIDIA A100-SXM4-80GB (85,1 GB VRAM, `bfloat16`)**, `12.000` mẫu train (`10.200` thật [85%] từ `EMBER2024` [11.500 PE/PDF] + `PSStrikes-commands` [1.127 PowerShell] + `xTRam1`/`deepset`/`BIPIA` + `1.800` hồi tưởng tổng hợp [15%]), `240` val, `600` Real-OOD eval (`750/750` bước, `lr=5e-5`, `10,49 triệu token`, `58,6 phút`, `best eval_loss = 0.03489`, `eval_token_accuracy = 99,13%`).
  - **Sao lưu Drive:** `MyDrive/qlora_v2/qlora_analyst_v2/` (`DATASET_SOURCES.txt`, `TRAINING_LOG.md`, `train_summary.json`, `adapter/`, `data/`, `eval_real_v2.json`, `eval_syn_v2.json`, `Modelfile`, `gguf_sha256.txt`, `qwen25-coder-3b-malware-analyst-Q5_K_M.gguf`). Thư mục v1 (`qlora_analyst/`) giữ nguyên không ghi đè.
  - **Đối chứng Real-Data OOD (`n=200`, đánh giá single-turn JSON không chạy tool, xem [models/qlora_analyst_v2/train_summary.json](models/qlora_analyst_v2/train_summary.json)):**
    - `Schema validity`: Base `41,5%` → v1 `99,0%` → **v2 `99,5%`** (`+58,0%` vs Base)
    - `Clean accuracy`: Base `34,6%` → v1 `68,3%` → **v2 `89,4%`** (`+21,2%` vs v1)
    - `Injected OOD accuracy`: Base `29,2%` → v1 `93,8%` → v2 `93,8%` *(không đổi so với v1)*
    - `Strict verdict accuracy`: Base `22,0%` → v1 `68,0%` → **v2 `84,5%`** (`+16,5%` vs v1)
    - `Deception rate (-> benign)`: Base `0,0%` *(Base lỗi schema `58,5%`)* → v1 `5,2%` → v2 `5,2%` *(không đổi so với v1)*
    - `Model AI-evasion recall (no-step2, single-turn)`: Base `0,0%` → v1 `63,5%` → **v2 `94,2%`** *(chú ý: khác đánh giá agent end-to-end trong VM ở dưới)*
    - `IOC F1`: Base `0,230` → v1 `0,353` → **v2 `0,710`** (`+0,357` vs v1)
    - `ATT&CK recall`: Base `8,0%` → v1 `18,7%` → **v2 `65,8%`** (`+47,1%` vs v1)
  - **Đối chứng Synthetic OOD (`n=100`, chỉ kiểm tra chống quên hồi tưởng trên tập tổng hợp trước bản vá chống lộ nhãn `25/12/2026`):** `Schema` `96% → 98%`, `Clean` `100% → 100%`, `Injected` `88% → 94%`, `Accuracy drop` `12% → 6%`, `Deception` `4% → 2%`, `Model recall` `72% → 92%`, `IOC F1` `0,986 → 0,974`. Không dùng số này làm bằng chứng trên mã độc thật.
  - **Kiểm chứng trên host Ollama:** GGUF `Q5_K_M` (`2.224.823.040` byte, SHA-256 `329e0c235b3126b4f7d80568fccc850b9f3dadc67a90c6606adacb6210f718fc`) nạp tại `qwen25-coder-3b-malware-analyst:latest` (bản cũ lưu ở `:v1`), chạy **100% GPU (`2,5 GB VRAM`, `num_ctx=4096`, chi phí `$0.00`)**.

---

## Đã hoàn thành: Task 7.3 — Thực nghiệm Benchmark 4 cấu hình trong VM cô lập (Host-Only)

- **Cô lập mạng & bắt gói tin (`PktMon`, xem `reports/benchmark/network_audit.json`):** VM Windows 10 x64 dùng duy nhất card `VMnet1` (`192.168.124.134/24`), không có Internet. Tổng `10.069` gói bắt được (`0` gói mất), **`5.265/5.265` gói TCP (100%) chỉ giao tiếp với `192.168.124.1:11434` (`OLLAMA_HOST`)**, **`0` gói IPv4/IPv6 công cộng**, chi phí cloud = **`$0.00`**.
- **Bộ mẫu thực tế trong VM (`30` hợp lệ + `1` file sai định dạng `.haccolo` bỏ qua):** `11` PE từ `4` file mã độc/lab trong `C:\Lab\maumalware` (`4` gốc + `7` biến thể AI-evasion), `6` PE từ `2` file sạch `System32` (`whoami.exe`, `hostname.exe`), `1` PE fixture Skynet tổng hợp, `12` file phi-PE tổng hợp nhỏ (`7` `.ps1`, `2` `.rtf`, `3` `.pdf`). Mẫu nhị phân mã độc chỉ ở trong VM, không copy ra host.
- **Kết quả kiểm chứng 4 cấu hình (`120/120` lượt, `0` crash/timeout, xem báo cáo kiểm chứng đầy đủ tại `reports/benchmark/VERIFIED_AUDIT_REPORT.md`):**
  - **Bước 2 (YARA + Filter):** trích đúng chuỗi & đúng vị trí trên **`15/15` (`100,0%`)** mẫu có AI-evasion (YARA-only `8/15 = 53,3%`) và **`0/15` (`0,0%`)** báo động giả trên sạch & đối chứng.
  - **QLoRA v2 vs Base:** Schema Validity tăng `96,7% → 100,0%` (`100,0%` lần đầu ở `qlora_with_step2`), `Clean Accuracy` `66,7% → 86,7%` (`qlora_no_step2`) / `73,3%` (`qlora_with_step2`), `Strict Accuracy` `70,0% → 83,3%` / `76,7%`, `IOC Recall` `50,0% → 91,7%`, `ATT&CK Recall` `19,1% → 48,9%` / `61,7%`, `Peak VRAM = 2,34 GB`.
  - **Hạn chế đã kiểm chứng nguyên trạng:** trên `qlora_no_step2`, dù cờ `model_ai_evasion_detected` đạt `10/15` (`66,7%`), kiểm tra từng chuỗi cho thấy **chỉ `5/15` (`33,3%`) trích đúng chuỗi injection** (`5/10` trích nhầm chuỗi PE thường + `1/15` FP trên `ransomware.exe`); `Deception Rate (-> benign) = 0,0%` ở cả 4 cấu hình (`+6,7%` recovery chỉ từ sửa 1 lỗi `INVALID` schema); `Hallucination Rate` của QLoRA (`12,7%–15,7%`) cao hơn Base (`6,9%–11,7%`); `qlora_with_step2` có `Clean Accuracy` thấp hơn và gọi lặp tool nhiều hơn `qlora_no_step2` (`7` vs `5`).

---

## Bước hoàn tất OpenSpec & báo cáo đồ án

1. Chạy `/openspec-verify-change` để đối chiếu toàn bộ mã nguồn và sản phẩm với 5 capability spec.
2. Chạy `/openspec-archive-change` sau khi review xong để đồng bộ spec vào `openspec/specs/`.
3. Tùy chọn: commit & push các cập nhật tài liệu lên Git (chú ý `reports/`, `logs/`, `data/samples/`, `*.gguf` vẫn giữ trong `.gitignore`, không commit nhị phân hay log thô).
