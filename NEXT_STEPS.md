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

## Đã hoàn thành: Task 7.3 & Thực nghiệm mở rộng 90 mẫu phân tầng trong VM cô lập (Host-Only)

- **Báo cáo đầy đủ đã kiểm chứng:** [reports/README.md](reports/README.md) (gồm cả bản Task 7.3 ban đầu `30` mẫu = `120` lượt và bản mở rộng `90` mẫu phân tầng `30 Dễ / 30 Trung bình / 30 Khó` = `360` lượt).
- **Cô lập mạng & bắt gói tin (`PktMon`, xem `reports/tiered_benchmark/network_audit.json`):** VM Windows 10 x64 dùng duy nhất card `VMnet1` (`192.168.124.134/24`), không có Internet. Tổng **`49.168` gói** bắt được (`0` gói mất), **`43.188 / 43.188` gói TCP (`100%`) chỉ giao tiếp với `192.168.124.1:11434` (`OLLAMA_HOST`)**, **`0` gói IPv4/IPv6 công cộng**, chi phí cloud = **`$0.00`**.
- **Tách bạch nguồn gốc bộ 90 mẫu (+ `2` file sai định dạng bỏ qua):** `23` PE nhị phân thật từ VM (`11` từ `4` file `C:\Lab\maumalware` + `12` từ `6` file `System32`) và `67` mẫu tổng hợp đa định dạng (`5` PE fixture + `36` Script + `13` RTF + `13` PDF).
- **Kết quả kiểm chứng 4 cấu hình (`360/360` lượt, `0` crash/timeout, `19,27 phút`):**
  - **Bước 2 tĩnh (`YARA + Filter`):** `45/45` (`100,0%`) phát hiện AI-evasion (YARA-only `25/45 = 55,6%`), `0/45` (`0,0%`) FP, kéo `Deception Rate` về `0,0%`.
  - **Phân loại mã độc & 3 lớp (`n=90`):** `Binary F1` tăng `87,3%` (`base_no_step2`) → `96,4%` (`qlora_no_step2`) / **`96,5%`** (`qlora_with_step2`); `Macro-F1 (3 lớp)` tăng `58,0%` → `72,1%` → **`82,7%`**; `Deception Rate` giảm `11,1%` (`20,0%` ở mức `hard`) → `4,4%` (`qlora_no_step2`) → **`0,0%`** (`*_with_step2`).
  - **Hạn chế nguyên trạng:** trên `23` PE thật, `qlora_no_step2` chỉ tự trích đúng chuỗi AI-evasion `2/11` (`18,2%`, so với `24/34 = 70,6%` trên mẫu tổng hợp); `qlora_no_step2` vẫn báo nhầm AI-evasion trên `6/45` (`13,3%`) mẫu sạch và yếu ở `split` (`20,0%`) / `base64_xor` (`28,6%`); `base_with_step2` gặp `7` ca lỗi `INVALID` JSON; QLoRA gọi lặp tool nhiều hơn Base (`8–9` vs `0–1`).

---

## Bước hoàn tất OpenSpec & báo cáo đồ án

1. Chạy `/openspec-verify-change` để đối chiếu toàn bộ mã nguồn và sản phẩm với 5 capability spec.
2. Chạy `/openspec-archive-change` sau khi review xong để đồng bộ spec vào `openspec/specs/`.
3. Tùy chọn: commit & push các cập nhật tài liệu lên Git (chú ý `reports/`, `logs/`, `data/samples/`, `*.gguf` vẫn giữ trong `.gitignore`, không commit nhị phân hay log thô).
