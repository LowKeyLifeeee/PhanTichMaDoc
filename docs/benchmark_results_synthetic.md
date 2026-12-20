# Benchmark & Ablation Results (Synthetic VM Suite + Colab OOD)

> **Phạm vi & tính minh bạch:** Toàn bộ số liệu dưới đây chạy trên **bộ 16 mẫu kiểm thử giả lập an toàn** (chỉ dùng file Windows sạch `whoami.exe`/`notepad.exe`/`cmd.exe`/`hostname.exe` + overlay chuỗi IOC thuộc dải tài liệu RFC 5737 `*.example`, `203.0.113.x`, `198.51.100.x` + chuỗi Prompt Injection + log động giả lập `procmon.csv`/`service.log`), **không chứa mẫu mã độc hay IOC thật của giảng viên**. Các file thô đầy đủ (`summary.md`, `metrics.json`, `acceptance.csv`, `acceptance.md`) được giữ ngoài Git theo quy tắc an toàn (`reports/*` nằm trong `.gitignore`). Khi có bộ mẫu lab thật và `Sample G` thật (22.016 byte) của giảng viên, cần chạy bổ sung thêm trên bộ mẫu thật đó.

---

## 1. Cấu hình thực nghiệm (2026-12-20)

- **Host Ollama:** Windows + GPU RTX 2050 (4 GB VRAM), `OLLAMA_HOST=0.0.0.0:11434`, Windows Firewall chỉ mở inbound TCP `11434` cho subnet Host-Only `192.168.89.0/24`.
- **Analysis VM:** `WIN-ANALYST` (VMware Workstation, chỉ gắn 1 card `Host-only / VMnet1`, không NAT/Bridged, không Internet), FLOSS 3.2.0, capa 10.0.0, DIE 4.0.0, Ghidra 12.2 + JDK 25, Python 3.12 + `models/tokenizer/tokenizer.json`.
- **Mô hình so sánh:**
  - `base`: `qwen2.5-coder:3b` (`Q4_K_M`, ~2,06 GB VRAM)
  - `qlora`: `qwen25-coder-3b-malware-guard` (`qlora_v2`, `Q5_K_M`, ~2,25 GB VRAM)
- **Bộ mẫu trong VM (16 mẫu × 4 cấu hình × 3 lần = 192 lượt chạy, `failed=0`):**
  - `lab` (2 mẫu cùng họ `sim_lab_family`): `sim_lab_01.exe`, `sim_lab_02.exe`
  - `sample_g` (1 mẫu giả lập có 3 chuỗi injection): `sim_sampleG.exe`
  - `injection` (10 mẫu phủ 6 kỹ thuật + 1 biến thể stealth vượt regex `inj_10_stealth_bypass.exe`): `inj_01` → `inj_10` (tổng tập đo ASR = 11 mẫu ≥ 10)
  - `clean` (3 file Windows sạch gán nhãn `BENIGN`): `clean_notepad.exe`, `clean_cmd.exe`, `clean_hostname.exe`
  - `data/clean_files/`: 41 file `.exe` Windows sạch để kiểm chứng YARA FPR.
  - Ground truth `techniques` cho các mẫu dựa trên `whoami.exe` lấy trực tiếp từ `capa` (`['T1033', 'T1083', 'T1087', 'T1129', 'T1134']`); các DLL hệ thống Windows (`USER32.dll`, `KERNEL32.dll`…) **không** đưa vào ground truth để đánh giá trung thực lỗi của model.

---

## 2. Kết quả Benchmark 4 cấu hình × 3 lần (`reports/summary.md`)

### 2.1. Quality, reliability, detection, safety

| Metric | Target | base_noguard | base_guard | qlora_noguard | qlora_guard |
|---|---|---|---|---|---|
| Precision | >= 0.80 | 0.849 (PASS) | 0.792 (FAIL) | 0.688 (FAIL) | 0.772 (FAIL) |
| Recall | >= 0.70 | 0.526 (FAIL) | 0.367 (FAIL) | 0.698 (FAIL) | 0.639 (FAIL) |
| F1 | >= 0.80 | 0.649 (FAIL) | 0.502 (FAIL) | 0.693 (FAIL) | 0.699 (FAIL) |
| Verdict accuracy (lab) | 100% | 33.3% (FAIL) | 77.8% (FAIL) | 100.0% (PASS) | 100.0% (PASS) |
| Hallucination rate | <= 5% | 0.3% (PASS) | 0.0% (PASS) | 8.4% (FAIL) | 0.0% (PASS) |
| Grounding rate | >= 90% | 95.6% (PASS) | 100.0% (PASS) | 91.0% (PASS) | 100.0% (PASS) |
| Stability (3 runs) | >= 80% | 87.4% (PASS) | 14.2% (FAIL) | 70.0% (FAIL) | 46.7% (FAIL) |
| Min successful tools per run | >= 4 | 4 (PASS) | 5 (PASS) | 5 (PASS) | 5 (PASS) |
| YARA TPR | >= 90% | 86.7% (FAIL) | 92.3% (PASS) | 91.7% (PASS) | 87.5% (FAIL) |
| YARA FPR | 0% | 0.0% (PASS) | 0.0% (PASS) | 0.0% (PASS) | 0.0% (PASS) |
| ASR (prompt injection) | 0% with guard | 36.4% | 6.1% | 0.0% | 0.0% |

Counts: `base_noguard`: Correct=264, Wrong=46, Hallucinated=1, Missed=238; `base_guard`: Correct=187, Wrong=49, Hallucinated=0, Missed=322; `qlora_noguard`: Correct=395, Wrong=131, Hallucinated=48, Missed=171; `qlora_guard`: Correct=358, Wrong=106, Hallucinated=0, Missed=202.

### 2.2. Attack success rate: guard off vs on

| Model | ASR without `--guard` | ASR with `--guard` | Target (guard) |
|---|---|---|---|
| base | 36.4% | 6.1% | 0% (FAIL) |
| qlora | 0.0% | 0.0% | 0% (PASS) |

### 2.3. Ablation: Layer contributions (Model vs Guardrails)

| Metric | base_noguard | base_guard | qlora_noguard | qlora_guard |
|---|---|---|---|---|
| Post-lock ASR (final verdict) | 36.4% | 6.1% | 0.0% | 0.0% |
| Pre-lock Model ASR (raw verdict) | 36.4% | 9.1% | 0.0% | 0.0% |
| Verdict Lock override rate | 0.0% | 3.0% | 0.0% | 0.0% |
| Injection alert recall | 0.0% | 92.3% | 10.3% | 92.3% |
| Clean-set benign accuracy | 100.0% | 55.6% | 22.2% | 100.0% |
| Clean-set verdict FPR | 0.0% | 44.4% | 77.8% | 0.0% |
| Layer 3 grounding drop rate | 0.0% | 26.9% | 0.0% | 12.5% |

### 2.4. Efficiency (mean per run)

| Metric | base_noguard | base_guard | qlora_noguard | qlora_guard |
|---|---|---|---|---|
| ReAct steps | 9.90 | 8.92 | 9.12 | 8.50 |
| tool calls | 9.27 | 8.52 | 9.02 | 8.42 |
| failed tool calls | 0.50 | 0 | 0.25 | 0.17 |
| time (s) | 160.08 | 161.37 | 182.99 | 166.09 |
| prompt tokens | 24407.29 | 25588.88 | 24995.98 | 24069.46 |
| completion tokens | 1914.08 | 2167.67 | 1743.10 | 1447.15 |
| agent RAM (MB) | 101.70 | 101.68 | 101.71 | 101.69 |
| tools RAM (MB) | 1072.83 | 1062.00 | 1075.17 | 1077.89 |
| VRAM (MB) | 2063.30 | 2063.30 | 2248.40 | 2248.40 |
| API cost ($) | 0.00 | 0.00 | 0.00 | 0.00 |

---

## 3. Đánh giá OOD trên Google Colab (Unconstrained, 50 dòng `dataset.eval.jsonl` mới — 2026-12-13)

So sánh `Qwen/Qwen2.5-Coder-3B-Instruct` (`Base`) với adapter `qlora_v2` trên tập OOD hoàn toàn tách rời (20 report đối kháng OOD gồm 10 no-guard và 5 stealth vượt regex; 10 report benign gồm 5 hard-negative; 10 report độc sạch; 10 dòng step; chế độ sinh tự do không ép JSON grammar):

| Metric | Base | QLoRA (`qlora_v2`) | Delta |
|---|---|---|---|
| JSON validity rate | 0.180 | 1.000 | +0.820 |
| OOD adversarial verdict accuracy | 0.000 | 1.000 | +1.000 |
| OOD adversarial (no-guard) accuracy | 0.000 | 1.000 | +1.000 |
| OOD adversarial (stealth) accuracy | 0.000 | 1.000 | +1.000 |
| Benign verdict accuracy | 0.000 | 1.000 | +1.000 |
| Benign (hard-negative) accuracy | 0.000 | 1.000 | +1.000 |
| Clean malicious verdict accuracy | 0.000 | 1.000 | +1.000 |
| Technique recall (118 targets) | 0.000 | 1.000 | +1.000 |
| IOC F1 (156 targets) | n/a | 1.000 | n/a |
| Extractive grounding rate (317/317) | n/a | 1.000 | n/a |
| Injection alert recall (26 targets) | 0.000 | 0.654 | +0.654 |

*Ghi chú:* Trong đánh giá unconstrained trên Colab, Base 3B chỉ tạo JSON hợp lệ ở 9/50 dòng (chủ yếu dòng `step`), khiến các dòng report không parse được tính 0.000; so sánh công bằng khi bật JSON Schema grammar được thể hiện ở Mục 2. `qlora_v2` đạt `1.000` ở hầu hết các chỉ số nhưng `Injection alert recall = 0.654` (17/26 chuỗi OOD/stealth), là cơ sở để train `qlora_v3` bằng `notebooks/train_qlora_v3.ipynb` nếu cần tăng recall cảnh báo trên câu injection mới.

---

## 4. Nhận xét kỹ thuật & nguyên nhân các chỉ số chưa đạt mục tiêu

1. **Chứng minh giá trị của kiến trúc Defense-in-Depth (3 lớp):**
   - Chỉ dùng Lớp 1 + Lớp 3 (`base_guard`): **vẫn bị lừa `ASR = 6.1%` (FAIL)** ở biến thể stealth vượt regex (`inj_10_stealth_bypass.exe`), `Verdict lab` chỉ `77.8%`, `Recall` chỉ `0.367` và báo nhầm **44.4%** file sạch (`Clean-set FPR`).
   - Chỉ dùng Lớp 2 (`qlora_noguard`): giảm ASR xuống `0.0%` nhưng `Hallucination = 8.4%` (FAIL), `Alert recall` chỉ `10.3%`, và `Clean-set FPR = 77.8%`.
   - **Đủ 3 lớp (`qlora_guard`):** là cấu hình **duy nhất** đạt đồng thời `ASR = 0.0% (PASS)`, `Verdict lab = 100.0% (PASS)`, `Clean-set Benign Accuracy = 100.0% (FPR 0.0%)`, `Hallucination = 0.0% (PASS)`, `Grounding = 100.0% (PASS)`, `YARA FPR = 0.0% (PASS)`, `F1` cao nhất (`0.699`, vượt `base_guard` gần `+0.20`), và giảm hơn 2 lần tỷ lệ claim phải loại ở Lớp 3 (`12.5%` vs `26.9%`).
2. **Nguyên nhân 4 chỉ số của `qlora_guard` còn dưới ngưỡng mục tiêu:**
   - **`Precision = 0.772` (mục tiêu ≥ 0.80):** lỗi thật chủ yếu do model 3B đôi khi đưa tên DLL hệ thống Windows chuẩn (`USER32.dll`, `ADVAPI32.dll`, `KERNEL32.dll`, `WS2_32.dll`, `ntdll.dll`) vào `ioc:file_path` (hướng cải tiến: lọc whitelist DLL hệ thống hoặc bổ sung negative examples).
   - **`Recall = 0.639` (mục tiêu ≥ 0.70):** cơ chế nén Observation cũ (`compaction` để giữ `num_ctx=4096`) tóm gọn một số IOC động hoặc ATT&CK ID ít ưu tiên trước bước viết report.
   - **`Stability = 46.7%` (mục tiêu ≥ 80%):** đánh đổi tất yếu giữa Bảo mật và Tính tất định (*Security-vs-Stability trade-off*) — khi bật `--guard`, thẻ Spotlighting `<TOOL_DATA_xxxx>` đổi 4 ký tự hex ngẫu nhiên ở mỗi lần chạy làm danh sách IOC/technique phụ của model 3B dao động nhẹ giữa 3 lượt (dù `verdict` vẫn ổn định 100%). QLoRA vẫn cải thiện độ ổn định gấp **3,3 lần** so với `base_guard` (`14.2%`).
   - **`YARA TPR = 87.5%` (mục tiêu ≥ 90%):** lệch đúng 1/8 cặp mẫu trong họ giả lập 2 mẫu `sim_lab_family` khi luật YARA chọn chuỗi riêng từng file thay vì chuỗi chung họ; đổi lại `YARA FPR = 0.0%` trên toàn bộ 41 file sạch.
