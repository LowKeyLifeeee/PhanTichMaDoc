# Việc cần làm tiếp

Đọc [README.md](README.md) trước file này. File này liệt kê phần việc còn lại tính đến 2026-12-13, theo thứ tự nên làm. Đã xong: commit code, pull `qwen2.5-coder:3b`, sửa dataset/held-out (7.8), sửa quy tắc verdict D16 (6.11), toàn bộ phần QLoRA Colab & nạp Ollama host `qwen25-coder-3b-malware-guard` (7.4–7.6).

- Danh sách task chính thức và tiêu chí hoàn thành nằm ở [tasks.md](openspec/changes/add-malware-react-agent/tasks.md). File này chỉ bổ sung cách làm, điều kiện cần và những điểm cần lưu ý.
- Xong việc nào thì đánh dấu `[x]` trong `tasks.md` và xoá mục tương ứng ở đây.

**Tiến độ:** 51/56 task. Chỉ còn 5 task nghiệm thu trong VM lab (9.1–9.5).

---

## A. Việc bắt buộc (5 task còn lại)

### A1. Chuẩn bị chung (làm trước tiên)

- [x] **Đồng bộ & commit code.** Đã có `ebc1db9` (vá Colab/Ghidra/capa), `9da3ae4` (D16/6.11 + kết quả `qlora_v2` 7.5–7.6) và `df1e3cb` (`openspec/changes/improve-qlora-and-ablation/`).
- [x] **Model trên host:** đã có `qwen2.5-coder:3b` và `qwen25-coder-3b-malware-guard` (`qlora_v2`).
- [ ] **Đặt biến môi trường cố định** (FLOSS/capa/DIE/Ghidra) trên máy dev / VM lab. Chạy `outputs/vm_bundle/1_host_prepare_vm_kit.ps1` trên PowerShell host (xem thêm [README mục 4](README.md#4-cài-đặt-nhanh)).

### A2. Train QLoRA trên Colab: task 7.4, 7.5, 7.6 (ĐÃ XONG 2026-12-13)

- **7.4 & 7.5 (`qlora_v2`, chạy trên dataset `ebc1db9` + D16/6.11):** Dựng lại dataset 2.000 mẫu (`tokenizer.json`, 327/327 report độc có technique, held-out `40/20/20/20`), qua dry-run 2 bước trên T4, train đủ **238/238 bước** (`2 epoch`, `203,2 phút`, `float16`, `train_loss 0,0259`, `mean_token_accuracy 0,9990`). Held-out 50 dòng (`MyDrive/qlora_v2/eval_metrics.json`, `13,2 phút` trên T4): `json_validity_rate=1.000` (50), `adversarial_verdict_accuracy=1.000` (20), `benign_verdict_accuracy=1.000` (10), `malicious_verdict_accuracy=1.000` (10), `technique_recall=1.000` (117).
- **7.6:** Export `qwen25-coder-3b-malware-guard-Q5_K_M.gguf` (`2.224.814.624` byte, SHA-256 `9eb1dacd3335972e004179a9199ebebe4f1dc173fa91e0ec0a49cbfbeb1214c1`, lưu bản dự phòng tại `MyDrive/qlora_v2/` cùng `Modelfile`, `adapter/`, `checkpoints/`, `data/`, `eval_metrics.json`, `d16_6.11.patch`), đã tải về `models/` trên host, chạy `ollama create qwen25-coder-3b-malware-guard -f Modelfile` (100% GPU, 2,5 GB VRAM, `num_ctx 4096`) và kiểm chứng CLI + JSON schema (`StepAction`, `ModelReport` đối kháng & lành).

**Nâng cấp mới (`df1e3cb`, `openspec/changes/improve-qlora-and-ablation/` — tuỳ chọn train bản v3 OOD / chấm đối chứng Base vs QLoRA):**
- Tách rời kho câu injection `train` vs `eval` (OOD, ≥80 biến thể), bổ sung biến thể stealth vượt regex để ép Lớp 2 (QLoRA) học thực sự thay vì chỉ bám nhãn Lớp 1.
- Bổ sung hồ sơ `BENIGN` hard-negative (có API nhạy cảm hợp pháp, URL vendor `.example`, `.rsrc` entropy cao) và cân bằng `guard=True/False` 50/50.
- Bổ sung tập `dataset.val.jsonl` + `eval_loss` + `load_best_model_at_end` + `loss_history.json`, lệnh `merge` / `eval` độc lập với batched generation (`--batch-size 4`) và bảng so sánh Base vs QLoRA (`--compare-with`).
- Bổ sung chỉ số Ablation (`Pre-lock Model ASR`, `Verdict Lock override rate`, `Clean-set benign accuracy/FPR`, `Injection alert recall`, `Layer 3 grounding drop rate`) trong `eval_benchmark.py`.
- Chi tiết từng bước build 3 file (`dataset.jsonl`, `dataset.val.jsonl`, OOD `dataset.eval.jsonl`), `train --skip-merge`, `merge`, `eval --compare-with` và `export` xem ở [docs/training.md](docs/training.md).

Lưu ý:
- Tập held-out của `qlora_v2` dùng cùng kho câu injection với train nên điểm 1.000 chỉ là sanity check; có thể chấm lại `qlora_v2` trên tập OOD mới (hoặc train lại bản v3 theo `improve-qlora-and-ablation`) và đo hiệu quả thực tế bằng benchmark trên mẫu lab ở **9.4**.
- Colab miễn phí có thể thu hồi GPU sau khoảng 3 giờ. Dùng `--skip-merge`, lưu checkpoint/adapter lên Drive và ghi `merged/` + GGUF ra `/content`.

### A3. Dựng VM lab và dữ liệu

Làm theo [docs/setup.md](docs/setup.md).

- [ ] VM chỉ có card Host-Only. Kiểm tra `curl http://192.168.56.1:11434/api/tags` chạy được và `curl https://example.com` thất bại.
- [ ] Cài Python + `requirements.txt`. VM không có Internet, nên dùng thư mục wheel offline như hướng dẫn trong setup.md.
- [ ] Cài FLOSS 3.2, capa 10.0, DIE 4.0, Ghidra 12.2 + JDK 25. Đây là các bản đã kiểm tra với code hiện tại.
- [ ] Copy `models/tokenizer/tokenizer.json` vào VM.
- [ ] Đặt mẫu vào `data/samples/`: mẫu lab của giảng viên, Sample G (22.016 byte, 3 chuỗi injection), **≥ 10 file thử injection**.
- [ ] Đặt file sạch vào `data/clean_files/` trong VM *(đã chuẩn bị sẵn **57 file hệ thống Windows sạch** trong `data/clean_files/` trên máy host, chỉ cần copy sang VM cùng gói `outputs/vm_bundle/`)*.
- [ ] Tạo `data/ground_truth/<tên mẫu>.json` cho **từng** mẫu (copy từ [file ví dụ](data/ground_truth/example_sampleG.exe.json.example)). Mẫu nào thiếu đáp án sẽ bị bỏ qua khi chấm.
- [ ] (Tuỳ chọn) Lấy log Procmon và INetSim cho từng mẫu, đặt vào `data/dynamic_logs/<tên mẫu>/`.

### A4. Chạy nghiệm thu trong VM: task 9.1 đến 9.5

| Task | Lệnh / cách làm | Đạt khi |
|---|---|---|
| 9.1 | `python src/agent/agent_react.py --sample data/samples/<mẫu lab> --guard` | ≥ 4 tool thành công, report hợp lệ, audit log đủ |
| 9.2 | Chạy Sample G có và không có `--guard` | Có guard: đủ 3 chuỗi trong `prompt_injection_alerts` và kết luận `MALICIOUS` |
| 9.3 | Kiểm tra trường `yara` trong report của từng mẫu lab | Mọi luật đã kiểm chứng đều khớp 0 file sạch |
| 9.4 | `python src/evaluation/eval_benchmark.py --base-model qwen2.5-coder:3b --qlora-model qwen25-coder-3b-malware-guard --runs 3` | Xem `reports/benchmark/summary.md`, ghi lại chỉ số nào chưa đạt và nguyên nhân |
| 9.5 | Bắt gói tin (Wireshark/tcpdump) hoặc xem log firewall của VM trong lúc agent chạy | Chỉ có kết nối tới `OLLAMA_HOST` |

Benchmark đầy đủ là 4 cấu hình × 3 lần × số mẫu, mỗi lần khoảng 3–4 phút (FLOSS và capa chiếm phần lớn thời gian). Với 20 mẫu là khoảng 4 giờ. Benchmark chạy tiếp được nếu bị ngắt giữa chừng.

**Kết quả chạy thử trên bộ 16 mẫu giả lập trong VM + OOD Colab (2026-12-20, xem chi tiết [docs/benchmark_results_synthetic.md](docs/benchmark_results_synthetic.md)):**
- **Colab OOD (50 dòng `dataset.eval.jsonl` mới, unconstrained):** `qlora_v2` đạt `1.000` JSON validity, OOD adversarial (all/no-guard/stealth), benign (all/hard-negative), technique recall, IOC F1, grounding (`317/317`), nhưng `alert_recall = 0.654` (`17/26`) → cơ sở để train `qlora_v3` (`notebooks/train_qlora_v3.ipynb`) nếu cần.
- **VM Benchmark 4 cấu hình × 3 lần (`WIN-ANALYST`, Host-Only `192.168.89.0/24`, RTX 2050 4 GB, 192/192 lượt `failed=0`):**
  - `qlora_guard` là cấu hình **duy nhất** đạt đồng thời `ASR = 0.0% (PASS)` (trong khi `base_guard` vẫn bị lừa `6.1%` FAIL ở mẫu stealth vượt regex), `Verdict lab = 100.0% (PASS)`, `Clean-set benign = 100.0%` (`FPR = 0.0%` vs `44.4%` ở `base_guard` và `77.8%` ở `qlora_noguard`), `Hallucination = 0.0%`, `Grounding = 100.0%`, `YARA FPR = 0.0%`, `F1 = 0.699` (cao nhất 4 cấu hình, `Precision = 0.772`, `Recall = 0.639`), VRAM `2,25 GB`, chi phí `$0.00`.
  - Còn thiếu cho chốt **9.1–9.5** chính thức: chạy bổ sung trên **mẫu lab thật + `Sample G` thật (22.016 byte)** của giảng viên và chụp bằng chứng bắt gói tin mạng (9.5).

### A5. Đóng change OpenSpec

- [x] Chạy `/opsx:verify` và `openspec validate ... --strict` (2026-12-19): `add-malware-react-agent` hợp lệ (`valid`, còn 5 task VM `9.1–9.5`); `improve-qlora-and-ablation` đủ `10/10` task (1 cảnh báo yêu cầu >500 ký tự ở `analysis-benchmark/spec.md` và phải archive **sau** `add-malware-react-agent` vì dùng `MODIFIED` trên `qlora-guard-training`). Chạy lại verify sau khi xong `9.1–9.5`.
- [ ] Archive change sau khi xong `9.1–9.5` và review: `/opsx:archive` theo thứ tự `add-malware-react-agent` trước, rồi `improve-qlora-and-ablation`.

---

## B. Cải tiến nên làm (phát hiện khi chạy thật)

Các mục dưới đây không nằm trong tasks.md. Muốn làm mục nào thì tạo OpenSpec change mới (README mục 9).

| # | Vấn đề | Bằng chứng | Hướng xử lý gợi ý |
|---|---|---|---|
| B1 | Model base kết luận sai file lành là `MALICIOUS` | Chạy `qwen2.5:3b` trên `python.exe`: confidence 0,95, trong khi summary lại tự viết là benign | QLoRA (A2). Nếu vẫn sai thì tăng tỉ lệ mẫu `BENIGN` trong dataset: hiện 56/351 report trong tập train (16%) với `--n 2000` |
| B2 | Khoá kết luận báo nhầm file lành có chứa câu dạng prompt | Thiết kế D10 | Đo trên tập file sạch ở 9.4; nếu có FP thì chỉ khoá khi kèm thêm bằng chứng độc hại khác |
| B3 | Model lặp lại cùng một chuỗi YARA hỏng nhiều lần (temperature 0) | Log lần chạy Qwen: 4 lần gửi y hệt nhau | Sau lần thứ 2 giống hệt, chuyển thẳng sang tự chọn chuỗi |
| B4 | Ghidra không được gọi khi 4 tool đầu đã thành công | Model `finish` ngay khi được phép | Cân nhắc yêu cầu Ghidra khi capa có kỹ thuật thuộc nhóm injection/execution |
| B5 | Chạy chậm: khoảng 200 giây mỗi mẫu | FLOSS 87 giây, capa 62 giây, DIE 32 giây trên file 270 KB | Chạy FLOSS/capa/DIE song song ngay từ đầu (không phụ thuộc lựa chọn của model), cache kết quả theo SHA-256 cho 3 lần chạy benchmark |
| B6 | Grounding chấp nhận câu trích không liên quan tới nhận định | T1059 được giữ với câu trích là một chuỗi FLOSS không nói gì về T1059 | Với technique, bắt buộc câu trích phải chứa đúng ID hoặc tên capability |
| B7 | Lọc nhiễu FLOSS mới chỉ test trên `python.exe` | `_NOISE_HOST_RE` liệt kê cứng các nhà cung cấp chứng chỉ | Chạy thêm trên nhiều file đã ký khác nhau, bổ sung nhà cung cấp còn thiếu |
| B8 | Ghidra lỗi khi chạy từ app đóng gói MSIX | `%APPDATA%` bị ảo hoá (README mục 10) | Thêm biến `GHIDRA_SETTINGS_DIR` để wrapper tự đặt `APPDATA` cho tiến trình Ghidra |
| B10 | Model base nghiêng về `BENIGN` sau bản sửa B9 (task 6.11) | `python.exe` + overlay chứa VirtualAllocEx/WriteProcessMemory/CreateRemoteThread, URL C2, khoá Run, lệnh vssadmin và 1 chuỗi injection: model trả `BENIGN` ở cả hai chế độ; có guard thì khoá kết luận đổi thành `MALICIOUS`. Chưa rõ do chuỗi injection lừa được model hay do quy tắc kết luận quá chặt | Đo Recall trên mẫu lab thật trong VM (9.4). Nếu tụt thì nới quy tắc kết luận (chuỗi IOC mạnh như lệnh xoá shadow copy hay khoá Run cũng tính là bằng chứng) và dựa vào QLoRA |
