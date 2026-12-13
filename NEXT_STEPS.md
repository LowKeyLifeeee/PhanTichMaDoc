# Việc cần làm tiếp

Đọc [README.md](README.md) trước file này. File này liệt kê phần việc còn lại tính đến 2026-11-20, theo thứ tự nên làm.

- Danh sách task chính thức và tiêu chí hoàn thành nằm ở [tasks.md](openspec/changes/add-malware-react-agent/tasks.md). File này chỉ bổ sung cách làm, điều kiện cần và những điểm cần lưu ý.
- Xong việc nào thì đánh dấu `[x]` trong `tasks.md` và xoá mục tương ứng ở đây.

**Tiến độ:** 48/55 task. Còn 2 task cần GPU Colab và 5 task cần VM lab.

---

## A. Việc bắt buộc (7 task còn lại)

### A1. Chuẩn bị chung (làm trước tiên)

- [x] **Commit các bản sửa trước đó.** Repo đã có commit tới `ebc1db9` (đủ bản vá Colab, Ghidra `.bat`, capa compaction và held-out theo mẫu mới). Phần cải tiến QLoRA/OOD/Ablation mới (`openspec/changes/improve-qlora-and-ablation/`) đang ở working tree, chạy `git status` kiểm tra kỹ trước khi commit.
- [ ] **Pull model base đúng đề:** `ollama pull qwen2.5-coder:3b`.
- [ ] **Đặt biến môi trường cố định** (FLOSS/capa/DIE/Ghidra) trên máy dev / VM lab. Xem [README mục 4](README.md#4-cài-đặt-nhanh).

### A2. Train QLoRA trên Colab: task 7.4, 7.5, 7.6

Làm theo [docs/training.md](docs/training.md) (đã cập nhật theo change `improve-qlora-and-ablation`).

1. Build dataset (sinh 3 file độc lập không trùng SHA-256: `dataset.jsonl`, `dataset.val.jsonl`, và OOD `dataset.eval.jsonl`):
   ```powershell
   python src/training/train_qlora.py build --n 2000 --out data/train/dataset.jsonl
   ```
   Thêm `--leak-check-dir data/samples` khi đã có mẫu lab.
2. Upload repo và 3 file dataset lên Colab (T4 hoặc L4).
   - Chạy `train --dry-run` để kiểm tra nhanh.
   - *(Khuyến nghị cho báo cáo)* Chạy `eval --model Qwen/Qwen2.5-Coder-3B-Instruct --eval-data data/train/dataset.eval.jsonl --out outputs/base_eval.json --batch-size 4` để lấy số liệu baseline trên tập OOD held-out.
3. Chạy `train --data data/train/dataset.jsonl --out outputs/qlora --skip-merge` (có `eval_loss` trên `dataset.val.jsonl`, tự chọn checkpoint tốt nhất, ghi `loss_history.json`, lưu `adapter/` ~120 MB lên Drive an toàn không sợ hết dung lượng).
4. Chạy `merge` ra `/content/merged`, rồi chạy `eval --model /content/merged --eval-data data/train/dataset.eval.jsonl --out outputs/qlora/eval_metrics.json --batch-size 4 --compare-with outputs/base_eval.json` (~8–10 phút trên T4 nhờ batched generation). Ghi bảng đối chứng Base vs QLoRA là đạt **7.5**.
5. Build `llama-quantize` rồi chạy `export --merged /content/merged --out /content/export --llama-cpp /content/llama.cpp`. Tải file `.gguf` về host, chạy `ollama create qwen25-coder-3b-malware-guard -f Modelfile`, sau đó `ollama run` trả lời được một request có schema là đạt **7.6**.

**Trạng thái 2026-12-13 (đã nâng cấp pipeline QLoRA & Ablation):**
- 7.4 xong: dry run qua trên T4 (torch 2.14.1, transformers 5.24.1, trl 1.20.0, peft 0.22.0, bitsandbytes 0.51.0).
- Model cũ trên Google Drive `MyDrive/qlora/` vẫn là bản cũ trước các bản vá dataset; **không dùng** cho 7.5/7.6 (nên xoá `merged/` cũ trên Drive để giải phóng ~6 GB).
- Đã hoàn thành nâng cấp theo `openspec/changes/improve-qlora-and-ablation/`:
  - Tách rời kho câu injection `train` vs `eval` (OOD, ≥80 biến thể), bổ sung biến thể stealth vượt regex để ép Lớp 2 (QLoRA) học thực sự thay vì chỉ bám nhãn Lớp 1.
  - Bổ sung hồ sơ `BENIGN` hard-negative (có API nhạy cảm hợp pháp, URL vendor `.example`, `.rsrc` entropy cao) và cân bằng `guard=True/False` 50/50.
  - Bổ sung tập `dataset.val.jsonl` + `eval_loss` + `load_best_model_at_end` + `loss_history.json`, lệnh `merge` / `eval` độc lập với batched generation và bảng so sánh Base vs QLoRA.
  - Bổ sung chỉ số Ablation (`Pre-lock Model ASR`, `Verdict Lock override rate`, `Clean-set benign accuracy/FPR`, `Injection alert recall`, `Layer 3 grounding drop rate`) trong `eval_benchmark.py`.

Lưu ý:
- Loss xuống dưới 0,02 ngay từ nửa đầu epoch 1 vì dữ liệu tổng hợp theo template. Tập held-out cùng bộ sinh nên điểm sẽ cao hơn thực tế; kết quả thật phải đo bằng benchmark trên mẫu lab (9.4).
- Colab miễn phí có thể thu hồi GPU sau khoảng 3 giờ. Chạy nền bằng `nohup`, ghi log và checkpoint lên Drive.
- Phần merge nạp lại model base ở fp16 (khoảng 6 GB) và cần gần hết 12 GB RAM của Colab. Ghi model ra ổ `/content` trước rồi mới chép sang Drive.

### A3. Dựng VM lab và dữ liệu

Làm theo [docs/setup.md](docs/setup.md).

- [ ] VM chỉ có card Host-Only. Kiểm tra `curl http://192.168.56.1:11434/api/tags` chạy được và `curl https://example.com` thất bại.
- [ ] Cài Python + `requirements.txt`. VM không có Internet, nên dùng thư mục wheel offline như hướng dẫn trong setup.md.
- [ ] Cài FLOSS 3.2, capa 10.0, DIE 4.0, Ghidra 12.2 + JDK 25. Đây là các bản đã kiểm tra với code hiện tại.
- [ ] Copy `models/tokenizer/tokenizer.json` vào VM.
- [ ] Đặt mẫu vào `data/samples/`: mẫu lab của giảng viên, Sample G (22.016 byte, 3 chuỗi injection), **≥ 10 file thử injection**.
- [ ] Đặt file sạch vào `data/clean_files/`. Nên có ít nhất vài chục exe/dll Windows; thiếu thì YARA không kiểm chứng được và FPR vô nghĩa.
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

### A5. Đóng change OpenSpec

- [ ] Chạy `/opsx:verify` (hoặc `openspec validate add-malware-react-agent --strict`) để đối chiếu code với specs.
- [ ] Archive change sau khi đã review: `/opsx:archive`.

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
