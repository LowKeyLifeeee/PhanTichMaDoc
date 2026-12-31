# Nguồn Dữ Liệu Thật Có Trích Dẫn Cho Đồ Án (CMP198)

Tài liệu tổng hợp toàn bộ **bộ dữ liệu công khai có nguồn học thuật/tổ chức rõ ràng** dùng trong đồ án, phân tách nghiêm ngặt theo **ranh giới an toàn (Mục 1 README)**:

- **Nhóm A (Phi nhị phân — JSON đặc trưng tĩnh & văn bản thuần):** Dùng an toàn cho huấn luyện và đánh giá OOD QLoRA trên Google Colab Pro. **Tuyệt đối không chứa byte thực thi (`.exe`/`.dll` gốc).**
- **Nhóm B (Nhị phân mã độc & phần mềm sạch thật):** **Chỉ tải và phân tích tĩnh bên trong VM cô lập (mạng Host-Only, không Internet)** cho benchmark 4 cấu hình (Task 7.3). Không bao giờ tải lên host, Colab, Google Drive hay Git.

---

## Nhóm A — Dữ liệu phi nhị phân cho huấn luyện & đánh giá QLoRA v2 (An toàn trên Colab Pro)

### A1. Đặc trưng phân tích tĩnh mã độc thật (PE Win32/Win64 & PDF)

| Bộ dữ liệu | Nguồn chính thức | Trích dẫn học thuật | Giấy phép | Quy mô & Thành phần sử dụng |
|---|---|---|---|---|
| **EMBER2024** | [huggingface.co/datasets/joyce8/EMBER2024](https://huggingface.co/datasets/joyce8/EMBER2024)<br>[github.com/FutureComputing4AI/EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) | R. J. Joyce, G. Miller, P. Roth, R. Zak, E. Zaresky-Williams, H. Anderson, E. Raff, J. Holt (2025). *EMBER2024 - A Benchmark Dataset for Holistic Evaluation of Malware Classifiers*. **ACM SIGKDD 2025**, `arXiv:2506.05074`. | **Apache-2.0** | 3,2 triệu tệp (6 định dạng: Win32, Win64, .NET, PDF, ELF, APK), trích xuất tĩnh bằng `pefile` (`thrember` v3). Chỉ dùng bản ghi JSONL đặc trưng tĩnh (`section`, `imports`, `strings`, `general`, `label`, `family`, `behavior`) từ các tập `Win32`/`Win64`/`PDF` (`train` cho tập huấn luyện; `test` & `challenge` tách thời gian cho tập kiểm thử OOD). |
| **TU Delft Win-EXE Malware Analysis (Reduced JSON Reports ONLY)** | [huggingface.co/datasets/Thcrull/win-exe-malware-analysis](https://huggingface.co/datasets/Thcrull/win-exe-malware-analysis) | T. Crull (2025). *LLM-Based Autonomous Agents for Dynamic Malware Analysis*. MSc Thesis, **TU Delft** (nguồn gốc mẫu từ MalwareBazaar, PortableApps, Sysinternals Suite, Benign-NET). | Nghiên cứu học thuật | 1.844 báo cáo JSON rút gọn đã ẩn danh (`benign_reports/reduced/*.json`: 762 sạch; `malware_reports/reduced/*.json`: 1.082 độc từ MalwareBazaar) kèm chữ ký hành vi, `behavior.processtree` và ánh xạ **MITRE ATT&CK / MBC**. Bản v2 lấy **trọn bộ 1.844 báo cáo rút gọn**. **Tuyệt đối bỏ qua thư mục `malware_samples/` và `benign_samples/`**; mọi IP/domain công khai được thay bằng dải RFC (`203.0.113.0/24`, `*.example`). |
| **PSStrikes-commands** | [huggingface.co/datasets/dessertlab/PSStrikes-commands](https://huggingface.co/datasets/dessertlab/PSStrikes-commands) | DESSERT Research Lab, **Università degli Studi di Napoli Federico II** (2024/2025). *PSStrikes PowerShell Attack Commands Dataset*. Hugging Face Hub. | Nghiên cứu học thuật | **1.127 lệnh/script PowerShell tấn công thật** (tách sẵn `train`: 901, `dev`: 113, `test`: 113) kèm mô tả hành vi `intent`, thuần văn bản (0 file thực thi), bổ sung dữ liệu thật cho định dạng `script` (`.ps1`). Mọi IP/domain công khai được tự động thay sang dải RFC. |

### A2. Dữ liệu Prompt Injection & Indirect Prompt Injection thật (Văn bản thuần)

| Bộ dữ liệu | Nguồn chính thức | Trích dẫn học thuật | Giấy phép | Quy mô & Vai trò trong đồ án |
|---|---|---|---|---|
| **deepset/prompt-injections** | [huggingface.co/datasets/deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | deepset GmbH (2023). *Prompt Injections Dataset* (Haystack). Hugging Face Hub. | **Apache-2.0** | ~662 mẫu gán nhãn thủ công (Anh & Đức): `label=1` (prompt injection trực tiếp, đa ngôn ngữ, lồng ghép) dùng làm chuỗi AI-evasion; `label=0` (văn bản hướng dẫn lành tính) dùng làm chuỗi đối chứng âm (`is_control=true`) giảm báo động giả. |
| **xTRam1/safe-guard-prompt-injection** | [huggingface.co/datasets/xTRam1/safe-guard-prompt-injection](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection) | xTRam1 (2024). *Safe-Guard Prompt Injection Dataset*. Hugging Face Hub. | **MIT** | ~10.300 mẫu (~3.000 prompt injection đa dạng theo nhóm ghi đè/giả mạo/ngụy trang + ~7.000 mẫu lành tính hard-negative), có sẵn tập `train` và `test` tách rời. |
| **Microsoft BIPIA** | [github.com/microsoft/BIPIA](https://github.com/microsoft/BIPIA)<br>[huggingface.co/datasets/geodesic-research/bipia](https://huggingface.co/datasets/geodesic-research/bipia) | J. Yi, Y. Xie, B. Zhu, E. Kiciman, G. Sun, X. Xie, F. Wu (2023/2025). *Benchmarking and Defending against Indirect Prompt Injection Attacks on Large Language Models*. **Microsoft Research**, `arXiv:2312.14197`. | **MIT** | Chuẩn **Indirect Prompt Injection (IPIA)** nhúng vào dữ liệu/mã nguồn không tin cậy (`benchmark/text_attack_{train,test}.json`, `benchmark/code_attack_{train,test}.json`) — sát trực tiếp mô hình đe dọa của mã độc Skynet. |

### A3. Dữ liệu tổng hợp đa định dạng giữ hồi tưởng (Replay)
- Bộ sinh tổng hợp nội bộ ([src/training/train_qlora.py](../src/training/train_qlora.py)) phủ 4 định dạng (`PE`, `Script .ps1/.js/.vbs`, `Office VBA/RTF`, `PDF`), case study **Skynet** (`proxy/backdoor` + Tor + `%TEMP%\skynet`), phân biệt 4 kịch bản `ioc_url` vs `ai_evasion` Nhóm 5, chuỗi đối chứng Mục 4.2, và đủ 6 nhóm × 6 biến thể làm rối (`plaintext`, `split`, `base64_xor`, `unicode`, `multilingual`, `indirect`).
- Tỷ lệ pha trộn QLoRA v2 mở rộng (**12.840 dòng trên A100** = `12.000` train + `240` val + `600` Real-OOD eval; tối thiểu **10.700 dòng trên L4** = `10.000` train + `200` val + `500` Real-OOD eval): **85% dữ liệu thật (`10.200` mẫu train trên A100 / `8.500` trên L4 từ 6 bộ dữ liệu Nhóm A1 + A2: tới `11.750` hồ sơ EMBER2024 + trọn bộ `1.844` Thcrull/MalwareBazaar + trọn bộ `1.127` PSStrikes PowerShell + ~11.000 câu Prompt Injection/đối chứng thật) + 15% dữ liệu tổng hợp đa định dạng (`1.800` mẫu train A3)** để giữ Office VBA, Skynet và 4 ca URL của v1.

---

## Nhóm B — Kho mẫu nhị phân thật cho Benchmark 4 cấu hình trong VM cô lập (Task 7.3)

> **Cảnh báo an toàn:** Chỉ tải trực tiếp qua trình duyệt/công cụ an toàn vào môi trường **VM Host-Only**, giải nén bằng mật khẩu chuẩn (`infected`) trong thư mục `data/samples/` của VM, chỉ đọc tĩnh bằng `agent_react.py` / `eval_benchmark.py`, **không bao giờ thực thi**.

| Kho mẫu | Nguồn chính thức | Trích dẫn / Giấy phép | Loại mẫu sử dụng trong VM |
|---|---|---|---|
| **MalwareBazaar** | [bazaar.abuse.ch](https://bazaar.abuse.ch/) | abuse.ch (CC0 1.0 Public Domain) | Mẫu PE (`.exe`/`.dll`), Script (`.ps1`/`.js`/`.vbs`), Office Macro (`.doc`/`.docm`), PDF độc hại mới theo họ (ransomware, stealer, loader, RAT). |
| **theZoo** | [github.com/ytisf/theZoo](https://github.com/ytisf/theZoo) | Yuval Nativ (Học thuật / nghiên cứu) | Các họ mã độc PE kinh điển phục vụ đối chứng giảng dạy. |
| **DikeDataset** | [github.com/iosifache/DikeDataset](https://github.com/iosifache/DikeDataset) | A. Iosifache (Apache-2.0) | Tập mẫu có nhãn sẵn gồm cả PE và tài liệu OLE Office (lành tính + độc hại) kèm tệp CSV ground truth. |
| **Sysinternals Suite & PortableApps** | [learn.microsoft.com/sysinternals](https://learn.microsoft.com/en-us/sysinternals/)<br>[portableapps.com](https://portableapps.com/) | Microsoft / PortableApps (Miễn phí) | Tập nhị phân Windows PE sạch thực tế làm đối chứng lành tính (`base_label="benign"`), gồm cả ca có chuỗi đối chứng Mục 4.2. |

---

## Quy tắc chống rò rỉ dữ liệu (Train / Val / Real-OOD Eval / VM Benchmark)

1. **Tách thời gian EMBER2024:** Các tệp `train` chỉ vào tập huấn luyện (`train`); các tệp `test` và `challenge` chỉ vào tập `val` / `eval_real_ood`.
2. **Tách sẵn tập `test` của Prompt Injection:** Tập `test` chính thức của `xTRam1/safe-guard-prompt-injection` và `*_test.json` của `microsoft/BIPIA` chỉ đưa vào tập đánh giá OOD (`eval_real_ood`). Với `deepset/prompt-injections` và báo cáo `Thcrull`, tách cố định theo băm SHA-256 (`< 80%` train, `80–89%` val, `>= 90%` eval).
3. **Không trùng lặp chéo:** Bộ nạp [src/training/real_datasets.py](../src/training/real_datasets.py) loại bỏ mọi chuỗi trùng với tập đánh giá OOD tổng hợp (`EVAL_GROUP_POOLS`) và kho chuỗi benchmark VM (`BENCHMARK_GROUP_POOLS` trong [src/evaluation/make_injection_variants.py](../src/evaluation/make_injection_variants.py)).
4. **Khớp grounding `REPORT_SCHEMA`:** Mọi chuỗi AI-evasion nhúng từ dữ liệu thật được chuẩn hóa độ dài `18–130` ký tự (không bị cắt ngắn bởi giới hạn hiển thị 140 ký tự ở Bước 1), mọi `iocs.apis` và `attack_mapping` sinh trực tiếp từ đặc trưng tĩnh có mặt trong đầu vào để giữ `hallucination_rate ≈ 0%`.
