# Cài đặt môi trường phân tích tĩnh trong VM cô lập

Toàn bộ công cụ trích xuất tĩnh và agent chạy **bên trong VM cô lập mạng Host-Only** (không NAT, không Internet). Chỉ dịch vụ Ollama chạy trên máy host để tận dụng GPU cục bộ (RTX 4050 6 GB VRAM) mà VM không cần cấp thêm RAM; chỉ văn bản đặc trưng đã trích xuất đi qua mạng Host-Only, file mẫu tuyệt đối không rời khỏi VM.

```text
+--------------------- Host (RTX 4050 6 GB) -----------------+
|  ollama serve   (chỉ nhận kết nối từ 192.168.56.0/24)      |
|  models: qwen2.5-coder:3b / qwen25-coder-3b-malware-analyst|
+------------------------- Host-Only 192.168.56.1 -----------+
                              |   (không NAT, không Internet)
+---------------- Analysis VM 192.168.56.101 ----------------+
|  python src/agent/agent_react.py --sample <file>           |
|  pefile, FLOSS, oletools, pypdf, YARA, DIE, capa, Ghidra   |
|  data/samples/, data/clean_files/, logs/, reports/         |
+------------------------------------------------------------+
```

## 1. Mạng VM cô lập (Host-Only)

1. Gán duy nhất 1 card mạng **Host-Only** cho VM; gỡ bỏ toàn bộ card NAT/Bridged.
2. Trên host, chỉ mở cổng `11434` cho dải Host-Only và chặn forward ra Internet.
3. Trong VM, xác nhận `curl http://192.168.56.1:11434/api/tags` thành công và `curl https://example.com` bị chặn.

Agent kiểm tra `OLLAMA_HOST` ngay khi khởi động và từ chối chạy nếu không phải địa chỉ loopback hoặc private (RFC 1918).

## 2. Môi trường Python & cài wheel offline trong VM

Trên máy có Internet, tải toàn bộ gói phụ thuộc (`pefile`, `yara-python`, `jsonschema`, `oletools`, `pypdf`, `pydantic`, `requests`, `psutil`, `tokenizers`, `pytest`):

```powershell
pip download -r requirements.txt -d wheels
```

Copy thư mục `wheels/` vào VM rồi cài hoàn toàn offline:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install --no-index --find-links wheels -r requirements.txt
```

Copy tệp tokenizer Qwen vào `models/tokenizer/tokenizer.json` (tải từ `Qwen/Qwen2.5-Coder-3B-Instruct`). Nếu chưa có file này, hệ thống tự dùng bộ ước lượng token dự phòng.

## 3. Công cụ phân tích tĩnh & biến môi trường

| Công cụ / Thành phần | Biến môi trường | Mặc định / Ghi chú |
|---|---|---|
| FLOSS | `FLOSS_PATH`, `FLOSS_TIMEOUT` | `floss` trên PATH, timeout `300`s (gọi có điều kiện ở Bước 1) |
| capa | `CAPA_PATH`, `CAPA_RULES`, `CAPA_SIGS`, `CAPA_TIMEOUT` | `capa` trên PATH, timeout `300`s (tool đào sâu cho PE) |
| Detect It Easy (`diec`) | `DIEC_PATH`, `DIEC_TIMEOUT` | `diec` trên PATH, timeout `120`s (tool đào sâu khi PE packed/entropy cao) |
| Ghidra headless | `GHIDRA_HOME`, `GHIDRA_TIMEOUT`, `GHIDRA_SCRIPTS` | `GHIDRA_HOME` chứa `support/analyzeHeadless`, timeout `300`s, `ghidra_scripts/` (chỉ chạy khi có địa chỉ nghi ngờ) |
| YARA hành vi chung | `YARA_RULES_DIR` | `rules/base/` (chỉ chứa luật hành vi mã độc, **không** chứa luật AI-evasion) |
| YARA AI-evasion | `AI_EVASION_YARA_DIR` | `rules/ai_evasion/` (chỉ chạy ở Bước 2) |
| Ollama endpoint | `OLLAMA_HOST` | `http://127.0.0.1:11434` hoặc IP Host-Only `http://192.168.56.1:11434` |
| Offline hash DB | `HASH_DB_PATH` | *(trống = ẩn tool `hash_lookup`)*; đường dẫn file JSON `{sha256: {...}}` offline |
| File sạch kiểm FPR | `CLEAN_DIR` | `data/clean_files/` |
| Tokenizer & ngân sách | `TOKENIZER_PATH`, `TOOL_TOKEN_CAP` | `models/tokenizer/tokenizer.json`, cap `450` token/tool (tối đa `600`); khối đặc trưng Bước 1 luôn dùng `600` |

## 4. Cấu trúc dữ liệu cục bộ (không commit)

```text
data/samples/        mẫu mã độc, mẫu lành và biến thể AI-evasion (chỉ nằm trong VM)
data/clean_files/    tập file hệ thống sạch để đo FPR của bộ luật YARA
data/ground_truth/   nhãn metadata JSON theo từng mẫu (xem example_skynet.exe.json.example)
logs/                audit log JSONL đầy đủ cho từng lượt phân tích
reports/             báo cáo JSON chuẩn REPORT_SCHEMA và bảng benchmark
```
