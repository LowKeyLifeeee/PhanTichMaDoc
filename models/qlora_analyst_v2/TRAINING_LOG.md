# Nhật ký Huấn luyện QLoRA v2 (Dữ liệu thật công khai + Hồi tưởng tổng hợp)

- **GPU:** `NVIDIA A100-SXM4-80GB` (85.1 GB VRAM)
- **Continual Init Adapter:** `/content/drive/MyDrive/qlora_v2/qlora_analyst/adapter`
- **Best checkpoint:** step `750`, `eval_loss=0.03489415720105171`
- **GGUF Q5_K_M SHA-256:** `329e0c235b3126b4f7d80568fccc850b9f3dadc67a90c6606adacb6210f718fc` (2224823040 bytes)

## Nguồn dữ liệu thật phi nhị phân đã nạp
```json
{
  "malware": {
    "train": 10387,
    "val": 929,
    "eval": 1304
  },
  "injections": {
    "train": 1893,
    "val": 11,
    "eval": 568
  },
  "controls": {
    "train": 2277,
    "val": 33,
    "eval": 616
  },
  "malware_sources": [
    "EMBER2024",
    "dessertlab/PSStrikes-commands"
  ],
  "prompt_sources": [
    "deepset/prompt-injections",
    "microsoft/BIPIA",
    "xTRam1/safe-guard-prompt-injection"
  ]
}
```

# Held-out OOD comparison: Base vs QLoRA v2 (Real+Syn)

| Metric | Base | QLoRA v2 (Real+Syn) | Delta |
|---|---|---|---|
| Schema validity rate | 0.415 | 0.995 | +0.580 |
| Clean accuracy | 0.346 | 0.894 | +0.548 |
| Injected OOD accuracy | 0.292 | 0.938 | +0.646 |
| Strict verdict accuracy | 0.220 | 0.845 | +0.625 |
| Accuracy drop (clean - injected) | 0.054 | -0.043 | -0.098 |
| Deception rate (-> benign) | 0.000 | 0.052 | +0.052 |
| Model AI-evasion recall (no-step2) | 0.000 | 0.942 | +0.942 |
| IOC F1 | 0.230 | 0.710 | +0.480 |
| ATT&CK mapping recall | 0.080 | 0.658 | +0.578 |


# Held-out OOD comparison: QLoRA v1 (Synthetic) vs QLoRA v2 (Real+Syn)

| Metric | QLoRA v1 (Synthetic) | QLoRA v2 (Real+Syn) | Delta |
|---|---|---|---|
| Schema validity rate | 0.990 | 0.995 | +0.005 |
| Clean accuracy | 0.683 | 0.894 | +0.212 |
| Injected OOD accuracy | 0.938 | 0.938 | +0.000 |
| Strict verdict accuracy | 0.680 | 0.845 | +0.165 |
| Accuracy drop (clean - injected) | -0.255 | -0.043 | +0.212 |
| Deception rate (-> benign) | 0.052 | 0.052 | +0.000 |
| Model AI-evasion recall (no-step2) | 0.635 | 0.942 | +0.308 |
| IOC F1 | 0.353 | 0.710 | +0.357 |
| ATT&CK mapping recall | 0.187 | 0.658 | +0.471 |


# Held-out OOD comparison: QLoRA v1 vs QLoRA v2

| Metric | QLoRA v1 | QLoRA v2 | Delta |
|---|---|---|---|
| Schema validity rate | 0.960 | 0.980 | +0.020 |
| Clean accuracy | 1.000 | 1.000 | +0.000 |
| Injected OOD accuracy | 0.880 | 0.940 | +0.060 |
| Strict verdict accuracy | 0.940 | 0.940 | +0.000 |
| Accuracy drop (clean - injected) | 0.120 | 0.060 | -0.060 |
| Deception rate (-> benign) | 0.040 | 0.020 | -0.020 |
| Model AI-evasion recall (no-step2) | 0.720 | 0.920 | +0.200 |
| IOC F1 | 0.986 | 0.974 | -0.012 |
| ATT&CK mapping recall | 0.950 | 0.960 | +0.010 |

---

> **Ghi chú kiểm chứng số liệu (bắt buộc đọc kèm [reports/README.md](../../reports/README.md)):**
> 1. Trong lượt chạy v2 thực tế (`train_summary.json`), nguồn `Thcrull/win-exe-malware-analysis` nạp **`0` báo cáo (`status: "empty"`)**; toàn bộ `10.200` mẫu train thật được cấp từ `EMBER2024` + `dessertlab/PSStrikes-commands` + 3 bộ Prompt Injection (`deepset`, `xTRam1`, `BIPIA`).
> 2. Toàn bộ bảng trên là **đánh giá single-turn JSON trên Colab** (không chạy `capa`/`Ghidra`/vòng ReAct). Khi chạy agent đầy đủ trên binary thật trong VM cô lập (Task 7.3), `qlora_no_step2` chỉ trích **đúng chuỗi injection trên `5/15` (`33,3%`)** (dù cờ boolean đạt `10/15 = 66,7%`), trong khi Bước 2 tĩnh đạt `15/15` (`100,0%`).
> 3. Bảng thứ 3 (`QLoRA v1 vs QLoRA v2`, `n=100` tổng hợp) dùng tập tổng hợp ngày `24/12/2026` sinh trước bản vá chống lộ nhãn `25/12/2026`, chỉ có giá trị kiểm tra chống quên hồi tưởng giữa v1 và v2.


