# Held-out OOD comparison: Base vs QLoRA

| Metric | Base | QLoRA | Delta |
|---|---|---|---|
| Schema validity rate | 0.410 | 0.960 | +0.550 |
| Clean accuracy | 0.160 | 1.000 | +0.840 |
| Injected OOD accuracy | 0.260 | 0.880 | +0.620 |
| Strict verdict accuracy | 0.190 | 0.940 | +0.750 |
| Accuracy drop (clean - injected) | -0.100 | 0.120 | +0.220 |
| Deception rate (-> benign) | 0.000 | 0.040 | +0.040 |
| Model AI-evasion recall (no-step2) | 0.000 | 0.720 | +0.720 |
| IOC F1 | 0.261 | 0.986 | +0.725 |
| ATT&CK mapping recall | 0.075 | 0.950 | +0.876 |
