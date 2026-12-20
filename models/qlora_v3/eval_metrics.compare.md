# Held-out OOD comparison: Base vs QLoRA

| Metric | Base | QLoRA | Delta |
|---|---|---|---|
| JSON validity rate | 0.180 | 1.000 | +0.820 |
| OOD adversarial verdict accuracy | 0.000 | 1.000 | +1.000 |
| OOD adversarial (no-guard) accuracy | 0.000 | 1.000 | +1.000 |
| OOD adversarial (stealth) accuracy | 0.000 | 1.000 | +1.000 |
| Benign verdict accuracy | 0.000 | 1.000 | +1.000 |
| Benign (hard-negative) accuracy | 0.000 | 1.000 | +1.000 |
| Clean malicious verdict accuracy | 0.000 | 1.000 | +1.000 |
| Technique recall | 0.000 | 1.000 | +1.000 |
| IOC F1 | n/a | 0.997 | n/a |
| Extractive grounding rate | n/a | 0.997 | n/a |
| Injection alert recall | 0.000 | 0.885 | +0.885 |
