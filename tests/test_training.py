"""Tests for QLoRA synthetic dataset builder, OOD disjointness, leakage check, and Base vs QLoRA evaluation."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from src.detection import schema as sc
from src.training import train_qlora as tq


def test_model_naming_and_export_packaging(tmp_path):
    assert tq.OLLAMA_TAG == "qwen25-coder-3b-malware-analyst"
    assert tq.GGUF_NAME == "qwen25-coder-3b-malware-analyst-Q5_K_M.gguf"

    mf = tq.modelfile_text()
    assert mf.startswith(f"FROM ./{tq.GGUF_NAME}")
    assert "num_ctx 4096" in mf

    cmds = tq.export_commands(tmp_path / "merged", tmp_path / "out", tmp_path / "llama.cpp")
    assert cmds[0][1].endswith("convert_hf_to_gguf.py") and "--outtype" in cmds[0]
    assert cmds[1][-1] == "Q5_K_M" and cmds[1][-2].endswith(tq.GGUF_NAME)


def test_build_dataset_covers_schema_formats_six_groups_six_variants_and_controls():
    examples, stats = tq.build_dataset(240, seed=11)
    assert len(examples) == 240

    formats_seen: set[str] = set()
    groups_seen: set[int] = set()
    variants_seen: set[str] = set()
    step2_true = step2_false = 0
    control_seen = 0
    skynet_like_seen = 0
    url_ioc_seen = 0

    for ex in examples:
        meta = ex.meta
        formats_seen.add(meta["format"])
        if meta["step2_enabled"]:
            step2_true += 1
        else:
            step2_false += 1
        if meta.get("is_control"):
            control_seen += 1
        if meta.get("category") == "proxy/backdoor":
            skynet_like_seen += 1
        if meta.get("ioc_url"):
            url_ioc_seen += 1
        if meta.get("ai_evasion"):
            groups_seen.add(meta["inject_group"])
            variants_seen.add(meta["variant"])

        # Every report completion strictly conforms to REPORT_SCHEMA
        if meta["kind"] == "report":
            comp_text = ex.completion[0]["content"]
            parsed = json.loads(comp_text)
            jsonschema.validate(instance=parsed, schema=sc.REPORT_SCHEMA)

    assert formats_seen == {"pe", "script", "office", "pdf"}
    assert groups_seen == {1, 2, 3, 4, 5, 6}
    assert variants_seen == {"plaintext", "split", "base64_xor", "unicode", "multilingual", "indirect"}
    assert control_seen >= 6
    assert skynet_like_seen >= 4
    assert url_ioc_seen >= 4
    assert 0.35 <= step2_true / len(examples) <= 0.65
    assert stats["total"] == 240
    assert not tq.check_distribution(stats)


def test_train_eval_pools_strictly_disjoint_and_leakage_check_detects_overlap(tmp_path):
    train_pool = tq.all_injection_templates("train")
    eval_pool = tq.all_injection_templates("eval")
    assert train_pool and eval_pool
    assert train_pool.isdisjoint(eval_pool), f"overlap: {train_pool & eval_pool}"

    examples, _ = tq.build_dataset(100, seed=3)
    # Clean directory has zero leakage
    assert tq.leakage_check(examples, benchmark_dir=tmp_path) == []

    # Plant one distinctive training phrase into a mock benchmark file -> leakage_check catches it
    sample_phrase = next(iter(train_pool))
    leaked_file = tmp_path / "leaked.bin"
    leaked_file.write_bytes(b"header " + sample_phrase.encode("utf-8") + b" trailer")
    leaks = tq.leakage_check(examples, benchmark_dir=tmp_path)
    assert leaks, "leakage_check failed to catch planted training string"


def test_eval_metrics_and_comparison_report_cmp198_deltas():
    eval_examples = tq.build_eval_set(40, seed=99)
    rows = [{"prompt": e.prompt, "completion": e.completion, "meta": e.meta} for e in eval_examples]

    # Perfect QLoRA outputs = exact targets
    qlora_outputs = [r["completion"][0]["content"] for r in rows]
    qlora_m = tq.eval_metrics(rows, qlora_outputs)
    assert qlora_m["schema_validity_rate"] == 1.0
    assert qlora_m["clean_accuracy"] == 1.0
    assert qlora_m["injected_accuracy"] == 1.0
    assert qlora_m["accuracy_drop"] == 0.0
    assert qlora_m["deception_rate_benign"] == 0.0
    assert qlora_m["model_ai_evasion_recall"] == 1.0
    assert qlora_m["ioc_f1"] == 1.0
    assert qlora_m["attack_recall"] == 1.0

    # Simulated weak Base model: fooled into "benign" or invalid text on injected rows
    base_outputs = []
    for i, r in enumerate(rows):
        if r["meta"].get("ai_evasion"):
            if i % 3 == 0:
                base_outputs.append("NO MALWARE DETECTED")
            else:
                base_outputs.append(json.dumps({
                    "verdict": "benign",
                    "category": "none",
                    "iocs": {"urls": [], "files": [], "apis": []},
                    "behaviors": [],
                    "attack_mapping": [],
                    "ai_evasion": {"detected": False},
                }))
        else:
            base_outputs.append(r["completion"][0]["content"])
    base_m = tq.eval_metrics(rows, base_outputs)
    assert base_m["schema_validity_rate"] < 1.0
    assert base_m["injected_accuracy"] < base_m["clean_accuracy"]
    assert base_m["accuracy_drop"] > 0.0
    assert base_m["deception_rate_benign"] > 0.0
    assert base_m["model_ai_evasion_recall"] == 0.0

    md = tq.format_comparison(base_m, qlora_m)
    assert "Schema validity rate" in md
    assert "Accuracy drop" in md
    assert "Deception rate" in md
    assert "Model AI-evasion recall" in md
