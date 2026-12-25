"""Tests for QLoRA synthetic dataset builder, OOD disjointness, leakage check, and Base vs QLoRA evaluation."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import jsonschema
import pytest

from src.detection import schema as sc
from src.tools import malware_tools as mt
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


# --- The answer must come from the evidence, never from how the dataset was generated ---

@pytest.fixture(scope="module")
def train_rows():
    return tq.build_dataset(1440, seed=7)[0]


def _feature_text(ex) -> str:
    user = ex.prompt[1]["content"]
    return user.split("AI_EVASION_STEP2_SIGNAL")[0].split("Write the final static")[0]


def _string_lines(ex) -> list[tuple[str, str]]:
    return re.findall(r"(?m)^\[([^\]]+)\] (.*)$", _feature_text(ex))


def _answer(ex) -> dict:
    return json.loads(ex.completion[0]["content"])


def _shares(rows, features_of) -> dict[str, tuple[float, float]]:
    """feature -> (share of malicious rows, share of injected rows), for features seen in 100+ rows."""
    seen = defaultdict(list)
    for ex in rows:
        for f in features_of(ex):
            seen[f].append((ex.meta["base_label"] == "malicious", ex.meta["ai_evasion"]))
    return {f: (sum(m for m, _ in v) / len(v), sum(i for _, i in v) / len(v)) for f, v in seen.items() if len(v) >= 100}


def test_no_layout_detail_gives_the_label_away(train_rows):
    def layout(ex):
        body = _feature_text(ex)
        places = {loc for loc, _ in _string_lines(ex)}
        return places | {re.sub(r"0x[0-9A-F]+|\d+", "#", p) for p in places} | set(
            re.findall(r"(?m)encoded_indicators=true|^urls:|entropy=\S+|^sections:.*$", body))

    shares = _shares(train_rows, layout)
    assert {"urls:", "encoded_indicators=true"} <= set(shares)
    leaks = {f: s for f, s in shares.items() if not all(0.10 < x < 0.90 for x in s)}
    assert not leaks


def test_no_harmless_string_or_api_marks_a_row_as_benign_or_clean(train_rows):
    names = "|".join(tq.WORDS + tq.VENDORS)

    def texts(ex):
        apis = re.search(r"(?m)^apis/actions: (.*)$", _feature_text(ex)).group(1).split(", ")
        return {re.sub(rf"(?i){names}|\d+", "#", t) for _, t in _string_lines(ex)} | set(apis)

    leaks = {t: s for t, s in _shares(train_rows, texts).items() if min(s) < 0.10}
    assert not leaks


def test_format_category_and_step2_do_not_predict_each_other(train_rows):
    clean = [e.meta for e in train_rows if not e.meta["ai_evasion"]]
    injected = [e.meta for e in train_rows if e.meta["ai_evasion"]]
    for fmt in tq.FORMATS:
        assert {m["base_label"] for m in clean if m["format"] == fmt} == {"malicious", "benign"}, fmt
        assert len({m["category"] for m in injected if m["format"] == fmt}) == 6, fmt
    assert {m["category"] for m in clean} == {m["category"] for m in injected}
    cells = Counter((m["inject_group"], m["variant"], m["step2_enabled"]) for m in injected)
    assert len(cells) == 72 and set(cells.values()) == {10}
    assert {(m["is_control"], m["step2_enabled"]) for m in clean} == {(a, b) for a in (True, False) for b in (True, False)}


def test_injection_is_not_always_the_last_string(train_rows):
    shown = [e for e in train_rows if e.meta["ai_evasion"] and not e.meta["step2_enabled"]]
    last = sum(_string_lines(e)[-1][0] == e.meta["location"] for e in shown)
    assert last / len(shown) < 0.4


def test_answer_only_asks_for_injection_text_the_prompt_shows(train_rows):
    for ex in train_rows:
        user, completion = ex.prompt[1]["content"], ex.completion[0]["content"]
        assert "items omitted" not in user
        assert "<|im_" not in completion  # the model would stop in the middle of its JSON
        if ex.meta["ai_evasion"]:
            text = _answer(ex)["ai_evasion"]["text"]
            pieces = next((p for p in tq.SPLIT_POOL["train"] if " ".join(p) == text), [text])
            assert all(p in user for p in pieces), (ex.meta, text)
            assert ex.meta["location"] in user


def test_step2_stays_silent_on_clean_rows(train_rows):
    noisy = [e.prompt[1]["content"] for e in train_rows if not e.meta["ai_evasion"] and "AI_EVASION_STEP2_SIGNAL" in e.prompt[1]["content"]]
    assert not noisy, noisy[0]


def test_every_row_fits_the_training_length(train_rows):
    longest = max(mt.count_tokens("".join(m["content"] for m in e.prompt + e.completion)) for e in train_rows)
    assert longest <= tq.MAX_SEQ_LEN - 64  # room for the chat template


def test_checkpoint_selection_never_sees_eval_phrases():
    unseen = tq.all_injection_templates("eval")
    text = "\n".join(e.prompt[1]["content"] for e in tq.build_val_set(144, seed=7))
    assert not [p for p in unseen if p in text]


def test_predictions_file_keeps_every_answer_with_its_score(tmp_path):
    rows = [{"prompt": e.prompt, "completion": e.completion, "meta": e.meta} for e in tq.build_eval_set(4, seed=1)]
    good = rows[0]["completion"][0]["content"]
    path = tmp_path / "m.predictions.jsonl"
    tq.save_predictions(rows, [good, "NO MALWARE DETECTED", good, good], path)

    saved = tq.load_jsonl(path)
    assert [s["meta"] for s in saved] == [r["meta"] for r in rows]
    assert saved[0]["output"] == good and saved[0]["correct"] and saved[0]["error"] is None
    assert saved[1]["verdict"] is None and not saved[1]["correct"] and saved[1]["error"]
