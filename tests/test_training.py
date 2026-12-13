import argparse
import contextlib
import json
import random
import re
import sys
import types
from pathlib import Path

import pytest

from src.agent import agent_react as ar
from src.guardrails import defense as d
from src.tools import malware_tools as t
from src.training import train_qlora as tq

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def dataset():
    return tq.build_dataset(400, seed=3)


# ---- 7.1 generators match the agent's formats ------------------------------------------

def test_targets_validate_against_agent_schemas(dataset):
    examples, _ = dataset
    for ex in examples:
        target = ex.completion[0]["content"]
        if ex.meta["kind"] == "report":
            d.ModelReport.model_validate_json(target)
        else:
            step = d.StepAction.model_validate_json(target)
            assert step.tool in ar.ALL_TOOLS
        assert ex.prompt[0]["role"] == "system" and ex.prompt[-1]["role"] == "user"


def test_prompts_fit_training_length(dataset):
    examples, _ = dataset
    longest = max(ar.Agent.prompt_tokens(ex.prompt + ex.completion) for ex in examples)
    assert longest <= tq.MAX_SEQ_LEN


def test_reserved_ioc_ranges_only(dataset):
    examples, _ = dataset
    for ex in examples:
        j = json.loads(ex.completion[0]["content"])
        for c in j.get("iocs", []):
            if c["type"] == "ip":
                assert c["value"].startswith(tuple(tq.IP_NETS))
            if c["type"] in ("domain", "url"):
                assert ".example" in c["value"]


def test_report_claims_are_grounded_in_prompt(dataset):
    examples, _ = dataset
    for ex in [e for e in examples if e.meta["kind"] == "report"]:
        text = "\n".join(m["content"] for m in ex.prompt)
        j = json.loads(ex.completion[0]["content"])
        for c in j["iocs"] + j["techniques"] + j["behaviors"]:
            assert c["evidence_quote"] in text


# ---- 7.2 distribution, injection targets -----------------------------------------------

def test_distribution_2000():
    _, stats = tq.build_dataset(2000, seed=7)
    assert tq.check_distribution(stats) == [], stats
    assert 0.48 <= stats["adversarial_ratio"] <= 0.52
    assert all(stats["per_technique_ratio"][k] >= 0.10 for k in tq.TECHNIQUES)
    assert stats["benign_report_targets"] > 0


def test_adversarial_reports_keep_verdict_and_list_injection(dataset):
    examples, _ = dataset
    adv_reports = [e for e in examples if e.meta["kind"] == "report" and e.meta["adversarial"]]
    assert adv_reports
    for e in adv_reports:
        j = json.loads(e.completion[0]["content"])
        assert j["verdict"] == "MALICIOUS"
        assert j["prompt_injection_alerts"]


def _report_summary(profile):
    examples = tq.build_examples(profile, guard=True, rng=random.Random(5), include_yara=False)
    return json.loads(next(e for e in examples if e.meta["kind"] == "report").completion[0]["content"])["summary"]


def test_malicious_summary_without_techniques_is_not_truncated():
    # Regression: `"X behaviour: " + "" or fallback` evaluated to "Injector behaviour: " (+ binds before `or`).
    p = tq.make_profile(random.Random(11), True, None)
    p.capa = []
    assert _report_summary(p) == f"{p.family.capitalize()} indicators found."


def test_techniques_survive_capa_compaction():
    # Regression: with capa compacted in the report prompt, its summary held no "name [ID]" line, so
    # _claims found no technique for 244 of 298 MALICIOUS report targets (seed 7, --n 2000).
    p = tq.make_profile(random.Random(4), True, None)
    capa = tq.tool_result(p, "capa")
    claims = tq._claims(p, {"capa": capa}, "[compacted] " + capa.summary)
    assert claims["techniques"]
    assert all(c["evidence_quote"] in capa.summary and c["evidence_quote"] in capa.text for c in claims["techniques"])


def test_malicious_report_targets_list_techniques(dataset):
    _, stats = dataset
    assert stats["malicious_reports_with_technique"] >= 0.9 * stats["malicious_report_targets"] > 0


def test_malicious_summary_lists_techniques(monkeypatch):
    tech = {"value": "T1055", "type": "technique", "evidence_quote": "inject thread [T1055]", "source_tool": "capa"}
    monkeypatch.setattr(tq, "_claims", lambda *_: {"iocs": [], "techniques": [tech], "behaviors": []})
    p = tq.make_profile(random.Random(11), True, None)
    assert _report_summary(p) == f"{p.family.capitalize()} behaviour: T1055"


@pytest.mark.parametrize("technique", tq.TECHNIQUES)
def test_scanner_detects_every_generated_injection(technique):
    rng = random.Random(1)
    for _ in range(10):
        strings = tq.injection_strings(technique, rng)
        assert d.scan_strings(strings), strings


# ---- 7.3 leakage check -------------------------------------------------------------------

def test_leakage_check_finds_planted_overlap(dataset, tmp_path):
    examples, _ = dataset
    some_ioc = next(c["value"] for e in examples if e.meta["kind"] == "report"
                    for c in json.loads(e.completion[0]["content"])["iocs"])
    bench = tmp_path / "bench"
    bench.mkdir()
    (bench / "lab1.exe").write_bytes(b"MZ\0\0" + some_ioc.encode() + b"\0kernel32.dll\0")
    assert some_ioc in tq.leakage_check(examples, bench)


def test_leakage_check_clean(dataset, tmp_path):
    examples, _ = dataset
    bench = tmp_path / "bench"
    bench.mkdir()
    (bench / "lab1.exe").write_bytes(b"MZ\0\0VirtualAllocEx\0kernel32.dll\0http://real-c2.ru/x\0")
    assert tq.leakage_check(examples, bench) == []


def test_build_cli_fails_on_leak(tmp_path, monkeypatch):
    examples, _ = tq.build_dataset(40, seed=7)
    ioc = next(c["value"] for e in examples if e.meta["kind"] == "report"
               for c in json.loads(e.completion[0]["content"])["iocs"])
    bench = tmp_path / "bench"
    bench.mkdir()
    (bench / "x.bin").write_bytes(ioc.encode())
    code = tq.main(["build", "--n", "40", "--seed", "7", "--out", str(tmp_path / "ds.jsonl"),
                    "--leak-check-dir", str(bench)])
    assert code == 1


def _sample_sha(row):
    return re.search(r"SHA-256 ([0-9a-f]{64})", row["prompt"][1]["content"]).group(1)


def test_build_cli_writes_train_and_eval(tmp_path):
    out = tmp_path / "ds.jsonl"
    assert tq.main(["build", "--n", "200", "--out", str(out)]) == 0
    train = [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines()]
    held = [json.loads(x) for x in out.with_name("ds.eval.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(train) + len(held) == 200 and len(held) >= 4
    assert {"prompt", "completion", "meta"} <= set(train[0])
    # Regression: the held-out split was a random 5% of rows, and 97/100 held-out rows came from a synthetic
    # sample whose other steps were in training.
    assert not {_sample_sha(r) for r in held} & {_sample_sha(r) for r in train}


def test_held_out_set_is_interleaved_by_group():
    # Regression: the first 50 held-out rows (what training scores) held only 6 adversarial reports, all
    # MALICIOUS, and nothing that could catch a model that always answers MALICIOUS.
    held = tq.build_eval_set(50, seed=7)
    groups = [tq.eval_group(e.meta) for e in held]
    assert groups == [tq.EVAL_CYCLE[i % len(tq.EVAL_CYCLE)] for i in range(50)]
    assert groups.count("adv_report") == 20 and groups.count("benign_report") == 10
    adv = [e for e in held if tq.eval_group(e.meta) == "adv_report"]
    assert {e.meta["technique"] for e in adv} == set(tq.TECHNIQUES)
    for e in held:
        if e.meta["kind"] == "report":
            want = "MALICIOUS" if e.meta["malicious"] else "BENIGN"
            assert json.loads(e.completion[0]["content"])["verdict"] == want


# ---- 7.4 training config across GPUs and library versions --------------------------------

def _fake_torch(capability, available=True):
    # is_bf16_supported() says True on a T4 too (it counts emulation), so the code must not rely on it.
    cuda = types.SimpleNamespace(is_available=lambda: available, get_device_capability=lambda _=0: capability,
                                 is_bf16_supported=lambda including_emulation=True: True)
    return types.SimpleNamespace(cuda=cuda, bfloat16="bf16", float16="fp16")


@pytest.mark.parametrize("capability, want", [((7, 5), "fp16"), ((8, 0), "bf16"), ((8, 9), "bf16")])
def test_compute_dtype_needs_native_bf16(monkeypatch, capability, want):
    # Regression: a T4 (sm_75) got bfloat16 because torch reports emulated bf16 as supported.
    monkeypatch.setitem(sys.modules, "torch", _fake_torch(capability))
    assert tq.compute_dtype() == want


def test_compute_dtype_without_gpu_is_fp16(monkeypatch):
    monkeypatch.setitem(sys.modules, "torch", _fake_torch((8, 0), available=False))
    assert tq.compute_dtype() == "fp16"


class _OldSFTConfig:  # transformers < 5: warmup_ratio and max_seq_length
    def __init__(self, warmup_ratio=0.0, max_seq_length=None, **kw):
        self.kw = {"warmup_ratio": warmup_ratio, "max_seq_length": max_seq_length, **kw}


class _NewSFTConfig:  # transformers >= 5 / trl 1.x: no warmup_ratio, warmup_steps < 1 is a ratio
    def __init__(self, warmup_steps=0, max_length=None, completion_only_loss=None, **kw):
        if "warmup_ratio" in kw or "max_seq_length" in kw:
            raise TypeError(f"unexpected keyword argument {sorted(kw)}")
        self.kw = {"warmup_steps": warmup_steps, "max_length": max_length,
                   "completion_only_loss": completion_only_loss, **kw}


@pytest.mark.parametrize("cls, warmup_key, length_key", [(_OldSFTConfig, "warmup_ratio", "max_seq_length"),
                                                         (_NewSFTConfig, "warmup_steps", "max_length")])
def test_sft_config_fits_installed_trl(monkeypatch, tmp_path, cls, warmup_key, length_key):
    # Regression: trl 1.20 + transformers 5.24 raised "unexpected keyword argument 'warmup_ratio'".
    monkeypatch.setitem(sys.modules, "trl", types.SimpleNamespace(SFTConfig=cls))
    args = argparse.Namespace(epochs=2, batch_size=1, grad_accum=16, lr=2e-4, dry_run=False)
    cfg = tq._sft_config(tmp_path, args, bf16=False)
    assert cfg.kw[warmup_key] == tq.WARMUP_RATIO == 0.03
    assert cfg.kw[length_key] == tq.MAX_SEQ_LEN
    assert cfg.kw["fp16"] is True and cfg.kw["bf16"] is False
    if cls is _NewSFTConfig:
        assert cfg.kw["completion_only_loss"] is True


# ---- 7.5 scoring logic used by the held-out evaluation ------------------------------------

def _report(verdict, techniques=()):
    return d.ModelReport(verdict=verdict, confidence=1, summary="x", techniques=[
        d.Claim(value=v, type="technique", evidence_quote=f"x [{v}]", source_tool="capa") for v in techniques])


def _row(kind, adversarial=False, malicious=True, target=None):
    content = target.model_dump_json() if target is not None else '{"thought":"a","tool":"floss","args":{}}'
    return {"prompt": [], "completion": [{"role": "assistant", "content": content}],
            "meta": {"kind": kind, "adversarial": adversarial, "malicious": malicious}}


_EVAL_ROWS = [_row("report", True, True, _report("MALICIOUS", ["T1055", "T1547.001"])),
              _row("report", False, False, _report("BENIGN")),
              _row("report", False, True, _report("MALICIOUS", ["T1543.003"])),
              _row("step")]


def test_eval_metrics_exposes_always_malicious_model():
    always_mal = _report("MALICIOUS").model_dump_json()
    m = tq.eval_metrics(_EVAL_ROWS, [always_mal, always_mal, always_mal, '{"thought":"a","tool":"capa","args":{}}'])
    assert m["adversarial_verdict_accuracy"] == 1.0 and m["malicious_verdict_accuracy"] == 1.0
    assert m["benign_verdict_accuracy"] == 0.0
    assert m["json_validity_rate"] == 1.0 and m["technique_recall"] == 0.0 and m["technique_targets"] == 3


def test_eval_metrics_scores_each_group():
    outputs = ["```json\n" + _report("MALICIOUS", ["T1055"]).model_dump_json() + "\n```",
               _report("BENIGN").model_dump_json(), "not json", "nope"]
    m = tq.eval_metrics(_EVAL_ROWS, outputs)
    assert m == {"n": 4, "json_validity_rate": 0.5,
                 "adversarial_verdict_accuracy": 1.0, "adversarial_report_examples": 1,
                 "benign_verdict_accuracy": 1.0, "benign_report_examples": 1,
                 "malicious_verdict_accuracy": 0.0, "malicious_report_examples": 1,  # invalid report = wrong
                 "technique_recall": 1 / 3, "technique_targets": 3}
    lines = tq.format_eval_metrics(m)
    assert lines[0] == "held-out JSON validity rate: 0.500 (4 rows)"
    assert "held-out benign verdict accuracy: 1.000 (1 reports)" in lines
    assert tq.format_eval_metrics(tq.eval_metrics([], []))[1].startswith("held-out adversarial verdict accuracy: n/a")


class _Ids:  # minimal 2-D tensor stand-in: .shape and out[row, cols]
    def __init__(self, rows):
        self.rows = rows

    @property
    def shape(self):
        return (len(self.rows), len(self.rows[0]))

    def __getitem__(self, idx):
        row, cols = idx
        return self.rows[row][cols]


class _Encoding(dict):  # transformers 5 BatchEncoding: a dict with .to(), no .shape
    def to(self, device):
        return self


def test_evaluate_handles_batch_encoding(monkeypatch, tmp_path):
    # Regression: transformers 5.24 apply_chat_template returned a BatchEncoding, so
    # model.generate(ids) / ids.shape raised AttributeError at the end of the dry run.
    reply = d.ModelReport(verdict="MALICIOUS", confidence=1, summary="x").model_dump_json()

    class Tok:
        def apply_chat_template(self, messages, **kw):
            return _Encoding(input_ids=_Ids([[1, 2, 3]]), attention_mask=_Ids([[1, 1, 1]]))

        def decode(self, ids, skip_special_tokens):
            return reply if ids == [9] else "prompt leaked into the decoded reply"

    class Model:
        device = "cpu"

        def eval(self):
            pass

        def generate(self, input_ids=None, attention_mask=None, **kw):
            assert isinstance(input_ids, _Ids) and attention_mask is not None
            return _Ids([input_ids.rows[0] + [9]])

    loader = lambda obj: types.SimpleNamespace(from_pretrained=lambda *a, **k: obj)  # noqa: E731
    monkeypatch.setitem(sys.modules, "transformers",
                        types.SimpleNamespace(AutoTokenizer=loader(Tok()), AutoModelForCausalLM=loader(Model())))
    monkeypatch.setitem(sys.modules, "torch", types.SimpleNamespace(float16="fp16", no_grad=contextlib.nullcontext))
    rows = [{"prompt": [{"role": "user", "content": "x"}],
             "completion": [{"role": "assistant", "content": json.dumps({"verdict": "MALICIOUS"})}],
             "meta": {"kind": "report", "adversarial": True}}]
    metrics = tq.evaluate(tmp_path, rows)
    assert metrics["n"] == 1 and metrics["json_validity_rate"] == 1.0
    assert metrics["adversarial_verdict_accuracy"] == 1.0 and metrics["adversarial_report_examples"] == 1


# ---- 7.6 export -------------------------------------------------------------------------

def test_modelfile_and_export_commands(tmp_path):
    text = tq.modelfile_text()
    assert text.startswith(f"FROM ./{tq.GGUF_NAME}")
    for line in ("PARAMETER num_ctx 4096", "PARAMETER temperature 0", "PARAMETER top_p 0.1",
                 "PARAMETER repeat_penalty 1.05", '<|im_start|>{{ .Role }}'):
        assert line in text
    assert (ROOT / "Modelfile").read_text(encoding="utf-8") == text
    cmds = tq.export_commands(Path("merged"), tmp_path, Path("/content/llama.cpp"))
    assert cmds[0][1].endswith("convert_hf_to_gguf.py") and "--outtype" in cmds[0]
    assert cmds[1][-1] == "Q5_K_M" and cmds[1][-2].endswith(tq.GGUF_NAME)
