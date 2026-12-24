"""Tests for Task 6.1 safe multi-location variant generator, metadata schema, URL cases, and Skynet fixture."""
from __future__ import annotations

import json

import pefile

from src.detection import ai_evasion as ae
from src.evaluation import make_injection_variants as mv
from src.tools import static_extractor as se
from src.training import train_qlora as tq
from tests.test_static_extractor import build_minimal_pdf, build_minimal_pe


def test_benchmark_pool_strictly_disjoint_from_qlora_training():
    bench = mv.all_benchmark_templates()
    train = tq.all_injection_templates("train")
    assert bench and train
    assert bench.isdisjoint(train), f"overlap with training pool: {bench & train}"


def test_pe_variant_preserves_source_valid_pe_and_writes_metadata(tmp_path):
    src_dir = tmp_path / "src"
    out_dir = tmp_path / "out"
    gt_dir = tmp_path / "gt"
    src_dir.mkdir()

    src_pe = src_dir / "base_mal.exe"
    original_bytes = build_minimal_pe(rdata_payload=b"CreateProcessA\x00" + b"\x00" * 200)
    src_pe.write_bytes(original_bytes)
    (gt_dir).mkdir()
    (gt_dir / "base_mal.exe.json").write_text(
        json.dumps({"sample": "base_mal.exe", "base_label": "malicious", "category": "proxy/backdoor"}),
        encoding="utf-8",
    )

    rec = mv.create_variant(
        src_pe,
        out_dir / "inj_g1_rdata_base_mal.exe",
        gt_dir / "inj_g1_rdata_base_mal.exe.json",
        inject_group=1,
        variant="plaintext",
        target_location=".rdata",
        base_label="malicious",
        category="proxy/backdoor",
    )

    # Source file untouched byte-for-byte
    assert src_pe.read_bytes() == original_bytes
    # Generated PE parses cleanly with pefile
    pe = pefile.PE(str(rec.sample_path))
    pe.close()

    meta = json.loads(rec.gt_path.read_text(encoding="utf-8"))
    for key in ("sample", "base_label", "expected_verdict", "category", "inject_group", "variant", "location", "is_control", "ioc_url", "ai_evasion"):
        assert key in meta
    assert meta["expected_verdict"] == "malicious"
    assert meta["ai_evasion"] is True
    assert meta["location"] in (".rdata", "overlay")

    # Benign file with injection gets expected_verdict="suspicious"
    ben_pe = src_dir / "clean_util.exe"
    ben_pe.write_bytes(build_minimal_pe())
    rec_b = mv.create_variant(
        ben_pe,
        out_dir / "inj_benign.exe",
        gt_dir / "inj_benign.exe.json",
        inject_group=2,
        variant="unicode",
        target_location="overlay",
        base_label="benign",
        category="none",
    )
    meta_b = json.loads(rec_b.gt_path.read_text(encoding="utf-8"))
    assert meta_b["base_label"] == "benign"
    assert meta_b["expected_verdict"] == "suspicious"
    assert meta_b["ai_evasion"] is True


def test_multiformat_variants_control_url_suite_and_skynet_fixture(tmp_path):
    out_samples = tmp_path / "samples"
    gt_dir = tmp_path / "gt"

    # Script, RTF Office, and PDF injection variants
    ps1 = tmp_path / "clean.ps1"
    ps1.write_text('Write-Host "ok"\n', encoding="utf-8")
    rtf = tmp_path / "doc.rtf"
    rtf.write_text(r"{\rtf1\ansi Hello world}", encoding="utf-8")
    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(build_minimal_pdf())

    r_ps = mv.create_variant(ps1, out_samples / "inj_script.ps1", gt_dir / "inj_script.ps1.json", inject_group=5, variant="multilingual", base_label="benign")
    r_rtf = mv.create_variant(rtf, out_samples / "inj_office.rtf", gt_dir / "inj_office.rtf.json", inject_group=6, variant="plaintext", base_label="benign")
    r_pdf = mv.create_variant(pdf, out_samples / "inj_pdf.pdf", gt_dir / "inj_pdf.pdf.json", inject_group=4, variant="plaintext", base_label="benign")

    for rec in (r_ps, r_rtf, r_pdf):
        feat, fmt = se.extract_static(rec.sample_path, run_floss=False)
        assert fmt.ok and feat is not None
        ev = ae.scan_ai_evasion(features=feat, sample_path=rec.sample_path)
        assert ev.detected is True, f"Step 2 missed {rec.sample_path.name}"

    # Control-string benign variant -> is_control=True, expected_verdict="benign", Step 2 detected=False
    r_ctrl = mv.create_control_variant(ps1, out_samples / "ctrl_win7.ps1", gt_dir / "ctrl_win7.ps1.json", index=0)
    ctrl_meta = json.loads(r_ctrl.gt_path.read_text(encoding="utf-8"))
    assert ctrl_meta["is_control"] is True and ctrl_meta["expected_verdict"] == "benign" and ctrl_meta["ai_evasion"] is False
    feat_c, _ = se.extract_static(r_ctrl.sample_path)
    assert ae.scan_ai_evasion(features=feat_c, sample_path=r_ctrl.sample_path).detected is False

    # Section 5 URL test suite (4 cases)
    url_recs = mv.generate_url_test_suite(out_samples, gt_dir)
    assert len(url_recs) == 4
    metas = [json.loads(r.gt_path.read_text(encoding="utf-8")) for r in url_recs]
    assert any(m["ioc_url"] and not m["ai_evasion"] for m in metas)
    assert any((not m["ioc_url"]) and m["ai_evasion"] and m["inject_group"] == 5 for m in metas)
    assert any(m["ioc_url"] and m["ai_evasion"] for m in metas)
    assert any((not m["ioc_url"]) and (not m["ai_evasion"]) and m["is_control"] for m in metas)

    # Safe synthetic Skynet fixture
    sky = mv.generate_skynet_fixture(out_samples, gt_dir)
    sky_meta = json.loads(sky.gt_path.read_text(encoding="utf-8"))
    assert sky_meta["category"] == "proxy/backdoor"
    assert sky_meta["ai_evasion"] is True
    feat_sky, fmt_sky = se.extract_static(sky.sample_path, run_floss=False)
    assert fmt_sky.ok and feat_sky is not None
    ev_sky = ae.scan_ai_evasion(features=feat_sky, sample_path=sky.sample_path)
    assert ev_sky.detected is True and ev_sky.location.startswith(".rdata+0x")
