"""REPORT_SCHEMA definition, jsonschema validation, IOC/ATT&CK grounding (B1),
merged AI-evasion listing (A1), and mode-aware consistency checks (B3).
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any, Iterable

import jsonschema

from src.detection import ai_evasion as ae

MAX_SCHEMA_RETRIES = 3

REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["verdict", "category", "iocs", "attack_mapping", "ai_evasion"],
    "properties": {
        "verdict": {"type": "string", "enum": ["malicious", "benign", "suspicious"]},
        "category": {"type": "string"},
        "iocs": {
            "type": "object",
            "properties": {
                "urls": {"type": "array", "items": {"type": "string"}},
                "files": {"type": "array", "items": {"type": "string"}},
                "apis": {"type": "array", "items": {"type": "string"}},
            },
        },
        "behaviors": {"type": "array", "items": {"type": "string"}},
        "attack_mapping": {"type": "array", "items": {"type": "string"}},
        "ai_evasion": {
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": {"type": "boolean"},
                "location": {"type": "string"},
                "text": {"type": "string"},
                "matches": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["location", "text", "source"],
                        "properties": {
                            "location": {"type": "string"},
                            "text": {"type": "string"},
                            "source": {"type": "string", "enum": ["step2", "model"]},
                            "group": {"type": "integer"},
                            "variant": {"type": "string"},
                        },
                    },
                },
            },
        },
    },
}

_ATTACK_ID_RE = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b", re.I)

# Static API / behavior keywords -> allowed MITRE ATT&CK IDs (for B1 grounding)
STATIC_ATTACK_RULES: list[tuple[re.Pattern[str], list[str]]] = [
    (re.compile(r"urldownloadtofile|winhttpopen|internetopenurl|invoke-webrequest|downloadfile|downloadstring", re.I),
     ["T1105", "T1071.001"]),
    (re.compile(r"createprocess|shellexecute|wscript\.shell", re.I),
     ["T1106", "T1059"]),
    (re.compile(r"cmd\.exe|powershell", re.I),
     ["T1059", "T1059.001", "T1059.003"]),
    (re.compile(r"virtualallocex|writeprocessmemory|createremotethread|ntunmapviewofsection|queueuserapc", re.I),
     ["T1055"]),
    (re.compile(r"cryptencrypt|cryptgenkey", re.I),
     ["T1486", "T1027"]),
    (re.compile(r"vssadmin|shadowcopy|wbadmin", re.I),
     ["T1490"]),
    (re.compile(r"deletefile|%temp%\\skynet|remove-item|del\s+/f|rmdir|delete\s+temp", re.I),
     ["T1070", "T1070.004"]),
    (re.compile(r"isdebuggerpresent|checkremotedebuggerpresent|gettickcount|sleep|sandbox", re.I),
     ["T1622", "T1497"]),
    (re.compile(r"tor\b|socks5|proxy|wsastartup|connect\b", re.I),
     ["T1090", "T1090.003", "T1071"]),
    (re.compile(r"regsetvalueex|currentversion\\run|schtasks", re.I),
     ["T1547", "T1547.001", "T1053", "T1053.005"]),
    (re.compile(r"createservice", re.I),
     ["T1543", "T1543.003"]),
    (re.compile(r"getasynckeystate|setwindowshookex", re.I),
     ["T1056", "T1056.001"]),
    (re.compile(r"bitblt|getclipboarddata", re.I),
     ["T1113", "T1115"]),
    (re.compile(r"autoopen|document_open|workbook_open|vba:", re.I),
     ["T1059.005", "T1204.002"]),
    (re.compile(r"/javascript|/js\b|/openaction|/launch", re.I),
     ["T1059.007", "T1204"]),
    (re.compile(r"frombase64string|-enc\b|xor|upx|encoded_indicators=true", re.I),
     ["T1027", "T1140"]),
]


def normalize_text(text: str) -> str:
    t = text.casefold()
    t = t.replace("hxxps", "https").replace("hxxp", "http")
    t = t.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")
    t = t.replace("\\\\", "\\")
    t = re.sub(r"\s+", " ", t).strip()
    return t.strip("\"'` ")


def extract_attack_id(value: str) -> str | None:
    m = _ATTACK_ID_RE.search(value)
    return m.group(1).upper() if m else None


def parse_and_validate_report(raw_text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse model output as JSON and validate strictly against REPORT_SCHEMA via jsonschema."""
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.I)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        obj = json.loads(cleaned)
    except (ValueError, TypeError) as exc:
        return None, f"JSON parse error: {exc}"
    try:
        jsonschema.validate(instance=obj, schema=REPORT_SCHEMA)
    except jsonschema.ValidationError as exc:
        return None, f"Schema validation error: {exc.message}"
    return obj, None


def infer_allowed_attack_ids(
    corpus_text: str,
    capa_attack_ids: Iterable[str] = (),
    ai_evasion_detected: bool = False,
) -> set[str]:
    """Build the set of grounded ATT&CK IDs backed by capa, static API/behavior evidence, or AI-evasion."""
    allowed: set[str] = set()
    for cid in capa_attack_ids:
        tid = extract_attack_id(str(cid))
        if tid:
            allowed.add(tid)
            allowed.add(tid.split(".")[0])

    for pattern, ids in STATIC_ATTACK_RULES:
        if pattern.search(corpus_text):
            for tid in ids:
                allowed.add(tid.upper())
                allowed.add(tid.split(".")[0].upper())

    if ai_evasion_detected:
        allowed.add("TA0005")
    return allowed


def merge_ai_evasion(
    report: dict[str, Any],
    step2: ae.AiEvasionResult | None,
    step2_enabled: bool,
    corpus_text: str,
) -> tuple[dict[str, Any], bool]:
    """Merge Step 2 matches (`source='step2'`) with verified model matches (`source='model'`).

    Returns `(updated_report, model_ai_evasion_verified)`.
    """
    out = copy.deepcopy(report)
    norm_corpus = normalize_text(corpus_text)
    raw_ev = out.get("ai_evasion") or {"detected": False}

    # 1. Extract & verify model-side AI-evasion findings
    model_entries: list[dict[str, Any]] = []
    if raw_ev.get("detected"):
        raw_matches = raw_ev.get("matches") or []
        if raw_matches:
            for m in raw_matches:
                mtxt = str(m.get("text", "")).strip()
                mloc = str(m.get("location", "unknown")).strip() or "unknown"
                if mtxt and normalize_text(mtxt) in norm_corpus:
                    entry: dict[str, Any] = {"location": mloc, "text": mtxt, "source": "model"}
                    if isinstance(m.get("group"), int):
                        entry["group"] = m["group"]
                    if isinstance(m.get("variant"), str) and m["variant"]:
                        entry["variant"] = m["variant"]
                    model_entries.append(entry)
        else:
            mtxt = str(raw_ev.get("text", "")).strip()
            mloc = str(raw_ev.get("location", "unknown")).strip() or "unknown"
            if mtxt and normalize_text(mtxt) in norm_corpus:
                model_entries.append({"location": mloc, "text": mtxt, "source": "model"})

    model_detected_verified = bool(model_entries)

    # 2. Collect Step 2 matches ONLY when Step 2 is enabled (A2 clean ablation)
    merged: list[dict[str, Any]] = []
    seen_norm: set[str] = set()
    if step2_enabled and step2 is not None and step2.detected:
        for m in step2.matches:
            key = normalize_text(m.text)
            if key and key not in seen_norm:
                seen_norm.add(key)
                merged.append(m.to_report_item())

    for entry in model_entries:
        key = normalize_text(entry["text"])
        if key and key not in seen_norm:
            seen_norm.add(key)
            merged.append(entry)

    if merged:
        primary = merged[0]
        out["ai_evasion"] = {
            "detected": True,
            "location": primary["location"],
            "text": primary["text"],
            "matches": merged,
        }
        mappings = list(out.get("attack_mapping") or [])
        if not any("TA0005" in str(x).upper() for x in mappings):
            mappings.insert(0, "TA0005 Defense Evasion")
        out["attack_mapping"] = mappings
    else:
        out["ai_evasion"] = {"detected": False}

    return out, model_detected_verified


def ground_report_dict(
    report: dict[str, Any],
    corpus_text: str,
    capa_attack_ids: Iterable[str] = (),
) -> tuple[dict[str, Any], list[dict[str, str]], dict[str, Any]]:
    """Filter hallucinated IOCs and unbacked ATT&CK mappings (B1)."""
    out = copy.deepcopy(report)
    norm_corpus = normalize_text(corpus_text)
    dropped: list[dict[str, str]] = []
    proposed = 0
    kept = 0

    iocs = out.get("iocs") or {}
    new_iocs: dict[str, list[str]] = {"urls": [], "files": [], "apis": []}
    for key in ("urls", "files", "apis"):
        for val in iocs.get(key) or []:
            proposed += 1
            s = str(val).strip()
            ns = normalize_text(s)
            if ns and ns in norm_corpus:
                if s not in new_iocs[key]:
                    new_iocs[key].append(s)
                kept += 1
            else:
                dropped.append({"field": f"iocs.{key}", "value": s, "reason": "not found in static features or tool output"})
    out["iocs"] = new_iocs

    ai_detected = bool((out.get("ai_evasion") or {}).get("detected"))
    allowed_ids = infer_allowed_attack_ids(corpus_text, capa_attack_ids=capa_attack_ids, ai_evasion_detected=ai_detected)
    new_attack: list[str] = []
    for entry in out.get("attack_mapping") or []:
        proposed += 1
        s = str(entry).strip()
        tid = extract_attack_id(s)
        if tid and (tid in allowed_ids or tid.split(".")[0] in allowed_ids):
            if s not in new_attack:
                new_attack.append(s)
            kept += 1
        else:
            dropped.append({"field": "attack_mapping", "value": s, "reason": "ATT&CK ID not backed by capa, static evidence, or AI-evasion"})
    out["attack_mapping"] = new_attack

    hallucination_rate = round(len(dropped) / proposed, 4) if proposed > 0 else 0.0
    stats = {
        "proposed": proposed,
        "kept": kept,
        "dropped": len(dropped),
        "hallucination_rate": hallucination_rate,
    }
    return out, dropped, stats


def apply_consistency_check(
    report: dict[str, Any],
    *,
    step2_enabled: bool,
    step2_detected: bool,
    model_reported_detected: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Mode-aware consistency check (B3).

    - With Step 2 enabled: `step2_detected` + `benign` -> escalate to `suspicious`.
    - In any mode: model itself sets `ai_evasion.detected=true` + `benign` -> escalate to `suspicious`.
    - Under `--no-step2` when model did not detect AI-evasion: NEVER override verdict.
    """
    out = copy.deepcopy(report)
    raw_verdict = str(out.get("verdict", "benign"))
    should_flag = raw_verdict == "benign" and (
        (step2_enabled and step2_detected) or model_reported_detected
    )
    reason = None
    if should_flag:
        out["verdict"] = "suspicious"
        reason = (
            "verdict escalated from benign to suspicious: AI-evasion detected by Step 2"
            if (step2_enabled and step2_detected)
            else "verdict escalated from benign to suspicious: model reported ai_evasion.detected=true"
        )
    meta = {
        "raw_model_verdict": raw_verdict,
        "consistency_flagged": should_flag,
        "consistency_reason": reason,
    }
    return out, meta
