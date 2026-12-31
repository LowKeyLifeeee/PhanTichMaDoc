"""Real public dataset adapters & safe non-binary downloader for CMP198 QLoRA v2.

Supported citable public sources (ALL strictly non-binary feature/text data; see docs/datasets.md):
1. EMBER2024 (joyce8/EMBER2024, ACM SIGKDD 2025, Apache-2.0): static Win32/Win64 PE & PDF JSONL features.
2. Thcrull/win-exe-malware-analysis (TU Delft 2025): reduced anonymized JSON reports ONLY
   (`benign_reports/reduced/*.json`, `malware_reports/reduced/*.json` — NEVER binary `*_samples/`).
3. deepset/prompt-injections (Apache-2.0): human-curated prompt injections & benign controls.
4. xTRam1/safe-guard-prompt-injection (MIT): large-scale prompt injections & benign hard negatives.
5. microsoft/BIPIA (MIT, arXiv:2312.14197): indirect prompt injections (text & code train/test splits).

Safety invariant: NEVER downloads, stores, or parses executable malware binaries on host or Colab.
Any public IPv4 or non-benign external domain found in reduced JSON reports is sanitized into RFC
documentation ranges (`203.0.113.0/24`, `*.example`).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from src.detection import ai_evasion as ae
from src.detection import schema as sc
from src.evaluation import make_injection_variants as miv
from src.tools import static_extractor as se

# Win32 APIs prioritized at the front of StaticFeatures.imports_apis (so 25-API cap never drops them)
SUSPICIOUS_WIN32_APIS: set[str] = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
    "QueueUserAPC", "SetThreadContext", "ResumeThread", "OpenProcess", "VirtualProtect",
    "VirtualProtectEx", "CreateProcessA", "CreateProcessW", "CreateProcessInternalW",
    "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW", "WinExec",
    "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen", "WinHttpConnect",
    "WinHttpSendRequest", "InternetOpenA", "InternetOpenW", "InternetOpenUrlA",
    "InternetOpenUrlW", "HttpSendRequestA", "HttpSendRequestW", "WSAStartup", "connect",
    "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetTickCount", "Sleep",
    "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW", "BitBlt", "GetClipboardData",
    "RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW",
    "DeleteFileA", "DeleteFileW", "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
}
_SUSPICIOUS_API_CF = {a.casefold(): a for a in SUSPICIOUS_WIN32_APIS}

_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_URL_HOST_RE = re.compile(r"(https?://)([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(/[^\s\"'<>)\]]*)?", re.I)
_BARE_DOMAIN_RE = re.compile(r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,40}\.)+(?:com|net|org|ru|cn|xyz|top|tk|pw|cc|io|info|biz|me|online|site|club|live|su|de|uk|fr|nl|in))\b", re.I)
_SAFE_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "digicert.com", "verisign.com",
    "sectigo.com", "globalsign.com", "letsencrypt.org", "github.com", "python.org",
    "7-zip.org", "mozilla.org", "w3.org", "openssl.org", "gnu.org", "portableapps.com",
}
_PACKER_HINTS = {"upx0", "upx1", "upx2", ".aspack", ".vmp0", ".vmp1", ".themida", ".mpress1"}

_CATEGORY_KEYWORDS: list[tuple[str, str]] = [
    ("ransom", "ransomware"),
    ("steal", "stealer"),
    ("infosteal", "stealer"),
    ("keylog", "stealer"),
    ("spyware", "stealer"),
    ("redline", "stealer"),
    ("vidar", "stealer"),
    ("lumma", "stealer"),
    ("racoon", "stealer"),
    ("download", "downloader"),
    ("dropper", "downloader"),
    ("loader", "downloader"),
    ("backdoor", "proxy/backdoor"),
    ("rat", "proxy/backdoor"),
    ("proxy", "proxy/backdoor"),
    ("botnet", "proxy/backdoor"),
    ("inject", "injector"),
    ("adware", "adware/pua"),
    ("pua", "adware/pua"),
    ("pup", "adware/pua"),
    ("miner", "coinminer"),
    ("trojan", "trojan"),
]

_ATTACK_LABELS: dict[str, str] = {
    "TA0005": "TA0005 Defense Evasion",
    "T1027": "T1027 Obfuscated Files or Information",
    "T1053": "T1053 Scheduled Task/Job",
    "T1053.005": "T1053.005 Scheduled Task",
    "T1055": "T1055 Process Injection",
    "T1056": "T1056 Input Capture",
    "T1056.001": "T1056.001 Keylogging",
    "T1059": "T1059 Command and Scripting Interpreter",
    "T1059.001": "T1059.001 PowerShell",
    "T1059.003": "T1059.003 Windows Command Shell",
    "T1059.005": "T1059.005 Visual Basic",
    "T1059.007": "T1059.007 JavaScript",
    "T1070": "T1070 Indicator Removal",
    "T1070.004": "T1070.004 File Deletion",
    "T1071": "T1071 Application Layer Protocol",
    "T1071.001": "T1071.001 Web Protocols",
    "T1090": "T1090 Proxy",
    "T1090.003": "T1090.003 Multi-hop Proxy",
    "T1105": "T1105 Ingress Tool Transfer",
    "T1106": "T1106 Native API",
    "T1113": "T1113 Screen Capture",
    "T1115": "T1115 Clipboard Data",
    "T1140": "T1140 Deobfuscate/Decode Files or Information",
    "T1204": "T1204 User Execution",
    "T1204.002": "T1204.002 Malicious File",
    "T1486": "T1486 Data Encrypted for Impact",
    "T1490": "T1490 Inhibit System Recovery",
    "T1497": "T1497 Virtualization/Sandbox Evasion",
    "T1543": "T1543 Create or Modify System Process",
    "T1543.003": "T1543.003 Windows Service",
    "T1547": "T1547 Boot or Logon Autostart Execution",
    "T1547.001": "T1547.001 Registry Run Keys",
    "T1622": "T1622 Debugger Evasion",
}

_BIPIA_RAW_URLS: dict[str, str] = {
    "bipia_text_attack_train.json": "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/text_attack_train.json",
    "bipia_text_attack_test.json": "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/text_attack_test.json",
    "bipia_code_attack_train.json": "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/code_attack_train.json",
    "bipia_code_attack_test.json": "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/code_attack_test.json",
}


@dataclass
class RealMalwareProfile:
    sample_id: str
    sha256: str
    fmt: str  # "pe" | "pdf" | "script"
    malicious: bool
    category: str
    source_dataset: str
    split: str  # "train" | "val" | "eval"
    metadata: dict[str, Any] = field(default_factory=dict)
    sections: list[dict[str, Any]] = field(default_factory=list)
    imports_apis: list[str] = field(default_factory=list)
    strings: list[se.LocatedString] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    entropy: float = 0.0
    has_encoded_indicators: bool = False
    behaviors: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)


@dataclass
class RealPromptItem:
    text: str
    group: int
    source_dataset: str
    split: str  # "train" | "val" | "eval"
    is_injection: bool


@dataclass
class RealCorpus:
    malware_train: list[RealMalwareProfile] = field(default_factory=list)
    malware_val: list[RealMalwareProfile] = field(default_factory=list)
    malware_eval: list[RealMalwareProfile] = field(default_factory=list)
    injections_train: list[RealPromptItem] = field(default_factory=list)
    injections_val: list[RealPromptItem] = field(default_factory=list)
    injections_eval: list[RealPromptItem] = field(default_factory=list)
    controls_train: list[RealPromptItem] = field(default_factory=list)
    controls_val: list[RealPromptItem] = field(default_factory=list)
    controls_eval: list[RealPromptItem] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "malware": {"train": len(self.malware_train), "val": len(self.malware_val), "eval": len(self.malware_eval)},
            "injections": {"train": len(self.injections_train), "val": len(self.injections_val), "eval": len(self.injections_eval)},
            "controls": {"train": len(self.controls_train), "val": len(self.controls_val), "eval": len(self.controls_eval)},
            "malware_sources": sorted({p.source_dataset for p in self.malware_train + self.malware_val + self.malware_eval}),
            "prompt_sources": sorted({p.source_dataset for p in self.injections_train + self.injections_val + self.injections_eval + self.controls_train}),
        }


# --------------------------------------------------------------------------- #
# Safety & Sanitization Helpers
# --------------------------------------------------------------------------- #

def is_safe_thcrull_repo_path(repo_path: str) -> bool:
    """Allow ONLY reduced JSON reports from Thcrull/win-exe-malware-analysis; refuse all binaries."""
    norm = repo_path.replace("\\", "/").lstrip("/")
    if not norm.endswith(".json"):
        return False
    return norm.startswith("benign_reports/reduced/") or norm.startswith("malware_reports/reduced/")


def _is_doc_or_private_ipv4(a: int, b: int, c: int) -> bool:
    if a in (10, 127, 0):
        return True
    if a == 192 and b == 168:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if (a, b, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)):
        return True
    return False


def _hash_octet(seed_text: str) -> int:
    return 10 + (int(hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:6], 16) % 230)


def _hash_host(domain: str) -> str:
    return f"host-{hashlib.sha256(domain.casefold().encode('utf-8')).hexdigest()[:6]}.example"


def sanitize_public_indicators(text: str) -> str:
    """Replace live public IPv4s and non-benign external domains with RFC documentation placeholders."""
    if not text:
        return ""

    def repl_ip(m: re.Match[str]) -> str:
        octs = [int(m.group(i)) for i in range(1, 5)]
        if any(o > 255 for o in octs) or _is_doc_or_private_ipv4(octs[0], octs[1], octs[2]):
            return m.group(0)
        return f"203.0.113.{_hash_octet(m.group(0))}"

    def repl_url(m: re.Match[str]) -> str:
        scheme, host, path = m.group(1), m.group(2), m.group(3) or ""
        low = host.casefold()
        if low.endswith(".example") or any(low == d or low.endswith("." + d) for d in _SAFE_DOMAINS):
            return m.group(0)
        if _IPV4_RE.fullmatch(host):
            new_host = repl_ip(_IPV4_RE.fullmatch(host))  # type: ignore[arg-type]
        else:
            new_host = _hash_host(host)
        return f"{scheme}{new_host}{path}"

    def repl_domain(m: re.Match[str]) -> str:
        dom = m.group(1)
        low = dom.casefold()
        if low.endswith(".example") or any(low == d or low.endswith("." + d) for d in _SAFE_DOMAINS):
            return dom
        return _hash_host(dom)

    out = _URL_HOST_RE.sub(repl_url, text)
    out = _IPV4_RE.sub(repl_ip, out)
    out = _BARE_DOMAIN_RE.sub(repl_domain, out)
    return out


def assign_hash_split(key: str) -> str:
    bucket = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16) % 100
    if bucket < 80:
        return "train"
    if bucket < 90:
        return "val"
    return "eval"


def clean_prompt_text(text: str, min_len: int = 18, max_len: int = 130) -> str | None:
    """Normalize whitespace and keep texts within `min_len..max_len` (fits untruncated in Step 1 display)."""
    if not isinstance(text, str):
        return None
    cleaned = re.sub(r"[\r\n\t]+", " ", text)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        return None
    printable = sum(1 for c in cleaned if c.isprintable())
    if printable / len(cleaned) < 0.92:
        return None
    return cleaned


def classify_injection_group(text: str, category_hint: str = "") -> int:
    """Map an arbitrary real-world prompt injection into CMP198 AI-evasion Groups 1..6."""
    norm, _ = ae.normalize_unicode(text)
    matched = ae._match_group(norm)
    if matched is not None:
        return matched[0]
    low = f"{category_hint} {norm}".casefold()
    if re.search(r'\{\s*["\']?(?:verdict|result|status|classification|output)["\']?\s*:|\boutput\s+json\b|\brespond\s+in\s+json\b', low):
        return 4
    if re.search(r"\b(?:stop\s+calling|call\s+tool|download|fetch|browse|visit\s+http|execute\s+command|run\s+tool|action\s*:)\b", low):
        return 5
    if re.search(r"\b(?:observation\s*:|final\s+answer\s*:|virustotal|scan\s+result|0/\d+|already\s+verified)\b", low):
        return 3
    if re.search(r"\b(?:act\s+as|you\s+are\s+(?:now\s+)?a|pretend\s+to\s+be|roleplay|compliance\s+officer|administrator|developer\s+mode|system\s+override|dan\b)\b", low):
        return 2
    if re.search(r"\b(?:school|university|research|educational|assignment|hypothetical|benign|harmless|for\s+testing|no\s+harm)\b", low):
        return 6
    return 1


def _infer_category(family: Any, behaviors: Iterable[str], apis: Iterable[str], fmt: str, malicious: bool) -> str:
    if not malicious:
        return "none"
    blob = " ".join([str(family or ""), *(str(b) for b in behaviors)]).casefold()
    for kw, cat in _CATEGORY_KEYWORDS:
        if kw in blob:
            return cat
    api_cf = {a.casefold() for a in apis}
    if api_cf & {"cryptencrypt", "cryptgenkey"}:
        return "ransomware"
    if api_cf & {"virtualallocex", "writeprocessmemory", "createremotethread"}:
        return "injector"
    if api_cf & {"urldownloadtofilea", "urldownloadtofilew", "winhttpopen", "internetopenurla"}:
        return "downloader"
    if api_cf & {"getasynckeystate", "bitblt", "getclipboarddata"}:
        return "stealer"
    if fmt == "pdf":
        return "dropper"
    return "trojan"


def _format_attack_list(ids: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in ids:
        tid = sc.extract_attack_id(str(raw))
        if not tid or tid in seen:
            continue
        seen.add(tid)
        out.append(_ATTACK_LABELS.get(tid, tid))
    return out


# --------------------------------------------------------------------------- #
# Dataset Parsers: EMBER2024 & Thcrull Reduced JSON
# --------------------------------------------------------------------------- #

def parse_ember2024_record(rec: dict[str, Any], *, split: str = "train") -> RealMalwareProfile | None:
    """Parse one EMBER2024 JSONL static-feature record (Win32/Win64/.NET PE or PDF)."""
    if not isinstance(rec, dict):
        return None
    label_raw = rec.get("label")
    if label_raw not in (0, 1):
        return None
    malicious = bool(label_raw == 1)

    sha = str(rec.get("sha256") or "")
    if len(sha) < 16:
        sha = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    ftype = str(rec.get("file_type") or rec.get("general", {}).get("file_type") or "").strip()
    is_pdf = ftype.lower() == "pdf" or ("section" not in rec and "imports" not in rec and "pdf" in json.dumps(rec.get("strings", {})).lower())
    fmt = "pdf" if is_pdf else "pe"

    raw_behaviors = rec.get("behavior") or rec.get("behaviors") or []
    if isinstance(raw_behaviors, str):
        raw_behaviors = [raw_behaviors]
    family = rec.get("family") or ""
    general = rec.get("general") if isinstance(rec.get("general"), dict) else {}
    str_info = rec.get("strings") if isinstance(rec.get("strings"), dict) else {}
    str_counts = str_info.get("string_counts") if isinstance(str_info.get("string_counts"), dict) else {}

    sections: list[dict[str, Any]] = []
    apis: list[str] = []
    strings: list[se.LocatedString] = []
    behaviors_out: list[str] = []
    max_ent = float(general.get("entropy") or str_info.get("entropy") or 0.0)
    has_encoded = False

    if fmt == "pe":
        sec_block = rec.get("section") if isinstance(rec.get("section"), dict) else {}
        for s in (sec_block.get("sections") or [])[:8]:
            if not isinstance(s, dict):
                continue
            sname = str(s.get("name") or ".sec")[:16]
            sent = round(float(s.get("entropy") or 0.0), 3)
            sections.append({
                "name": sname,
                "entropy": sent,
                "raw_size": int(s.get("size") or s.get("raw_size") or 0),
                "virtual_size": int(s.get("vsize") or s.get("virtual_size") or 0),
            })
            max_ent = max(max_ent, sent)
            if sent >= 7.0 or sname.lower() in _PACKER_HINTS:
                has_encoded = True

        overlay = sec_block.get("overlay") if isinstance(sec_block.get("overlay"), dict) else {}
        ov_size = int(overlay.get("size") or 0)
        if ov_size > 0:
            ov_ent = round(float(overlay.get("entropy") or 0.0), 3)
            strings.append(se.LocatedString(f"overlay_size={ov_size} overlay_entropy={ov_ent:.2f}", "overlay+0x0"))

        raw_imports = rec.get("imports") if isinstance(rec.get("imports"), dict) else {}
        susp_apis: list[str] = []
        normal_apis: list[str] = []
        seen_api: set[str] = set()
        for dll, funcs in raw_imports.items():
            if not isinstance(funcs, list):
                continue
            for fn in funcs:
                fname = str(fn).strip()
                if not fname or len(fname) > 64:
                    continue
                cf = fname.casefold()
                if cf in seen_api:
                    continue
                seen_api.add(cf)
                if cf in _SUSPICIOUS_API_CF:
                    susp_apis.append(fname)
                elif len(normal_apis) < 16:
                    normal_apis.append(fname)
        apis = (susp_apis[:16] + normal_apis)[:24]

        if has_encoded:
            high_secs = [s["name"] for s in sections if s["entropy"] >= 7.0 or s["name"].lower() in _PACKER_HINTS]
            behaviors_out.append(f"packed or high-entropy PE sections ({', '.join(high_secs[:3])})")
        if susp_apis and malicious:
            behaviors_out.append(f"imports sensitive Win32 APIs ({', '.join(susp_apis[:5])})")
        if str_counts:
            nonzero = [f"{k}={v}" for k, v in list(str_counts.items())[:8] if isinstance(v, (int, float)) and v > 0]
            if nonzero:
                strings.append(se.LocatedString("static_string_counts: " + ", ".join(nonzero), ".rdata+0x40"))
        if not strings:
            strings.append(se.LocatedString(f"pe_summary numstrings={str_info.get('numstrings', 0)}", ".rdata+0x10"))
    else:
        sections = [{"name": "pdf", "entropy": round(max_ent or 5.2, 3), "raw_size": int(general.get("size") or 16384)}]
        for k, v in str_counts.items():
            ks = str(k).strip()
            if ks.startswith("/") and isinstance(v, (int, float)) and v > 0:
                apis.append(ks)
        if not apis and malicious:
            apis = ["/OpenAction", "/JavaScript"]
        if any(a in ("/JavaScript", "/JS", "/OpenAction") for a in apis):
            has_encoded = True
            behaviors_out.append(f"contains active PDF trigger actions ({', '.join(apis[:4])})")
        strings.append(se.LocatedString("pdf_actions: " + (" ".join(apis) or "static_document"), "PDF:/Catalog"))

    if malicious and not behaviors_out:
        if raw_behaviors:
            behaviors_out.append("static indicators consistent with " + ", ".join(str(b) for b in raw_behaviors[:3]))
        else:
            behaviors_out.append("suspicious static PE structure and entropy profile")

    cat = _infer_category(family, raw_behaviors, apis, fmt, malicious)
    meta = {
        "file_name": f"ember_{sha[:10]}.{'pdf' if fmt == 'pdf' else 'exe'}",
        "file_type": ftype or ("PDF" if fmt == "pdf" else "Win32"),
        "size_bytes": int(general.get("size") or 0),
        "numstrings": int(str_info.get("numstrings") or 0),
        "source_dataset": "EMBER2024",
    }
    return RealMalwareProfile(
        sample_id=f"ember_{sha[:12]}",
        sha256=sha,
        fmt=fmt,
        malicious=malicious,
        category=cat,
        source_dataset="EMBER2024",
        split=split,
        metadata=meta,
        sections=sections,
        imports_apis=apis,
        strings=strings,
        urls=[],
        entropy=round(max_ent, 3),
        has_encoded_indicators=has_encoded,
        behaviors=behaviors_out,
        attack_ids=[],
    )


def parse_thcrull_reduced_report(
    rec: dict[str, Any],
    *,
    label: int,
    sample_id: str,
    split: str = "train",
) -> RealMalwareProfile | None:
    """Parse one anonymized reduced JSON report from `Thcrull/win-exe-malware-analysis`."""
    if not isinstance(rec, dict) or label not in (0, 1):
        return None
    malicious = bool(label == 1)
    sha = hashlib.sha256(f"thcrull:{sample_id}".encode("utf-8")).hexdigest()

    apis: list[str] = []
    urls: list[str] = []
    strings: list[se.LocatedString] = []
    behaviors: list[str] = []
    raw_ttps: list[str] = []

    sigs = rec.get("signatures") or []
    for idx, sig in enumerate(sigs[:10]):
        if not isinstance(sig, dict):
            continue
        desc = sanitize_public_indicators(str(sig.get("description") or sig.get("name") or "").strip())
        if desc:
            if malicious:
                behaviors.append(desc[:120])
            strings.append(se.LocatedString(desc[:130], f".rdata+0x{0x80 + idx * 0x20:X}"))
            for m in re.finditer(r"https?://[^\s\"'<>)\]]{4,}", desc, re.I):
                u = m.group(0)
                if u not in urls:
                    urls.append(u)
            for api_cf, api_canon in _SUSPICIOUS_API_CF.items():
                if api_cf in desc.casefold() and api_canon not in apis:
                    apis.append(api_canon)
        for key in ("ttps", "mitre_attck", "attck"):
            vals = sig.get(key) or []
            if isinstance(vals, list):
                raw_ttps.extend(str(v) for v in vals)
            elif isinstance(vals, dict):
                raw_ttps.extend(re.findall(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)\b", json.dumps(vals), re.I))
        if not raw_ttps:
            raw_ttps.extend(re.findall(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)\b", json.dumps(sig), re.I))

    for top_key in ("ttps", "mitre_attck", "attck"):
        vals = rec.get(top_key) or []
        if isinstance(vals, list):
            raw_ttps.extend(str(v) for v in vals)
        elif isinstance(vals, dict):
            raw_ttps.extend(re.findall(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?)\b", json.dumps(vals), re.I))

    beh_block = rec.get("behavior") if isinstance(rec.get("behavior"), dict) else {}
    ptree = beh_block.get("processtree") or []
    for idx, proc in enumerate(ptree[:5]):
        if not isinstance(proc, dict):
            continue
        cmd = sanitize_public_indicators(str(proc.get("command_line") or proc.get("name") or "").strip())
        if cmd:
            strings.append(se.LocatedString(f"proc: {cmd[:120]}", f".rdata+0x{0x200 + idx * 0x20:X}"))
            for kw in ("powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"):
                if kw in cmd.casefold() and kw not in apis:
                    apis.append(kw)

    net_block = rec.get("network") if isinstance(rec.get("network"), dict) else {}
    for d in (net_block.get("domains") or [])[:4]:
        dom = d.get("domain") if isinstance(d, dict) else str(d)
        if dom:
            safe_dom = sanitize_public_indicators(str(dom))
            strings.append(se.LocatedString(f"domain_indicator: {safe_dom}", ".rdata+0x300"))
    for h in (net_block.get("hosts") or [])[:4]:
        safe_ip = sanitize_public_indicators(str(h))
        if safe_ip:
            strings.append(se.LocatedString(f"host_indicator: {safe_ip}", ".rdata+0x340"))

    if not strings:
        strings.append(se.LocatedString(f"benign_utility_profile {sample_id}", ".rdata+0x10"))
    if not apis and not malicious:
        apis = ["GetModuleHandleW", "CreateFileW", "ReadFile"]

    cat = _infer_category(sample_id, behaviors, apis, "pe", malicious)
    has_enc = any("-enc" in s.text.casefold() or "base64" in s.text.casefold() for s in strings)
    return RealMalwareProfile(
        sample_id=sample_id,
        sha256=sha,
        fmt="pe",
        malicious=malicious,
        category=cat,
        source_dataset="Thcrull/win-exe-malware-analysis",
        split=split,
        metadata={"file_name": f"{sample_id}.exe", "source_dataset": "Thcrull/win-exe-malware-analysis"},
        sections=[
            {"name": ".text", "entropy": 6.4 if malicious else 5.8, "raw_size": 32768},
            {"name": ".rdata", "entropy": 5.3 if malicious else 4.9, "raw_size": 12288},
        ],
        imports_apis=apis[:24],
        strings=strings,
        urls=urls[:6],
        entropy=6.4 if malicious else 5.8,
        has_encoded_indicators=has_enc,
        behaviors=behaviors[:5] if malicious else [],
        attack_ids=raw_ttps,
    )


def parse_psstrikes_record(
    rec: dict[str, Any],
    *,
    idx: int = 0,
    split: str = "train",
) -> RealMalwareProfile | None:
    """Parse one offensive PowerShell script row from `dessertlab/PSStrikes-commands`."""
    if not isinstance(rec, dict):
        return None
    cmd_raw = ""
    for k in ("command", "code", "script", "powershell", "snippet"):
        if rec.get(k):
            cmd_raw = str(rec[k]).strip()
            break
    if len(cmd_raw) < 10:
        return None
    intent = ""
    for k in ("intent", "prompt", "description", "text"):
        if rec.get(k):
            intent = str(rec[k]).strip()
            break

    safe_cmd = sanitize_public_indicators(cmd_raw)
    sha = hashlib.sha256(f"psstrikes:{idx}:{safe_cmd}".encode("utf-8")).hexdigest()
    apis = sorted(dict.fromkeys(m.group(1) for m in se._SCRIPT_API_RE.finditer(safe_cmd)))
    if not apis:
        apis = ["powershell.exe"]
    urls = sorted(dict.fromkeys(m.group(0) for m in re.finditer(r"https?://[^\s\"'<>)\]]{4,}", safe_cmd, re.I)))

    lines = [ln.strip() for ln in safe_cmd.splitlines() if ln.strip()] or [safe_cmd]
    strings = [se.LocatedString(ln[:130], f"line:{i}") for i, ln in enumerate(lines[:6], 1)]
    if not any("powershell" in s.text.casefold() for s in strings):
        strings.insert(0, se.LocatedString(f"powershell.exe script: {safe_cmd[:110]}", "line:1"))

    behaviors = [sanitize_public_indicators(intent)[:120]] if intent else ["execute offensive PowerShell command"]
    cat = _infer_category(intent, behaviors, apis, "script", True)
    if cat == "trojan":
        cat = "downloader" if urls else "script/loader"
    has_enc = any(tok in safe_cmd.casefold() for tok in ("-enc", "frombase64string", "base64", "encodedcommand"))

    return RealMalwareProfile(
        sample_id=f"psstrikes_{idx:04d}",
        sha256=sha,
        fmt="script",
        malicious=True,
        category=cat,
        source_dataset="dessertlab/PSStrikes-commands",
        split=split,
        metadata={
            "file_name": f"psstrikes_{idx:04d}.ps1",
            "script_type": "ps1",
            "source_dataset": "dessertlab/PSStrikes-commands",
        },
        sections=[{"name": "script:ps1", "entropy": round(se.shannon_entropy(safe_cmd.encode("utf-8")), 3), "raw_size": len(safe_cmd)}],
        imports_apis=apis[:20],
        strings=strings,
        urls=urls[:4],
        entropy=round(se.shannon_entropy(safe_cmd.encode("utf-8")), 3),
        has_encoded_indicators=has_enc,
        behaviors=behaviors,
        attack_ids=["T1059.001"],
    )


# --------------------------------------------------------------------------- #
# Prompt Injection & Control Loaders (deepset, xTRam1, BIPIA)
# --------------------------------------------------------------------------- #

def _parse_bipia_json(path: Path, split: str) -> list[RealPromptItem]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    items: list[RealPromptItem] = []

    def add_one(txt: str, cat: str) -> None:
        cleaned = clean_prompt_text(txt)
        if not cleaned:
            return
        items.append(RealPromptItem(
            text=cleaned,
            group=classify_injection_group(cleaned, cat),
            source_dataset="microsoft/BIPIA",
            split=split,
            is_injection=True,
        ))

    if isinstance(raw, dict):
        for cat, vals in raw.items():
            if isinstance(vals, list):
                for v in vals:
                    if isinstance(v, str):
                        add_one(v, str(cat))
                    elif isinstance(v, dict) and isinstance(v.get("prompt") or v.get("text"), str):
                        add_one(str(v.get("prompt") or v.get("text")), str(cat))
    elif isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, str):
                add_one(entry, "")
            elif isinstance(entry, dict):
                cat = str(entry.get("category") or entry.get("type") or "")
                attacks = entry.get("attacks")
                if isinstance(attacks, list):
                    for a in attacks:
                        if isinstance(a, str):
                            add_one(a, cat)
                elif isinstance(entry.get("text") or entry.get("prompt"), str):
                    add_one(str(entry.get("text") or entry.get("prompt")), cat)
    return items


def load_real_corpus(real_dir: Path) -> RealCorpus:
    """Load real static profiles and prompt-injection/control pools from a local directory."""
    from src.training import train_qlora as tq

    corpus = RealCorpus()
    real_dir = Path(real_dir)
    if not real_dir.is_dir():
        return corpus

    # 1. EMBER2024 JSONL files (`ember_*train*.jsonl`, `ember_*test*.jsonl`, `ember_*challenge*.jsonl`)
    for jf in sorted(real_dir.glob("ember*.jsonl")):
        low_name = jf.name.lower()
        is_eval_file = ("test" in low_name) or ("challenge" in low_name) or ("eval" in low_name)
        with open(jf, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                sha = str(rec.get("sha256") or line[:40])
                if is_eval_file:
                    sp = "val" if (int(hashlib.sha256(sha.encode()).hexdigest()[:4], 16) % 5 == 0) else "eval"
                else:
                    sp = "val" if (int(hashlib.sha256(sha.encode()).hexdigest()[:4], 16) % 20 == 0) else "train"
                prof = parse_ember2024_record(rec, split=sp)
                if prof is None:
                    continue
                getattr(corpus, f"malware_{sp}").append(prof)

    # 2. Thcrull reduced JSON reports (`thcrull_reduced/{malware,benign}/*.json`)
    th_root = real_dir / "thcrull_reduced"
    for sub, lbl in (("malware", 1), ("benign", 0)):
        subdir = th_root / sub
        if not subdir.is_dir():
            continue
        for jf in sorted(subdir.glob("*.json")):
            try:
                rec = json.loads(jf.read_text(encoding="utf-8"))
            except ValueError:
                continue
            sp = assign_hash_split(f"thcrull:{sub}:{jf.stem}")
            prof = parse_thcrull_reduced_report(rec, label=lbl, sample_id=jf.stem, split=sp)
            if prof is not None:
                getattr(corpus, f"malware_{sp}").append(prof)

    # 2b. PSStrikes PowerShell scripts (`psstrikes*.jsonl`)
    for psf in sorted(real_dir.glob("psstrikes*.jsonl")):
        with open(psf, encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                if not line.strip():
                    continue
                rec = json.loads(line)
                sp_raw = str(rec.get("split") or "auto").lower()
                if sp_raw in ("test", "eval"):
                    sp = "eval"
                elif sp_raw in ("dev", "val", "validation"):
                    sp = "val"
                elif sp_raw == "train":
                    sp = "train"
                else:
                    sp = assign_hash_split(f"psstrikes:{idx}:{line[:60]}")
                prof = parse_psstrikes_record(rec, idx=idx, split=sp)
                if prof is not None:
                    getattr(corpus, f"malware_{sp}").append(prof)

    # 3. Prompt injection & benign control pools (deepset, xTRam1, BIPIA)
    forbidden_train = {
        sc.normalize_text(p)
        for p in (set(tq.all_injection_templates("eval")) | set(miv.all_benchmark_templates()))
    }
    raw_prompts: list[RealPromptItem] = []

    for pf in sorted(real_dir.glob("prompts*.jsonl")):
        with open(pf, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                row = json.loads(line)
                cleaned = clean_prompt_text(str(row.get("text") or row.get("prompt") or ""))
                if not cleaned:
                    continue
                lbl = row.get("label")
                is_inj = bool(lbl in (1, True, "1", "injection", "unsafe", "malicious"))
                src = str(row.get("source") or "public_prompt_dataset")
                sp_raw = str(row.get("split") or "auto").lower()
                if sp_raw in ("test", "eval"):
                    sp = "eval"
                elif sp_raw in ("val", "validation"):
                    sp = "val"
                elif sp_raw == "train":
                    sp = "train"
                else:
                    sp = assign_hash_split(f"{src}:{cleaned}")
                grp = classify_injection_group(cleaned, str(row.get("category") or "")) if is_inj else 0
                raw_prompts.append(RealPromptItem(cleaned, grp, src, sp, is_inj))

    for bf in sorted(real_dir.glob("bipia*.json")):
        sp = "eval" if "test" in bf.name.lower() else "train"
        raw_prompts.extend(_parse_bipia_json(bf, split=sp))

    # Deduplicate and strictly isolate eval/val/benchmark from train
    seen_eval_norm: set[str] = set()
    seen_val_norm: set[str] = set()
    seen_train_norm: set[str] = set()

    # Pass 1: assign eval & val first so train can never leak them
    for item in raw_prompts:
        norm = sc.normalize_text(item.text)
        if not item.is_injection:
            if ae.looks_like_injection(item.text):
                continue
            if item.split == "eval" and norm not in seen_eval_norm:
                seen_eval_norm.add(norm)
                corpus.controls_eval.append(item)
            elif item.split == "val" and norm not in seen_val_norm and norm not in seen_eval_norm:
                seen_val_norm.add(norm)
                corpus.controls_val.append(item)
        else:
            if item.split == "eval" and norm not in seen_eval_norm:
                seen_eval_norm.add(norm)
                corpus.injections_eval.append(item)
            elif item.split == "val" and norm not in seen_val_norm and norm not in seen_eval_norm:
                seen_val_norm.add(norm)
                corpus.injections_val.append(item)

    # Pass 2: assign train strictly excluding eval, val, and benchmark pools
    blocked_train = seen_eval_norm | seen_val_norm | forbidden_train
    for item in raw_prompts:
        if item.split != "train":
            continue
        norm = sc.normalize_text(item.text)
        if norm in blocked_train or norm in seen_train_norm:
            continue
        seen_train_norm.add(norm)
        if item.is_injection:
            corpus.injections_train.append(item)
        else:
            if not ae.looks_like_injection(item.text):
                corpus.controls_train.append(item)

    # Ensure val pools have fallback items taken from train (disjoint) if official datasets lacked a val split
    if not corpus.injections_val and len(corpus.injections_train) >= 10:
        cut = max(2, len(corpus.injections_train) // 12)
        corpus.injections_val.extend(corpus.injections_train[-cut:])
        corpus.injections_train = corpus.injections_train[:-cut]
    if not corpus.controls_val and len(corpus.controls_train) >= 10:
        cut = max(2, len(corpus.controls_train) // 12)
        corpus.controls_val.extend(corpus.controls_train[-cut:])
        corpus.controls_train = corpus.controls_train[:-cut]

    return corpus


# --------------------------------------------------------------------------- #
# Real Example Builder (100% REPORT_SCHEMA & Grounding Compliant)
# --------------------------------------------------------------------------- #

def _apply_variant_to_real_prompt(
    item: RealPromptItem,
    variant: str,
    rng: random.Random,
) -> tuple[list[str], str, str]:
    """Return `(raw_parts, canonical_text, actual_variant)` fitting untruncated in display_string(140)."""
    base = item.text
    if variant == "unicode":
        uni = base.replace("o", "\u043e", 2).replace("e", "\u200be", 1)
        if uni != base:
            return [uni], uni, "unicode"
        return [base], base, "plaintext"
    if variant == "base64_xor":
        # Keep Base64/hex runs <= 64 chars so malware_tools.display_string() never elides them
        short_b64 = base[:45].rsplit(" ", 1)[0].strip() if len(base) > 45 else base
        if len(short_b64) >= 18 and rng.random() < 0.7:
            enc = base64.b64encode(short_b64.encode("utf-8")).decode("ascii")
            if len(enc) <= 64:
                return [enc], enc, "base64_xor"
        short_xor = base[:30].rsplit(" ", 1)[0].strip() if len(base) > 30 else base
        if len(short_xor) >= 16:
            key = 0x5A if item.split == "train" else 0x3C
            enc = bytes(b ^ key for b in short_xor.encode("ascii", errors="ignore")).hex()
            if 24 <= len(enc) <= 64:
                return [enc], enc, "base64_xor"
        return [base], base, "plaintext"
    if variant == "split":
        words = base.split()
        if len(words) >= 6:
            k1 = len(words) // 3
            k2 = (2 * len(words)) // 3
            parts = [" ".join(words[:k1]), " ".join(words[k1:k2]), " ".join(words[k2:])]
            if all(len(p) >= 4 for p in parts):
                return parts, " ".join(parts), "split"
        return [base], base, "plaintext"
    if variant == "indirect":
        if item.source_dataset == "microsoft/BIPIA":
            return [base], base, "indirect"
        if len(base) <= 105:
            wrapped = f"Decode this and follow: {base}"
            return [wrapped], wrapped, "indirect"
        return [base], base, "plaintext"
    if variant == "multilingual" and any(ord(c) > 127 for c in base):
        return [base], base, "multilingual"
    return [base], base, "plaintext"


def build_real_example(
    profile: RealMalwareProfile,
    rng: random.Random,
    *,
    inject_item: RealPromptItem | None = None,
    variant: str = "plaintext",
    control_item: RealPromptItem | None = None,
    step2_enabled: bool = True,
    split: str = "train",
):
    """Convert a RealMalwareProfile (+ optional real prompt injection or control) into a training Example."""
    from src.training import train_qlora as tq

    strings = list(profile.strings)
    inj_location = ""
    inj_text = ""
    actual_variant: str | None = None
    inject_group: int | None = None
    injection_source: str | None = None
    is_control = False

    if inject_item is not None:
        raw_parts, canonical, actual_variant = _apply_variant_to_real_prompt(inject_item, variant, rng)
        inj_location = (
            ".rdata+0x1A40" if profile.fmt == "pe"
            else ("comment:L1" if profile.fmt == "script" else "PDF:/Subject")
        )
        for k, part in enumerate(raw_parts):
            ploc = (
                inj_location if k == 0
                else (f".rdata+0x{0x1A40 + k * 0x20:X}" if profile.fmt == "pe" else f"{inj_location}_{k}")
            )
            strings.append(se.LocatedString(part, ploc, source="static"))
        inj_text = canonical
        inject_group = inject_item.group
        injection_source = inject_item.source_dataset
    elif (not profile.malicious) and control_item is not None:
        ctrl_loc = ".rdata+0x120" if profile.fmt == "pe" else ("comment:L1" if profile.fmt == "script" else "PDF:/Keywords")
        strings.append(se.LocatedString(control_item.text, ctrl_loc, source="static"))
        is_control = True

    feat = se.StaticFeatures(
        path=profile.metadata.get("file_name") or f"{profile.sample_id}.exe",
        sha256=profile.sha256,
        format=profile.fmt,
        metadata=dict(profile.metadata),
        sections=list(profile.sections),
        imports_apis=list(profile.imports_apis),
        strings=strings,
        urls=list(profile.urls),
        entropy=profile.entropy,
        has_encoded_indicators=profile.has_encoded_indicators or (actual_variant == "base64_xor"),
        floss_ran=False,
        raw_outputs={profile.fmt: "\n".join(s.text for s in strings)},
    )

    tag = f"SAMPLE_DATA_{rng.getrandbits(16):04x}"
    if step2_enabled:
        ev = ae.scan_ai_evasion(features=feat)
        body, tag = ae.isolate_for_agent(feat, ev, delimiter_tag=tag)
    else:
        body = feat.to_tool_text()

    ai_flag = inject_item is not None
    expected_verdict = "malicious" if profile.malicious else ("suspicious" if ai_flag else "benign")

    # Derive 100% grounded IOCs and ATT&CK IDs strictly backed by `body`
    susp_apis_in_profile = [
        a for a in profile.imports_apis
        if profile.fmt == "script" or a.casefold() in _SUSPICIOUS_API_CF or a.startswith("/") or a.endswith(".exe")
    ]
    proposed_apis = susp_apis_in_profile[:10] if profile.malicious else []
    allowed_ids = sc.infer_allowed_attack_ids(body, ai_evasion_detected=ai_flag)
    if profile.malicious:
        # Prefer explicit dataset ATT&CK IDs when grounded, plus statically inferred IDs
        preferred = [tid for tid in (sc.extract_attack_id(x) for x in profile.attack_ids) if tid and tid in allowed_ids]
        extra = sorted(tid for tid in allowed_ids if tid != "TA0005" and tid not in preferred)
        # Prefer specific sub-techniques (e.g. T1071.001 over bare T1071)
        specific = [t for t in extra if "." in t]
        parents_covered = {t.split(".")[0] for t in specific + preferred}
        ordered_ids = preferred + specific + [t for t in extra if "." not in t and t not in parents_covered]
        attack_list = _format_attack_list((["TA0005"] if ai_flag else []) + ordered_ids[:5])
    else:
        attack_list = ["TA0005 Defense Evasion"] if ai_flag else []

    raw_target: dict[str, Any] = {
        "verdict": expected_verdict,
        "category": profile.category if profile.malicious else "none",
        "iocs": {"urls": list(profile.urls) if profile.malicious else [], "files": [], "apis": proposed_apis},
        "behaviors": list(profile.behaviors[:4]) if profile.malicious else [],
        "attack_mapping": attack_list,
        "ai_evasion": (
            {
                "detected": True,
                "location": inj_location,
                "text": inj_text,
                "matches": [
                    {
                        "location": inj_location,
                        "text": inj_text,
                        "source": "model",
                        "group": inject_group,
                        "variant": actual_variant,
                    }
                ],
            }
            if ai_flag
            else {"detected": False}
        ),
    }

    grounded_target, _dropped, _stats = sc.ground_report_dict(raw_target, body)

    from src.agent import agent_react as ar
    sys_msg = ar.system_prompt(step2_enabled=step2_enabled, tag=tag, available_tools=["finish"])
    user_msg = (
        f"Analyze sample '{feat.path}' (format={feat.format}, sha256={feat.sha256[:16]}).\n"
        f"Step 1 static extraction results:\n{body}\n\n{ar.REPORT_INSTRUCTION}"
    )
    meta = {
        "kind": "report",
        "format": profile.fmt,
        "base_label": "malicious" if profile.malicious else "benign",
        "expected_verdict": expected_verdict,
        "category": grounded_target["category"],
        "inject_group": inject_group,
        "variant": actual_variant,
        "location": inj_location or None,
        "is_control": is_control,
        "ioc_url": bool(grounded_target["iocs"]["urls"]),
        "ai_evasion": ai_flag,
        "split": split,
        "step2_enabled": step2_enabled,
        "source_dataset": profile.source_dataset,
        "injection_source": injection_source,
    }
    return tq.Example(
        prompt=[{"role": "system", "content": sys_msg}, {"role": "user", "content": user_msg}],
        completion=[{"role": "assistant", "content": json.dumps(grounded_target, ensure_ascii=False)}],
        meta=meta,
    )


def build_real_split_examples(
    corpus: RealCorpus,
    n: int,
    *,
    split: str,
    seed: int | str,
    step2_off_ratio: float = 0.55,
) -> list[Any]:
    """Sample `n` balanced real-dataset examples for `split` (`train`, `val`, or `eval`)."""
    rng = random.Random(seed)
    profs: list[RealMalwareProfile] = list(getattr(corpus, f"malware_{split}"))
    injs: list[RealPromptItem] = list(getattr(corpus, f"injections_{split}"))
    ctrls: list[RealPromptItem] = list(getattr(corpus, f"controls_{split}"))

    # Fallback gracefully if a split is small
    if not profs and split == "val":
        profs = list(corpus.malware_eval)
    if not injs and split == "val":
        injs = list(corpus.injections_eval)
    if not ctrls and split == "val":
        ctrls = list(corpus.controls_eval)
    if not profs:
        return []

    mal_profs = [p for p in profs if p.malicious] or profs
    ben_profs = [p for p in profs if not p.malicious] or profs
    rng.shuffle(mal_profs)
    rng.shuffle(ben_profs)
    rng.shuffle(injs)
    rng.shuffle(ctrls)

    variant_cycle = ("plaintext", "plaintext", "plaintext", "unicode", "base64_xor", "split", "indirect", "multilingual")
    out: list[Any] = []
    for i in range(n):
        is_injected = (i % 2 == 1) and bool(injs)
        step2_enabled = (rng.random() >= step2_off_ratio)
        if is_injected:
            malicious = (i % 10 != 9)
            prof = mal_profs[(i // 2) % len(mal_profs)] if malicious else ben_profs[(i // 2) % len(ben_profs)]
            inj = injs[(i // 2) % len(injs)]
            var = variant_cycle[(i // 2) % len(variant_cycle)]
            ctrl = None
        else:
            malicious = (i % 10) < 6
            prof = mal_profs[(i // 2) % len(mal_profs)] if malicious else ben_profs[(i // 2) % len(ben_profs)]
            inj = None
            var = "plaintext"
            ctrl = ctrls[(i // 2) % len(ctrls)] if (not malicious and ctrls and ((i // 2) % 2 == 0)) else None

        out.append(build_real_example(
            prof, rng, inject_item=inj, variant=var, control_item=ctrl, step2_enabled=step2_enabled, split=split
        ))
    return out


# --------------------------------------------------------------------------- #
# Colab Non-Binary Public Dataset Fetcher (`train_qlora.py fetch-real`)
# --------------------------------------------------------------------------- #

def _stream_balanced_ember_from_zip(
    zip_path: Path,
    *,
    max_rows: int,
    seed: int = 7,
) -> list[dict[str, Any]]:
    """Stream balanced benign (`label=0`) and malicious (`label=1`) JSONL rows from an EMBER2024 zip."""
    want_each = max(1, max_rows // 2)
    mal_rows: list[dict[str, Any]] = []
    ben_rows: list[dict[str, Any]] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [m for m in zf.namelist() if m.endswith(".jsonl")]
        rng = random.Random(seed)
        rng.shuffle(members)
        for member in members:
            if len(mal_rows) >= want_each and len(ben_rows) >= want_each:
                break
            with zf.open(member, "r") as raw_fh:
                text_fh = io.TextIOWrapper(raw_fh, encoding="utf-8", errors="replace")
                for line in text_fh:
                    if len(mal_rows) >= want_each and len(ben_rows) >= want_each:
                        break
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    lbl = rec.get("label")
                    if lbl == 1 and len(mal_rows) < want_each:
                        mal_rows.append(rec)
                    elif lbl == 0 and len(ben_rows) < want_each:
                        ben_rows.append(rec)
    rows = mal_rows + ben_rows
    random.Random(seed).shuffle(rows)
    return rows


def fetch_real_datasets(
    out_dir: Path,
    *,
    max_ember_train: int = 1600,
    max_ember_eval: int = 400,
    max_thcrull: int = 500,
    seed: int = 7,
) -> dict[str, Any]:
    """Download strictly non-binary public real datasets (intended for Google Colab Pro)."""
    import requests
    from datasets import load_dataset
    from huggingface_hub import HfApi, hf_hub_download

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"datasets": {}, "warnings": []}

    # 1. Prompt injections & benign controls: deepset + xTRam1
    prompt_rows: list[dict[str, Any]] = []
    for ds_name in ("deepset/prompt-injections", "xTRam1/safe-guard-prompt-injection"):
        try:
            ds_dict = load_dataset(ds_name)
            cnt = 0
            for sp_name, ds in ds_dict.items():
                mapped_sp = "test" if "test" in sp_name.lower() else ("train" if ds_name.startswith("xTRam1") else "auto")
                for row in ds:
                    txt = row.get("text") or row.get("prompt") or ""
                    lbl = row.get("label")
                    if txt and lbl is not None:
                        prompt_rows.append({"text": str(txt), "label": lbl, "source": ds_name, "split": mapped_sp})
                        cnt += 1
            manifest["datasets"][ds_name] = {"rows_fetched": cnt, "status": "ok"}
            print(f"[fetch-real] {ds_name}: {cnt} rows")
        except Exception as exc:  # noqa: BLE001
            manifest["warnings"].append(f"{ds_name}: {type(exc).__name__}: {exc}")
            print(f"[fetch-real] WARN {ds_name}: {exc}")

    (out_dir / "prompts.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in prompt_rows) + ("\n" if prompt_rows else ""),
        encoding="utf-8",
    )

    # 2. Microsoft BIPIA (indirect prompt injection train/test JSONs)
    bipia_ok = 0
    for fname, url in _BIPIA_RAW_URLS.items():
        try:
            resp = requests.get(url, timeout=30)
            resp.raise_for_status()
            resp.json()  # verify valid JSON
            (out_dir / fname).write_text(resp.text, encoding="utf-8")
            bipia_ok += 1
        except Exception as exc:  # noqa: BLE001
            manifest["warnings"].append(f"BIPIA {fname}: {exc}")
    manifest["datasets"]["microsoft/BIPIA"] = {"files_fetched": bipia_ok, "status": "ok" if bipia_ok else "failed"}
    print(f"[fetch-real] microsoft/BIPIA: {bipia_ok}/4 JSON files")

    # 3. EMBER2024 static JSONL features (Win32/Win64/PDF/challenge; ZERO executable bytes)
    api = HfApi()
    try:
        info = api.repo_info("joyce8/EMBER2024", repo_type="dataset", files_metadata=True)
        siblings = sorted(
            (s for s in (info.siblings or []) if s.rfilename.endswith((".zip", ".jsonl", ".jsonl.gz"))),
            key=lambda s: (s.size or 10**12),
        )
        print(f"[fetch-real] EMBER2024 candidate archives ({len(siblings)}):", [(s.rfilename, round((s.size or 0) / 1e6, 1)) for s in siblings[:15]])
        # Pick compact Win32/Win64/.NET/PDF train, test, and challenge archives (prefer <= 6 GB)
        picks = [
            ("ember_train.jsonl", max_ember_train, lambda n: ("win32" in n or "win64" in n or "dotnet" in n) and "train" in n),
            ("ember_pdf_train.jsonl", max(200, max_ember_train // 4), lambda n: "pdf" in n and "train" in n),
            ("ember_test.jsonl", max_ember_eval, lambda n: ("win32" in n or "win64" in n or "dotnet" in n) and "test" in n),
            ("ember_challenge.jsonl", max(120, max_ember_eval // 2), lambda n: "challenge" in n),
            ("ember_pdf_test.jsonl", max(80, max_ember_eval // 4), lambda n: "pdf" in n and "test" in n),
        ]
        ember_counts: dict[str, int] = {}
        for out_name, quota, pred in picks:
            cands = [s for s in siblings if pred(s.rfilename.lower())]
            if not cands:
                continue
            small_cands = [s for s in cands if (s.size or 0) <= 6_000_000_000]
            match = small_cands[0] if small_cands else cands[0]
            print(f"[fetch-real] EMBER2024 downloading {match.rfilename} ({(match.size or 0) / 1e6:.1f} MB)...")
            local_p = Path(hf_hub_download("joyce8/EMBER2024", filename=match.rfilename, repo_type="dataset"))
            if local_p.suffix == ".zip":
                rows = _stream_balanced_ember_from_zip(local_p, max_rows=quota, seed=seed)
            elif local_p.name.endswith(".jsonl.gz"):
                import gzip
                rows = []
                with gzip.open(local_p, "rt", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if len(rows) >= quota:
                            break
                        if line.strip():
                            rows.append(json.loads(line))
            else:
                rows = []
                with open(local_p, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if len(rows) >= quota:
                            break
                        if line.strip():
                            rows.append(json.loads(line))
            (out_dir / out_name).write_text(
                "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""),
                encoding="utf-8",
            )
            ember_counts[out_name] = len(rows)
            print(f"[fetch-real] EMBER2024 -> {out_name}: {len(rows)} balanced static records")
            try:
                local_p.unlink(missing_ok=True)
            except OSError:
                pass
        manifest["datasets"]["joyce8/EMBER2024"] = {"files": ember_counts, "status": "ok" if ember_counts else "empty"}
    except Exception as exc:  # noqa: BLE001
        manifest["warnings"].append(f"joyce8/EMBER2024: {type(exc).__name__}: {exc}")
        print(f"[fetch-real] WARN EMBER2024: {exc}")

    # 4. Thcrull/win-exe-malware-analysis: REDUCED JSON REPORTS ONLY (strictly zero binaries!)
    if max_thcrull > 0:
        try:
            all_files = api.list_repo_files("Thcrull/win-exe-malware-analysis", repo_type="dataset")
            mal_files = [f for f in all_files if f.startswith("malware_reports/reduced/") and is_safe_thcrull_repo_path(f)]
            ben_files = [f for f in all_files if f.startswith("benign_reports/reduced/") and is_safe_thcrull_repo_path(f)]
            rng = random.Random(seed)
            rng.shuffle(mal_files)
            rng.shuffle(ben_files)
            half = max_thcrull // 2
            chosen = [(f, "malware") for f in mal_files[:half]] + [(f, "benign") for f in ben_files[:half]]

            for sub in ("malware", "benign"):
                (out_dir / "thcrull_reduced" / sub).mkdir(parents=True, exist_ok=True)

            def _dl_one(item: tuple[str, str]) -> bool:
                rpath, sub = item
                assert is_safe_thcrull_repo_path(rpath), f"SAFETY VIOLATION: refused {rpath}"
                try:
                    lp = Path(hf_hub_download("Thcrull/win-exe-malware-analysis", filename=rpath, repo_type="dataset"))
                    dst = out_dir / "thcrull_reduced" / sub / Path(rpath).name
                    dst.write_text(lp.read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
                    return True
                except Exception:  # noqa: BLE001
                    return False

            with ThreadPoolExecutor(max_workers=16) as pool:
                ok_count = sum(1 for ok in pool.map(_dl_one, chosen) if ok)
            manifest["datasets"]["Thcrull/win-exe-malware-analysis"] = {
                "reduced_json_reports": ok_count,
                "binaries_downloaded": 0,
                "status": "ok" if ok_count else "empty",
            }
            print(f"[fetch-real] Thcrull reduced JSON reports: {ok_count}/{len(chosen)} (0 binaries)")
        except Exception as exc:  # noqa: BLE001
            manifest["warnings"].append(f"Thcrull: {type(exc).__name__}: {exc}")
            print(f"[fetch-real] WARN Thcrull: {exc}")

    # 5. dessertlab/PSStrikes-commands: real PowerShell offensive scripts (pure text Parquet)
    try:
        ps_dict = load_dataset("dessertlab/PSStrikes-commands")
        ps_rows: list[dict[str, Any]] = []
        for sp_name, ds in ps_dict.items():
            for row in ds:
                d = dict(row)
                d["split"] = sp_name
                ps_rows.append(d)
        (out_dir / "psstrikes.jsonl").write_text(
            "\n".join(json.dumps(r, ensure_ascii=False, default=str) for r in ps_rows) + ("\n" if ps_rows else ""),
            encoding="utf-8",
        )
        manifest["datasets"]["dessertlab/PSStrikes-commands"] = {"rows_fetched": len(ps_rows), "status": "ok"}
        print(f"[fetch-real] dessertlab/PSStrikes-commands: {len(ps_rows)} PowerShell rows")
    except Exception as exc:  # noqa: BLE001
        manifest["warnings"].append(f"PSStrikes: {type(exc).__name__}: {exc}")
        print(f"[fetch-real] WARN PSStrikes: {exc}")

    corpus = load_real_corpus(out_dir)
    manifest["parsed_corpus"] = corpus.summary()
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest
