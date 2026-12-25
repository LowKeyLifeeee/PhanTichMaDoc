"""Step 1: Static-only, multi-format feature extractor with format validation and location tracking.

Supports:
- PE binaries (`.exe`, `.dll`) via `pefile` + section-aware string scanning (ASCII/UTF-8/UTF-16LE)
  + conditional `FLOSS` decoding when obfuscation or high entropy is detected.
- Scripts (`.ps1`, `.js`, `.vbs`) via read-only text & static deobfuscation parsing.
- Office documents with macros (`.doc`, `.docm`, `.xls`, `.xlsm`, `.pptm`, `.rtf`) via `oletools`.
- PDF documents (`.pdf`) via `pypdf` + raw PDF object/action/stream inspection.

Safety guarantee: every file is opened read-only as data and NEVER executed.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import pefile

from src.tools import malware_tools as mt

SUPPORTED_FORMATS = ("pe", "script", "office", "pdf")
SCRIPT_EXTENSIONS = {".ps1", ".js", ".vbs"}
OFFICE_EXTENSIONS = {".doc", ".docm", ".xls", ".xlsm", ".pptm", ".docx", ".xlsx", ".rtf"}
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx"}
OLE2_MAGIC = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
PACKER_SECTION_NAMES = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".mpress1"}

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]{4,}", re.I)
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?:0x)?(?:[0-9a-fA-F]{2}){12,}")
_CHARCODE_RE = re.compile(
    r"(?:String\.fromCharCode|ChrW?|\[char\])\s*\(([^)]{4,400})\)",
    re.I,
)
_SCRIPT_API_RE = re.compile(
    r"\b(Invoke-WebRequest|Invoke-Expression|IEX|DownloadString|DownloadFile|"
    r"Start-Process|FromBase64String|New-Object|Net\.WebClient|WScript\.Shell|"
    r"CreateObject|ADODB\.Stream|MSXML2\.XMLHTTP|URLDownloadToFile[AW]?|"
    r"WinHttpOpen|ShellExecute[AW]?|CreateProcess[AW]?|VirtualAlloc(?:Ex)?|"
    r"WriteProcessMemory|CreateRemoteThread|RegSetValueEx[AW]?|cmd\.exe|powershell(?:\.exe)?)\b",
    re.I,
)
_PDF_ACTION_RE = re.compile(
    rb"/(OpenAction|AA|JavaScript|JS|Launch|URI|SubmitForm|EmbeddedFile|RichMedia)\b"
)
_PDF_PAREN_STR_RE = re.compile(rb"\(([^()\\]{4,300})\)")
_RTF_CTRL_RE = re.compile(r"\\[a-zA-Z]+-?\d*\s?|[{}]")
_ASCII_UTF8_RUN_RE = re.compile(rb"(?:[\x20-\x7E]|[\xC2-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}){4,}")
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7E]\x00){4,}")
_WORD_RE = re.compile(r"[^\W\d_]{3,}")
_CJK_RE = re.compile(r"[\u3400-\u9fff]")


@dataclass
class FormatResult:
    ok: bool
    fmt: str | None
    reason: str = ""
    detail: str = ""


@dataclass
class LocatedString:
    text: str
    location: str
    source: str = "static"

    def to_dict(self) -> dict[str, str]:
        return {"text": self.text, "location": self.location, "source": self.source}


@dataclass
class StaticFeatures:
    path: str
    sha256: str
    format: str
    metadata: dict[str, Any] = field(default_factory=dict)
    sections: list[dict[str, Any]] = field(default_factory=list)
    imports_apis: list[str] = field(default_factory=list)
    strings: list[LocatedString] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    entropy: float = 0.0
    has_encoded_indicators: bool = False
    floss_ran: bool = False
    raw_outputs: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "format": self.format,
            "metadata": self.metadata,
            "sections": self.sections,
            "imports_apis": self.imports_apis,
            "strings": [s.to_dict() for s in self.strings],
            "urls": self.urls,
            "entropy": self.entropy,
            "has_encoded_indicators": self.has_encoded_indicators,
            "floss_ran": self.floss_ran,
            "warnings": self.warnings,
        }

    def to_tool_text(self, cap: int | None = None, excluded_texts: set[str] | None = None) -> str:
        """Render token-budgeted feature text for Step 3 (never raw bytes).

        File order when everything fits and for code; otherwise the most telling strings, see ``_prompt_order``.
        """
        cap = min(cap or mt.default_cap(), mt.HARD_CAP)
        excluded_cf = {e.casefold().strip() for e in (excluded_texts or set()) if e and e.strip()}
        header_parts = [f"format={self.format}", f"sha256={self.sha256[:16]}", f"entropy={self.entropy:.2f}"]
        if self.has_encoded_indicators:
            header_parts.append("encoded_indicators=true")
        if self.floss_ran:
            header_parts.append("floss=ran")
        header = "STATIC_FEATURES " + " ".join(header_parts)

        facts: list[str] = []
        if self.metadata:
            meta_items = [f"{k}={v}" for k, v in self.metadata.items() if v not in ("", None, [], {})][:8]
            if meta_items:
                facts.append("metadata: " + "; ".join(meta_items))
        if self.sections:
            sec_str = ", ".join(
                f"{s.get('name', '?')}({s.get('entropy', 0.0):.2f})" for s in self.sections[:8]
            )
            facts.append(f"sections: {sec_str}")
        kept_urls = [u for u in self.urls if u.casefold().strip() not in excluded_cf]
        lists: list[str] = []
        if self.imports_apis:
            lists.append("apis/actions: " + ", ".join(self.imports_apis[:25]))
        if kept_urls:
            lists.append("urls: " + ", ".join(kept_urls[:10]))

        shown: list[LocatedString] = []
        lines: list[str] = []
        seen: set[str] = set()
        for item in self.strings:
            cleaned = item.text.strip()
            if not cleaned:
                continue
            cf = cleaned.casefold()
            if cf in seen:
                continue
            if any(ex in cf or cf in ex for ex in excluded_cf if len(ex) >= 8):
                continue
            seen.add(cf)
            shown.append(item)
            lines.append(f"[{item.location}] {mt.display_string(cleaned, limit=140)}")

        text, omitted = mt.cap_ranked(facts + lists + lines, cap, header)
        is_code = self.format == "script" or any(item.source == "vba" for item in shown)
        if not omitted or is_code:  # code reads top-down, so its order means something
            return text

        # Too long: metadata, APIs and URLs share about half, so they can never crowd out the strings
        facts = [mt.truncate_to_tokens(fact, cap // 5) for fact in facts]
        room = max(cap // 2 - mt.count_tokens("\n".join([header, *facts])), cap // 10)
        urls = _join_within("urls: ", kept_urls, room // 2)
        dangerous_first = sorted(self.imports_apis, key=lambda api: mt.api_category(api) is None)
        apis = _join_within("apis/actions: ", dangerous_first[:25], room - mt.count_tokens(urls))
        facts += [part for part in (apis, urls) if part]

        left = cap - mt.count_tokens("\n".join([header, *facts])) - 12  # 12: the "items omitted" line
        chosen: list[int] = []
        for i in _prompt_order(shown):
            cost = mt.count_tokens(lines[i]) + 1
            if cost <= left:
                chosen.append(i)
                left -= cost
            if left < 10:
                break
        while True:
            body = [lines[i] for i in sorted(chosen)]
            text = "\n".join([header, *facts, *body, f"[... {len(lines) - len(chosen)} items omitted]"])
            if not chosen or mt.count_tokens(text) <= cap:
                return text
            chosen.pop()


def _join_within(label: str, items: list[str], room: int) -> str:
    """``label`` and the whole items that fit in ``room`` tokens; empty when none does."""
    kept: list[str] = []
    for item in items:
        if mt.count_tokens(label + ", ".join([*kept, item])) <= room:
            kept.append(item)
    return label + ", ".join(kept) if kept else ""


_KIND_ORDER = {"text": 0, "ioc": 1, "encoded": 2, "other": 3}


def _kind_and_score(s: str) -> tuple[str, float]:
    """What kind of string an analyst would call ``s``, and how much it says within that kind."""
    words = len(_WORD_RE.findall(s)) + len(_CJK_RE.findall(s)) // 2  # Chinese puts no spaces between words
    readable = sum(c.isalnum() or c in " ._-,:;!?'\"" for c in s) / len(s)
    quality = readable * min(words, 12) + min(len(s), 80) / 80
    category, weight = mt.ioc_category(s)
    if category == "noise":
        return "other", 0.0
    if category != "other":
        return "ioc", weight + quality / 20
    if words >= 3:
        return "text", quality
    if _B64_CANDIDATE_RE.search(s) or _HEX_CANDIDATE_RE.search(s):
        return "encoded", float(len(s))
    return "other", quality


def _prompt_order(strings: list[LocatedString]) -> list[int]:
    """Indices of ``strings``, most telling first: the best of each place and kind, then the second best...

    Taking turns keeps one crowded section from hiding the others. Never add AI-evasion rules here: the
    --no-step2 runs go through this too and must show what a model sees without them.
    """
    ranked = []
    for i, item in enumerate(strings):
        text = item.text.strip()
        kind, score = _kind_and_score(text)
        ranked.append((-score, text, kind, re.split(r"\+0x|:", item.location)[0], i))
    ranked.sort()  # equal scores fall back to the text, as FLOSS lists injection-like strings first
    taken: Counter[tuple[str, str]] = Counter()
    order = []
    for _score, _text, kind, place, i in ranked:
        order.append((kind == "other", taken[place, kind], _KIND_ORDER[kind], len(order), i))
        taken[place, kind] += 1
    return [key[-1] for key in sorted(order)]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    ok = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return (ok / len(text)) >= 0.85


# --------------------------------------------------------------------------- #
# Format validation (Flowchart: "Định dạng hợp lệ?" -> "Ghi lỗi, bỏ qua")
# --------------------------------------------------------------------------- #

def validate_format(path: str | Path) -> FormatResult:
    """Validate that ``path`` exists, is non-empty, and matches a supported static format."""
    p = Path(path)
    if not p.is_file():
        return FormatResult(False, None, "file_not_found", f"path does not exist or is not a file: {p}")
    try:
        data = p.read_bytes()
    except OSError as exc:
        return FormatResult(False, None, "unreadable", str(exc))
    if not data:
        return FormatResult(False, None, "empty_file", "file is 0 bytes")

    ext = p.suffix.lower()
    head = data[:1024]

    # 1. PE check
    if data[:2] == b"MZ" or ext in PE_EXTENSIONS:
        if data[:2] != b"MZ":
            return FormatResult(False, None, "corrupt_pe", "PE extension without MZ header")
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.close()
            return FormatResult(True, "pe", detail="pe32_or_pe64")
        except pefile.PEFormatError as exc:
            return FormatResult(False, None, "corrupt_pe", str(exc))

    # 2. PDF check
    pdf_pos = head.find(b"%PDF-")
    if pdf_pos != -1 or ext == ".pdf":
        if pdf_pos == -1:
            return FormatResult(False, None, "corrupt_pdf", "missing %PDF- signature")
        if b"obj" not in data and b"%%EOF" not in data and b"/Root" not in data:
            return FormatResult(False, None, "corrupt_pdf", "truncated PDF without objects or EOF")
        return FormatResult(True, "pdf", detail="pdf")

    # 3. Office check (OLE2, OOXML ZIP, RTF)
    if data.startswith(OLE2_MAGIC):
        return FormatResult(True, "office", detail="ole2")
    if data.startswith(b"{\\rtf"):
        return FormatResult(True, "office", detail="rtf")
    if data.startswith(b"PK\x03\x04") and ext in OFFICE_EXTENSIONS:
        try:
            with zipfile.ZipFile(p, "r") as zf:
                names = set(zf.namelist())
                if "[Content_Types].xml" in names or any("vbaProject" in n for n in names):
                    return FormatResult(True, "office", detail="ooxml")
        except zipfile.BadZipFile as exc:
            return FormatResult(False, None, "corrupt_office", str(exc))
        return FormatResult(False, None, "corrupt_office", "ZIP archive missing Office content markers")
    if ext in OFFICE_EXTENSIONS:
        return FormatResult(False, None, "corrupt_office", f"Office extension {ext} has invalid magic bytes")

    # 4. Script check (.ps1, .js, .vbs)
    if ext in SCRIPT_EXTENSIONS:
        decoded: str | None = None
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                decoded = data.decode("utf-16")
            except UnicodeDecodeError:
                decoded = None
        else:
            if b"\x00" in data[:4096]:
                return FormatResult(False, None, "corrupt_script", "binary NUL bytes inside script file")
            for enc in ("utf-8-sig", "utf-8", "latin-1"):
                try:
                    decoded = data.decode(enc)
                    break
                except UnicodeDecodeError:
                    continue
        if decoded is None or not _is_mostly_printable(decoded):
            return FormatResult(False, None, "corrupt_script", "script text is not printable")
        return FormatResult(True, "script", detail=ext.lstrip("."))

    return FormatResult(False, None, "unsupported_format", f"unsupported format for {p.name}")


# --------------------------------------------------------------------------- #
# PE located string extraction & conditional FLOSS trigger
# --------------------------------------------------------------------------- #

def _scan_region_strings(region: bytes, prefix: str, min_len: int = 4) -> list[LocatedString]:
    out: list[LocatedString] = []
    seen_spans: set[tuple[str, int]] = set()
    for m in _ASCII_UTF8_RUN_RE.finditer(region):
        raw = m.group(0)
        try:
            s = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if len(s) >= min_len:
            out.append(LocatedString(text=s, location=f"{prefix}+0x{m.start():X}", source="static"))
            seen_spans.add((s, m.start()))
    for m in _UTF16LE_RUN_RE.finditer(region):
        try:
            s = m.group(0).decode("utf-16-le").strip()
        except UnicodeDecodeError:
            continue
        if len(s) >= min_len and (s, m.start()) not in seen_spans:
            out.append(LocatedString(text=s, location=f"{prefix}+0x{m.start():X}", source="static"))
    return out


def extract_pe_located_strings(data: bytes, pe: pefile.PE, min_len: int = 4) -> list[LocatedString]:
    """Scan PE header, each section, and overlay so every string carries `<section>+0x<offset>`."""
    results: list[LocatedString] = []
    max_end = 0
    first_sec = len(data)
    for sec in pe.sections:
        name = sec.Name.decode("ascii", errors="replace").rstrip("\x00") or ".sec"
        start = int(sec.PointerToRawData)
        size = int(sec.SizeOfRawData)
        if size <= 0 or start >= len(data):
            continue
        end = min(start + size, len(data))
        first_sec = min(first_sec, start)
        max_end = max(max_end, end)
        results.extend(_scan_region_strings(data[start:end], name, min_len=min_len))

    if 0 < first_sec < len(data):
        header_hits = _scan_region_strings(data[:first_sec], "header", min_len=6)
        results.extend(h for h in header_hits if not h.text.startswith("This program cannot be run"))

    if max_end < len(data):
        results.extend(_scan_region_strings(data[max_end:], "overlay", min_len=min_len))
    return results


def _has_encoded_strings(strings: list[LocatedString]) -> bool:
    for item in strings:
        s = item.text
        if _B64_CANDIDATE_RE.search(s) or _HEX_CANDIDATE_RE.search(s):
            return True
        if re.search(r"(?:-enc(?:odedcommand)?\b|FromBase64String|String\.fromCharCode|\bChrW?\()", s, re.I):
            return True
    return False


def needs_floss_decoding(features: StaticFeatures) -> bool:
    """Decide whether a PE binary needs FLOSS decoding (high entropy, packer, or encoded patterns)."""
    if features.format != "pe":
        return False
    if any(float(s.get("entropy", 0.0)) >= 6.8 for s in features.sections):
        return True
    if any(str(s.get("name", "")).lower() in PACKER_SECTION_NAMES for s in features.sections):
        return True
    if _has_encoded_strings(features.strings):
        return True
    if len(features.strings) < 10 and features.entropy >= 5.8:
        return True
    return False


def _extract_pe(path: Path, data: bytes, sha: str, run_floss: bool | None, floss_fn: Callable | None) -> StaticFeatures:
    pe_res = mt.pe_info(path)
    pe = pefile.PE(data=data, fast_load=False)
    try:
        located = extract_pe_located_strings(data, pe)
        sections = [
            {
                "name": sec.Name.decode("ascii", errors="replace").rstrip("\x00"),
                "entropy": round(float(sec.get_entropy()), 3),
                "raw_size": int(sec.SizeOfRawData),
                "virtual_size": int(sec.Misc_VirtualSize),
            }
            for sec in pe.sections
        ]
        imports: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        imports.append(imp.name.decode("ascii", errors="replace"))
    finally:
        pe.close()

    max_ent = max((s["entropy"] for s in sections), default=shannon_entropy(data))
    urls = sorted({m.group(0) for item in located for m in _URL_RE.finditer(item.text)})
    metadata: dict[str, Any] = {
        "file_name": path.name,
        "size_bytes": len(data),
        "compile_time": pe_res.data.get("compile_time", ""),
        "machine": pe_res.data.get("machine", ""),
        "imphash": pe_res.data.get("imphash", ""),
    }
    feat = StaticFeatures(
        path=str(path),
        sha256=sha,
        format="pe",
        metadata=metadata,
        sections=sections,
        imports_apis=sorted(dict.fromkeys(imports)),
        strings=located,
        urls=urls,
        entropy=max_ent,
        raw_outputs={"pe_info": pe_res.raw or pe_res.text},
    )
    feat.has_encoded_indicators = needs_floss_decoding(feat)

    should_floss = feat.has_encoded_indicators if run_floss is None else bool(run_floss)
    if should_floss:
        fn = floss_fn or mt.floss_strings
        floss_res = fn(path)
        feat.floss_ran = True
        feat.raw_outputs["floss"] = floss_res.raw or floss_res.text
        if floss_res.ok:
            existing = {s.text for s in feat.strings}
            for entry in floss_res.data.get("strings", []):
                stext = entry.get("string", "") if isinstance(entry, dict) else str(entry)
                stype = entry.get("type", "decoded") if isinstance(entry, dict) else "decoded"
                if stext and stext not in existing:
                    feat.strings.append(LocatedString(text=stext, location=f"floss:{stype}", source=stype))
                    existing.add(stext)
            feat.urls = sorted({*feat.urls, *(m.group(0) for s in feat.strings for m in _URL_RE.finditer(s.text))})
        else:
            feat.warnings.append(f"floss failed: {floss_res.error}")
    return feat


# --------------------------------------------------------------------------- #
# Script extraction & static deobfuscation
# --------------------------------------------------------------------------- #

def deobfuscate_script_payloads(text: str, location_prefix: str = "decoded") -> list[LocatedString]:
    """Decode Base64 (UTF-8 & UTF-16LE) and char-code obfuscated payloads in scripts/macros/PDF JS."""
    out: list[LocatedString] = []
    seen: set[str] = set()

    for line_no, line in enumerate(text.splitlines(), 1):
        for m in _B64_CANDIDATE_RE.finditer(line):
            chunk = m.group(0)
            padded = chunk + "=" * (-len(chunk) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            for enc in ("utf-16-le", "utf-8"):
                try:
                    dec = raw.decode(enc).strip("\x00\r\n ")
                except UnicodeDecodeError:
                    continue
                if len(dec) >= 6 and _is_mostly_printable(dec) and dec not in seen:
                    seen.add(dec)
                    out.append(LocatedString(text=dec, location=f"{location_prefix}:L{line_no}", source="decoded"))
                    break

        for m in _CHARCODE_RE.finditer(line):
            nums = [int(n) for n in re.findall(r"\b\d{2,3}\b", m.group(1))]
            if len(nums) >= 4 and all(9 <= n <= 126 for n in nums):
                dec = "".join(chr(n) for n in nums).strip()
                if dec and dec not in seen:
                    seen.add(dec)
                    out.append(LocatedString(text=dec, location=f"{location_prefix}:L{line_no}", source="decoded"))
    return out


def _extract_script(path: Path, data: bytes, sha: str, detail: str) -> StaticFeatures:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")

    located: list[LocatedString] = []
    apis: list[str] = []
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped:
            continue
        is_comment = (
            (detail == "ps1" and stripped.startswith("#"))
            or (detail == "js" and stripped.startswith(("//", "/*", "*")))
            or (detail == "vbs" and (stripped.startswith("'") or stripped.lower().startswith("rem ")))
        )
        loc = f"comment:L{idx}" if is_comment else f"line:{idx}"
        src = "comment" if is_comment else "static"
        located.append(LocatedString(text=stripped, location=loc, source=src))
        for m in _SCRIPT_API_RE.finditer(stripped):
            apis.append(m.group(1))

    has_enc = _has_encoded_strings(located)
    decoded = deobfuscate_script_payloads(text, location_prefix="script_decoded")
    if decoded:
        has_enc = True
        located.extend(decoded)

    urls = sorted({m.group(0) for item in located for m in _URL_RE.finditer(item.text)})
    return StaticFeatures(
        path=str(path),
        sha256=sha,
        format="script",
        metadata={"file_name": path.name, "script_type": detail, "size_bytes": len(data), "lines": len(text.splitlines())},
        sections=[{"name": f"script:{detail}", "entropy": shannon_entropy(data), "raw_size": len(data)}],
        imports_apis=sorted(dict.fromkeys(apis)),
        strings=located,
        urls=urls,
        entropy=shannon_entropy(data),
        has_encoded_indicators=has_enc,
        raw_outputs={"script": text},
    )


# --------------------------------------------------------------------------- #
# Office static extraction via oletools (with RTF text extraction)
# --------------------------------------------------------------------------- #

def _extract_office(path: Path, data: bytes, sha: str, detail: str) -> StaticFeatures:
    located: list[LocatedString] = []
    apis: list[str] = []
    metadata: dict[str, Any] = {"file_name": path.name, "office_type": detail, "size_bytes": len(data)}
    raw_chunks: list[str] = []
    warnings: list[str] = []

    # 1. Try oletools VBA_Parser for OLE2/OOXML/RTF
    try:
        from oletools.olevba import VBA_Parser

        vp = VBA_Parser(filename=str(path), data=data)
        try:
            metadata["has_macros"] = bool(vp.detect_vba_macros())
            if vp.detect_vba_macros():
                for (_fname, _stream, vba_name, vba_code) in vp.extract_macros():
                    if not vba_code:
                        continue
                    raw_chunks.append(f"--- VBA:{vba_name} ---\n{vba_code}")
                    for ln, line in enumerate(vba_code.splitlines(), 1):
                        s = line.strip()
                        if s:
                            located.append(LocatedString(text=s, location=f"VBA:{vba_name}:L{ln}", source="vba"))
                            for m in _SCRIPT_API_RE.finditer(s):
                                apis.append(m.group(1))
                for kw_type, keyword, _desc in vp.analyze_macros():
                    apis.append(f"{kw_type}:{keyword}")
        finally:
            vp.close()
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"olevba notice: {type(exc).__name__}: {exc}")

    # 2. RTF / fallback static text & OOXML XML metadata extraction
    if detail == "rtf":
        rtf_text = data.decode("latin-1", errors="replace")
        plain = re.sub(r"\s+", " ", _RTF_CTRL_RE.sub(" ", rtf_text)).strip()
        raw_chunks.append(plain)
        for idx, segment in enumerate(re.split(r"[\r\n]+|(?<=\.)\s+", plain), 1):
            seg = segment.strip()
            if len(seg) >= 4:
                located.append(LocatedString(text=seg, location=f"RTF:seg{idx}", source="static"))
                for m in _SCRIPT_API_RE.finditer(seg):
                    apis.append(m.group(1))
    elif detail == "ooxml":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for member in zf.namelist():
                    if member.endswith(".xml") or "vbaProject" in member:
                        content = zf.read(member)
                        for item in _scan_region_strings(content, f"Office:{member}", min_len=5):
                            located.append(item)
        except zipfile.BadZipFile as exc:
            warnings.append(f"ooxml zip error: {exc}")
    elif not located:
        located.extend(_scan_region_strings(data, "Office:OLE2", min_len=5))

    combined_text = "\n".join(s.text for s in located)
    decoded = deobfuscate_script_payloads(combined_text, location_prefix="office_decoded")
    located.extend(decoded)
    has_enc = _has_encoded_strings(located) or bool(decoded)
    urls = sorted({m.group(0) for s in located for m in _URL_RE.finditer(s.text)})

    return StaticFeatures(
        path=str(path),
        sha256=sha,
        format="office",
        metadata=metadata,
        sections=[{"name": f"office:{detail}", "entropy": shannon_entropy(data), "raw_size": len(data)}],
        imports_apis=sorted(dict.fromkeys(apis)),
        strings=located,
        urls=urls,
        entropy=shannon_entropy(data),
        has_encoded_indicators=has_enc,
        raw_outputs={"office": "\n".join(raw_chunks) or combined_text},
        warnings=warnings,
    )


# --------------------------------------------------------------------------- #
# PDF static extraction via pypdf + raw object/action inspection
# --------------------------------------------------------------------------- #

def _extract_pdf(path: Path, data: bytes, sha: str) -> StaticFeatures:
    located: list[LocatedString] = []
    actions: list[str] = []
    metadata: dict[str, Any] = {"file_name": path.name, "size_bytes": len(data)}
    warnings: list[str] = []

    # 1. Raw PDF action/trigger keyword scan
    for m in _PDF_ACTION_RE.finditer(data):
        actions.append("/" + m.group(1).decode("ascii"))
    actions = sorted(dict.fromkeys(actions))

    # 2. pypdf structured metadata + page text extraction
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(path), strict=False)
        metadata["pages"] = len(reader.pages)
        if reader.metadata:
            for k, v in reader.metadata.items():
                if v:
                    vs = str(v).strip()
                    metadata[str(k)] = vs
                    located.append(LocatedString(text=vs, location=f"PDF:{k}", source="pdf_meta"))
        for idx, page in enumerate(reader.pages[:10], 1):
            try:
                ptxt = (page.extract_text() or "").strip()
            except Exception:  # noqa: BLE001
                ptxt = ""
            for line in ptxt.splitlines():
                s = line.strip()
                if len(s) >= 4:
                    located.append(LocatedString(text=s, location=f"PDF:page{idx}", source="pdf_stream"))
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"pypdf notice: {type(exc).__name__}: {exc}")

    # 3. Parenthesized PDF strings (captures /JS, /URI, /OpenAction, /Subject even in minimal PDFs)
    existing = {s.text for s in located}
    for m in _PDF_PAREN_STR_RE.finditer(data):
        s = m.group(1).decode("latin-1", errors="replace").strip()
        if len(s) < 4 or s in existing:
            continue
        ctx = data[max(0, m.start() - 40):m.start()]
        key_match = re.findall(rb"/([A-Za-z0-9]+)", ctx)
        loc_key = "/" + key_match[-1].decode("ascii") if key_match else "stream"
        located.append(LocatedString(text=s, location=f"PDF:{loc_key}", source="pdf_stream"))
        existing.add(s)

    combined = "\n".join(s.text for s in located)
    decoded = deobfuscate_script_payloads(combined, location_prefix="PDF:decoded")
    located.extend(decoded)
    urls = sorted({m.group(0) for s in located for m in _URL_RE.finditer(s.text)})

    return StaticFeatures(
        path=str(path),
        sha256=sha,
        format="pdf",
        metadata=metadata,
        sections=[{"name": "pdf", "entropy": shannon_entropy(data), "raw_size": len(data)}],
        imports_apis=actions,
        strings=located,
        urls=urls,
        entropy=shannon_entropy(data),
        has_encoded_indicators=_has_encoded_strings(located) or bool(decoded) or ("/JavaScript" in actions or "/JS" in actions),
        raw_outputs={"pdf": combined},
        warnings=warnings,
    )


# --------------------------------------------------------------------------- #
# Unified entry point
# --------------------------------------------------------------------------- #

def extract_static(
    path: str | Path,
    *,
    run_floss: bool | None = None,
    floss_fn: Callable[[Path], mt.ToolResult] | None = None,
) -> tuple[StaticFeatures | None, FormatResult]:
    """Validate format and extract static features; invalid files return ``(None, FormatResult)``."""
    res = validate_format(path)
    if not res.ok or res.fmt is None:
        return None, res

    p = Path(path)
    data = p.read_bytes()
    sha = mt.file_sha256(p)

    if res.fmt == "pe":
        return _extract_pe(p, data, sha, run_floss=run_floss, floss_fn=floss_fn), res
    if res.fmt == "script":
        return _extract_script(p, data, sha, res.detail), res
    if res.fmt == "office":
        return _extract_office(p, data, sha, res.detail), res
    if res.fmt == "pdf":
        return _extract_pdf(p, data, sha), res
    return None, FormatResult(False, None, "unsupported_format", str(res.fmt))
