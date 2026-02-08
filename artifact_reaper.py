#!/usr/bin/env python3
"""
ArtifactReaper - Threat Intel Pipeline
=======================================================

A threat triage tool for static analysis of Windows PE binaries.
for quick capability assessment without sandbox execution.

Features:
    - Import table risk scoring with MITRE ATT&CK mapping
    - Dangerous API combination detection (injection chains, ransomware combos)
    - Structural anomaly detection (timestomping, W^X, packer signatures)
    - Shellcode pattern recognition
    - Suspicious string extraction (IPs, URLs, crypto wallets, LOLBins)
    - ImpHash and SSDeep clustering for variant family detection
    - Auto-generated YARA rules for flagged samples
    - JSON, HTML report export for SIEM ingestion and sharing
    - Multi-threaded directory scanning

Copyright (c) 2026 — MIT License
Repository: https://github.com/msdbg/ArtifactReaper
"""

__version__ = "1.0"
__author__ = "msdbg"
__license__ = "MIT"

import sys
import os
import re
import math
import hashlib
import json
import time
import signal
import argparse
import logging
import datetime
import textwrap
import threading
from pathlib import Path
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, Dict, List, Any, Set



try:
    import pefile
except ImportError:
    print(
        "[FATAL] pefile is required.\n"
        "Install: pip install pefile\n"
        "Or:      pip install -r requirements.txt"
    )
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import (
        Progress, SpinnerColumn, BarColumn, TextColumn, TimeRemainingColumn
    )
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

try:
    import ssdeep as _ssdeep
    HAS_SSDEEP = True
except ImportError:
    HAS_SSDEEP = False

try:
    import yara as _yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False

try:
    import yaml as _yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from jinja2 import Template as JinjaTemplate, select_autoescape
    HAS_JINJA2 = True
except ImportError:
    HAS_JINJA2 = False

logger = logging.getLogger("ArtifactReaper")



_shutdown_event = threading.Event()


def _signal_handler(signum, frame):
    """Handle CTRL+C gracefully."""
    logger.info("Shutdown requested — finishing current files...")
    _shutdown_event.set()


signal.signal(signal.SIGINT, _signal_handler)
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, _signal_handler)


DEFAULT_CONFIG: Dict[str, Any] = {

    "risk_apis": {
        # Process Injection / Hollowing
        "VirtualAllocEx":               {"weight": 8,  "technique": "T1055",     "category": "injection"},
        "WriteProcessMemory":           {"weight": 8,  "technique": "T1055.001", "category": "injection"},
        "CreateRemoteThread":           {"weight": 9,  "technique": "T1055.001", "category": "injection"},
        "NtCreateThreadEx":             {"weight": 9,  "technique": "T1055",     "category": "injection"},
        "RtlCreateUserThread":          {"weight": 9,  "technique": "T1055",     "category": "injection"},
        "SetThreadContext":             {"weight": 8,  "technique": "T1055.012", "category": "injection"},
        "NtUnmapViewOfSection":         {"weight": 8,  "technique": "T1055.012", "category": "injection"},
        "QueueUserAPC":                 {"weight": 7,  "technique": "T1055.004", "category": "injection"},
        "NtQueueApcThread":             {"weight": 7,  "technique": "T1055.004", "category": "injection"},
        "VirtualProtectEx":             {"weight": 6,  "technique": "T1055",     "category": "injection"},
        "LdrLoadDll":                   {"weight": 6,  "technique": "T1055.001", "category": "injection"},

        # Network (download/beacon only)
        "URLDownloadToFile":            {"weight": 7,  "technique": "T1105",     "category": "network"},
        "URLDownloadToCacheFile":       {"weight": 6,  "technique": "T1105",     "category": "network"},
        "HttpSendRequest":              {"weight": 3,  "technique": "T1071.001", "category": "network"},
        "WinHttpSendRequest":           {"weight": 3,  "technique": "T1071",     "category": "network"},
        "DnsQuery":                     {"weight": 3,  "technique": "T1071.004", "category": "network"},

        # Keylogging / Input Capture
        "SetWindowsHookEx":             {"weight": 6,  "technique": "T1056.001", "category": "collection"},
        "GetAsyncKeyState":             {"weight": 5,  "technique": "T1056.001", "category": "collection"},
        "GetKeyboardState":             {"weight": 4,  "technique": "T1056.001", "category": "collection"},

        # Anti-Debug / Anti-Analysis
        "IsDebuggerPresent":            {"weight": 3,  "technique": "T1622",     "category": "evasion"},
        "CheckRemoteDebuggerPresent":   {"weight": 5,  "technique": "T1622",     "category": "evasion"},
        "NtQueryInformationProcess":    {"weight": 4,  "technique": "T1622",     "category": "evasion"},
        "NtDelayExecution":             {"weight": 3,  "technique": "T1497.003", "category": "evasion"},

        # VM Detection
        "GetSystemFirmwareTable":       {"weight": 4,  "technique": "T1497.001", "category": "evasion"},
        "EnumSystemFirmwareTables":     {"weight": 4,  "technique": "T1497.001", "category": "evasion"},

        # Privilege Escalation
        "AdjustTokenPrivileges":        {"weight": 4,  "technique": "T1134.001", "category": "privilege_escalation"},
        "ImpersonateLoggedOnUser":      {"weight": 6,  "technique": "T1134.001", "category": "privilege_escalation"},
        "CreateProcessAsUser":          {"weight": 5,  "technique": "T1134.002", "category": "privilege_escalation"},
        "CreateProcessWithToken":       {"weight": 5,  "technique": "T1134.002", "category": "privilege_escalation"},

        # Credential Access
        "CredEnumerate":                {"weight": 6,  "technique": "T1555",     "category": "credential_access"},
        "CryptUnprotectData":           {"weight": 5,  "technique": "T1555",     "category": "credential_access"},
        "LsaEnumerateLogonSessions":    {"weight": 7,  "technique": "T1003",     "category": "credential_access"},

        # Cryptography
        "CryptEncrypt":                 {"weight": 2,  "technique": "T1486",     "category": "crypto"},
        "BCryptEncrypt":                {"weight": 2,  "technique": "T1486",     "category": "crypto"},

        # Service Manipulation
        "CreateService":                {"weight": 4,  "technique": "T1543.003", "category": "persistence"},
        "ChangeServiceConfig":          {"weight": 4,  "technique": "T1543.003", "category": "persistence"},

        # Screen Capture
        "BitBlt":                       {"weight": 3,  "technique": "T1113",     "category": "collection"},

        # Registry Persistence
        "RegSetValueEx":                {"weight": 2,  "technique": "T1112",     "category": "persistence"},
    },

    #APIs
    "capability_only_apis": {
        "VirtualAlloc":             {"technique": "T1055",     "category": "memory"},
        "CreateThread":             {"technique": "T1106",     "category": "execution"},
        "LoadLibrary":              {"technique": "T1055.001", "category": "execution"},
        "LoadLibraryA":             {"technique": "T1055.001", "category": "execution"},
        "LoadLibraryW":             {"technique": "T1055.001", "category": "execution"},
        "LoadLibraryEx":            {"technique": "T1055.001", "category": "execution"},
        "GetProcAddress":           {"technique": "T1106",     "category": "execution"},
        "WriteFile":                {"technique": "T1027",     "category": "file_io"},
        "CreateFile":               {"technique": "T1106",     "category": "file_io"},
        "DeleteFile":               {"technique": "T1070.004", "category": "file_io"},
        "MoveFileEx":               {"technique": "T1070.004", "category": "file_io"},
        "CreateProcess":            {"technique": "T1106",     "category": "execution"},
        "ShellExecute":             {"technique": "T1106",     "category": "execution"},
        "WinExec":                  {"technique": "T1106",     "category": "execution"},
        "Sleep":                    {"technique": "T1497.003", "category": "timing"},
        "GetTickCount":             {"technique": "T1497.003", "category": "timing"},
        "QueryPerformanceCounter":  {"technique": "T1497.003", "category": "timing"},
        "MapViewOfFile":            {"technique": "T1055",     "category": "memory"},
        "InternetOpen":             {"technique": "T1071",     "category": "network"},
        "InternetOpenUrl":          {"technique": "T1071",     "category": "network"},
        "InternetConnect":          {"technique": "T1071",     "category": "network"},
        "HttpOpenRequest":          {"technique": "T1071.001", "category": "network"},
        "InternetReadFile":         {"technique": "T1071",     "category": "network"},
        "WinHttpOpen":              {"technique": "T1071",     "category": "network"},
        "WinHttpConnect":           {"technique": "T1071",     "category": "network"},
        "WSAStartup":               {"technique": "T1095",     "category": "network"},
        "socket":                   {"technique": "T1095",     "category": "network"},
        "connect":                  {"technique": "T1095",     "category": "network"},
        "send":                     {"technique": "T1095",     "category": "network"},
        "recv":                     {"technique": "T1095",     "category": "network"},
        "GetKeyState":              {"technique": "T1056.001", "category": "collection"},
        "GetClipboardData":         {"technique": "T1115",     "category": "collection"},
        "OpenClipboard":            {"technique": "T1115",     "category": "collection"},
        "OutputDebugString":        {"technique": "T1622",     "category": "evasion"},
        "OpenProcessToken":         {"technique": "T1134",     "category": "privilege_escalation"},
        "LookupPrivilegeValue":     {"technique": "T1134",     "category": "privilege_escalation"},
        "RegCreateKeyEx":           {"technique": "T1112",     "category": "persistence"},
        "RegDeleteValue":           {"technique": "T1112",     "category": "defense_evasion"},
        "CryptDecrypt":             {"technique": "T1140",     "category": "crypto"},
        "CryptAcquireContext":      {"technique": "T1486",     "category": "crypto"},
        "CryptGenKey":              {"technique": "T1486",     "category": "crypto"},
        "CryptImportKey":           {"technique": "T1486",     "category": "crypto"},
        "StartService":             {"technique": "T1543.003", "category": "persistence"},
        "GetDC":                    {"technique": "T1113",     "category": "collection"},
        "CreateCompatibleDC":       {"technique": "T1113",     "category": "collection"},
        "CoCreateInstance":         {"technique": "T1047",     "category": "execution"},
        "CoInitializeEx":           {"technique": "T1047",     "category": "execution"},
    },

    "packer_signatures": {
        "UPX":       b"UPX!",
        "ASPack":    b"\x60\xE8\x03\x00",
        "PECompact": b"\xB8\x00\x00\x00\x00\x50\x64",
        "Themida":   b"\xB8\x00\x00\x00\x00\x60\x0B\xC0",
    },

    "string_patterns": {
        "ipv4":                 r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\b',
        "url":                  r'https?://[^\s<>"{}|\\^`\[\]]{8,200}',
        "domain":               r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|info|biz|xyz|top|club|online|site|ru|cn|tk|ml|ga|cf|gq|pw|cc|io|me|co)\b',
        "email":                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
        "registry_run":         r'(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\Software\\Microsoft\\Windows\\CurrentVersion\\(?:Run|RunOnce)',
        "file_path_suspicious": r'(?i)(?:C:\\(?:Windows\\Temp|Users\\[^\\]+\\AppData\\(?:Local\\Temp|Roaming))\\[^\\]{3,}\.(?:exe|dll|bat|ps1|vbs|js))',
        "btc_wallet":           r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b',
        "eth_wallet":           r'\b0x[0-9a-fA-F]{40}\b',
        "xmr_wallet":           r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b',
        "powershell_cmd":       r'(?i)powershell(?:\.exe)?\s+-(?:enc|nop|ep\s+bypass|exec\s+bypass|w\s+hidden)',
        "cmd_exec":             r'(?i)cmd(?:\.exe)?\s+/[cCkK]\s+',
        "certutil_decode":      r'(?i)certutil(?:\.exe)?\s+-(?:decode|urlcache|encode)',
        "bitsadmin_transfer":   r'(?i)bitsadmin(?:\.exe)?\s+/(?:transfer|create)',
        "mshta_exec":           r'(?i)mshta(?:\.exe)?\s+(?:http|javascript|vbscript)',
        "mutex":                r'(?:Global\\|Local\\)[A-Za-z0-9_\-{}\(\)]{5,}',
    },

    # IPs to ignore
    "whitelisted_ips": [
        "0.0.0.0", "127.0.0.1", "255.255.255.255",
        "192.168.", "10.0.", "10.1.", "172.16.", "172.17.",
        "1.0.0.", "0.0.0.",
    ],

    # Domains to ignore
    "whitelisted_domains": [
        "microsoft.com", "windows.com", "windowsupdate.com",
        "digicert.com", "verisign.com", "symantec.com",
        "globalsign.com", "w3.org", "xmlsoap.org",
        "schemas.microsoft.com", "apache.org", "google.com",
        "mozilla.org", "openssl.org",
    ],

    "entropy_threshold_section":  7.0,
    "entropy_threshold_string":   5.0,
    "entropy_threshold_resource": 7.2,

    "score_suspicious": 15,
    "score_malicious":  35,

    "scan_extensions": [
        ".exe", ".dll", ".sys", ".scr", ".ocx",
        ".drv", ".cpl", ".efi",
    ],

    "max_file_size": 100 * 1024 * 1024,  
    "max_string_results_per_pattern": 20,
    "max_high_entropy_strings": 20,
    "max_warnings": 30,
}



_COMPILED_PATTERNS: Dict[str, re.Pattern] = {}


def _get_compiled_patterns(config: dict) -> Dict[str, re.Pattern]:
    """Compile and cache string patterns. Thread-safe via GIL."""
    global _COMPILED_PATTERNS
    if not _COMPILED_PATTERNS:
        for name, pattern in config.get("string_patterns", {}).items():
            try:
                _COMPILED_PATTERNS[name] = re.compile(pattern)
            except re.error as e:
                logger.warning(f"Invalid regex for '{name}': {e}")
    return _COMPILED_PATTERNS



def compute_hashes(file_path: str) -> Dict[str, Optional[str]]:
    """Compute MD5, SHA1, SHA256, and optionally SSDeep fuzzy hash."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
    except (PermissionError, OSError) as e:
        logger.warning(f"Hash computation failed for {file_path}: {e}")
        return {"md5": None, "sha1": None, "sha256": None, "ssdeep": None}

    result = {
        "md5":    md5.hexdigest(),
        "sha1":   sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "ssdeep": None,
    }

    if HAS_SSDEEP:
        try:
            result["ssdeep"] = _ssdeep.hash_from_file(file_path)
        except Exception:
            pass

    return result


def calculate_entropy(data: bytes) -> float:
    """Shannon entropy of raw bytes (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def extract_strings(data: bytes, min_length: int = 6) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings."""
    results: List[str] = []
    seen: Set[str] = set()

    
    for match in re.finditer(rb'[\x20-\x7E]{%d,256}' % min_length, data):
        try:
            s = match.group().decode("ascii")
            if s not in seen:
                seen.add(s)
                results.append(s)
        except Exception:
            pass

    
    for match in re.finditer(rb'(?:[\x20-\x7E]\x00){%d,256}' % min_length, data):
        try:
            s = match.group().decode("utf-16-le")
            if s not in seen:
                seen.add(s)
                results.append(s)
        except Exception:
            pass

    return results


def format_timestamp(ts: int) -> str:
    """PE timestamp to human-readable UTC string."""
    try:
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, ValueError, OverflowError):
        return f"INVALID ({ts})"


def human_size(size: int) -> str:
    """Convert bytes to human-readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def ensure_output_path(file_path: str) -> str:
    """
    Normalize output path, create parent directories if needed.
    Returns the absolute resolved path.
    """
    cleaned = file_path.strip().strip("'\"")
    resolved = os.path.abspath(cleaned)

    parent = os.path.dirname(resolved)
    if parent:
        os.makedirs(parent, exist_ok=True)

    return resolved


def sanitize_yara_string(s: str) -> str:
    """Escape a string for safe use inside a YARA rule."""
    s = s.replace("\\", "\\\\")
    s = s.replace('"', '\\"')
    s = s.replace("\n", "\\n")
    s = s.replace("\r", "\\r")
    s = s.replace("\t", "\\t")
    s = re.sub(r'[^\x20-\x7E]', '', s)
    return s


def sanitize_rule_name(name: str) -> str:
    """Create a valid YARA rule identifier from a filename."""
    safe = re.sub(r'[^a-zA-Z0-9_]', '_', name)
    if not safe or safe[0].isdigit():
        safe = "f_" + safe
    return safe[:128]



class ForensicEngine:
    """
    Core PE analysis engine.

    Thread-safe: multiple files can be scanned concurrently.
    Each scan_pe_file() call is independent; shared state
    (self.results, self.stats) is protected by self._lock.
    """

    def __init__(self, config: Optional[Dict] = None, verbose: bool = False):
        self.config = config if config is not None else dict(DEFAULT_CONFIG)
        self.verbose = verbose
        self.results: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self.stats = {
            "total_scanned": 0,
            "total_skipped": 0,
            "malicious":     0,
            "suspicious":    0,
            "clean":         0,
            "errors":        0,
        }
        self.console = Console(stderr=True) if HAS_RICH else None



    def scan_pe_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """
        Perform full static analysis of a PE file.

        Returns a result dict on success, None if the file
        is not a valid PE or cannot be read.
        """
        
        try:
            file_size = os.path.getsize(file_path)
        except OSError:
            return None

        max_size = self.config.get("max_file_size", 100 * 1024 * 1024)
        if file_size > max_size or file_size < 64:
            return None

        try:
            with open(file_path, "rb") as fh:
                raw = fh.read()
        except (PermissionError, OSError) as exc:
            logger.debug(f"Cannot read {file_path}: {exc}")
            return None

        if raw[:2] != b"MZ":
            return None

        try:
            pe = pefile.PE(data=raw, fast_load=False)
        except pefile.PEFormatError:
            return None
        except Exception as exc:
            logger.debug(f"PE parse error {file_path}: {exc}")
            return None

        
        result: Dict[str, Any] = {
            "file":                 os.path.basename(file_path),
            "full_path":            os.path.abspath(file_path),
            "file_size":            file_size,
            "file_size_human":      human_size(file_size),
            "hashes":               compute_hashes(file_path),
            "imphash":              "N/A",
            "risk_score":           0,
            "suspicious_apis":      [],
            "capability_apis":      [],
            "api_categories":       defaultdict(list),
            "mitre_techniques":     set(),
            "packed_sections":      [],
            "sections":             [],
            "packer_detected":      [],
            "suspicious_strings":   defaultdict(list),
            "high_entropy_strings": [],
            "timestamp_info":       {},
            "overlay":              {},
            "resources":            [],
            "exports":              [],
            "imported_dlls":        [],
            "tls_callbacks":        False,
            "debug_info":           [],
            "warnings":             [],
            "capabilities":         set(),
            "is_dotnet":            False,
            "is_driver":            False,
            "verdict":              "CLEAN",
        }

        try:
            result["imphash"] = pe.get_imphash() or "N/A"
        except Exception:
            pass

        
        result["is_dotnet"] = self._is_dotnet(pe)
        result["is_driver"] = self._is_driver(pe, file_path)

        
        self._analyze_timestamps(pe, result)
        self._analyze_imports(pe, result)
        self._analyze_exports(pe, result)
        self._analyze_sections(pe, result)
        self._detect_packers(raw, result)
        self._analyze_resources(pe, result)
        self._analyze_overlay(pe, raw, result)
        self._check_tls_callbacks(pe, result)
        self._analyze_debug(pe, result)
        self._analyze_strings(raw, result)
        self._detect_shellcode_patterns(raw, result)
        self._detect_anomalies(pe, result)
        self._compute_capability_combos(result)
        self._map_capabilities(result)

        
        if result["is_dotnet"]:
            
            result["risk_score"] = max(0, result["risk_score"] - 5)

        
        thresh_mal  = self.config.get("score_malicious", 35)
        thresh_sus  = self.config.get("score_suspicious", 15)
        score = result["risk_score"]

        if score >= thresh_mal:
            result["verdict"] = "MALICIOUS"
        elif score >= thresh_sus:
            result["verdict"] = "SUSPICIOUS"
        else:
            result["verdict"] = "CLEAN"

        
        result["mitre_techniques"] = sorted(result["mitre_techniques"])
        result["capabilities"]     = sorted(result["capabilities"])
        result["api_categories"]   = dict(result["api_categories"])
        result["suspicious_strings"] = dict(result["suspicious_strings"])

        
        max_warn = self.config.get("max_warnings", 30)
        if len(result["warnings"]) > max_warn:
            result["warnings"] = result["warnings"][:max_warn]
            result["warnings"].append(f"... and {len(result['warnings']) - max_warn} more")

        try:
            pe.close()
        except Exception:
            pass

        return result

    def generate_yara_rule(self, result: Dict[str, Any]) -> str:
        """Generate a YARA rule from analysis results."""
        rule_name = sanitize_rule_name(result["file"])
        rule_name = f"ArtifactReaper_{rule_name}"

        
        yara_strings = []
        for i, api_info in enumerate(result["suspicious_apis"][:12]):
            api = api_info["api"] if isinstance(api_info, dict) else str(api_info)
            safe_api = sanitize_yara_string(api)
            yara_strings.append(f'        $api_{i} = "{safe_api}" ascii wide')

        idx = len(yara_strings)
        for pname in ("url", "domain", "mutex"):
            for match in result.get("suspicious_strings", {}).get(pname, [])[:3]:
                safe = sanitize_yara_string(str(match))
                if 4 < len(safe) < 200:
                    yara_strings.append(
                        f'        $str_{idx} = "{safe}" ascii wide nocase'
                    )
                    idx += 1

        if not yara_strings:
            yara_strings.append('        $mz = "MZ"')

        strings_block = "\n".join(yara_strings)

        
        conditions = []

        imphash = result.get("imphash", "N/A")
        if imphash and imphash != "N/A":
            conditions.append(f'pe.imphash() == "{sanitize_yara_string(imphash)}"')

        api_count = sum(1 for s in yara_strings if "$api_" in s)
        if api_count >= 3:
            conditions.append(f"{max(2, api_count // 2)} of ($api_*)")
        elif api_count > 0:
            conditions.append("1 of ($api_*)")

        str_count = sum(1 for s in yara_strings if "$str_" in s)
        if str_count > 0:
            conditions.append("1 of ($str_*)")

        max_size = min(result["file_size"] * 3, 10 * 1024 * 1024)
        conditions.append(f"filesize < {max_size}")

        cond_str = " and\n            ".join(conditions) if conditions else "true"
        mitre = ", ".join(result.get("mitre_techniques", [])[:10])

        sha256 = result.get("hashes", {}).get("sha256", "unknown")

        return textwrap.dedent(f"""\
        rule {rule_name} {{
            meta:
                description = "Auto-generated for {sanitize_yara_string(result['file'])}"
                author = "ArtifactReaper v{__version__}"
                date = "{datetime.datetime.now().strftime('%Y-%m-%d')}"
                sha256 = "{sha256}"
                imphash = "{imphash}"
                risk_score = "{result['risk_score']}"
                verdict = "{result['verdict']}"
                mitre = "{mitre}"

            strings:
        {strings_block}

            condition:
                uint16(0) == 0x5A4D and
                    {cond_str}
        }}""")

    def cluster_by_imphash(self) -> Dict[str, List[str]]:
        """Group files sharing the same ImpHash."""
        clusters: Dict[str, List[str]] = defaultdict(list)
        for r in self.results:
            ih = r.get("imphash", "N/A")
            if ih and ih != "N/A":
                clusters[ih].append(r["file"])
        return {k: v for k, v in clusters.items() if len(v) > 1}

    def cluster_by_ssdeep(self, threshold: int = 50) -> List[List[str]]:
        """Group files by SSDeep fuzzy hash similarity."""
        if not HAS_SSDEEP:
            return []

        groups: List[List[str]] = []
        processed: Set[int] = set()

        for i, r1 in enumerate(self.results):
            if i in processed or not r1["hashes"].get("ssdeep"):
                continue
            group = [r1["file"]]
            processed.add(i)
            for j, r2 in enumerate(self.results):
                if j in processed or not r2["hashes"].get("ssdeep"):
                    continue
                try:
                    score = _ssdeep.compare(
                        r1["hashes"]["ssdeep"], r2["hashes"]["ssdeep"]
                    )
                    if score >= threshold:
                        group.append(r2["file"])
                        processed.add(j)
                except Exception:
                    pass
            if len(group) > 1:
                groups.append(group)

        return groups

    

    @staticmethod
    def _is_dotnet(pe) -> bool:
        """Check if PE is a .NET assembly (has COM descriptor)."""
        try:
            return (
                hasattr(pe, "OPTIONAL_HEADER")
                and hasattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY")
                and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14
                and pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
            )
        except Exception:
            return False

    @staticmethod
    def _is_driver(pe, file_path: str) -> bool:
        """Check if PE is a kernel driver."""
        try:
            subsystem = pe.OPTIONAL_HEADER.Subsystem
            if subsystem == 1:  
                return True
            if file_path.lower().endswith(".sys"):
                return True
        except Exception:
            pass
        return False

    def _analyze_timestamps(self, pe, result: Dict):
        ts = pe.FILE_HEADER.TimeDateStamp
        result["timestamp_info"] = {
            "compile_time_raw": ts,
            "compile_time":     format_timestamp(ts),
        }

        now = time.time()
        if ts > now + 86400:
            result["warnings"].append(
                f"TIMESTOMPING: Compile time in future ({format_timestamp(ts)})"
            )
            result["risk_score"] += 5
            result["mitre_techniques"].add("T1070.006")
        elif ts == 0:
            result["warnings"].append("NULL TIMESTAMP")
            result["risk_score"] += 2
        elif ts < 725846400:  
            result["warnings"].append(f"ANCIENT TIMESTAMP: {format_timestamp(ts)}")
            result["risk_score"] += 2

    def _analyze_imports(self, pe, result: Dict):
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            result["warnings"].append("NO IMPORT TABLE — possibly packed or shellcode")
            result["risk_score"] += 4
            return

        risk_apis = self.config.get("risk_apis", {})
        cap_apis  = self.config.get("capability_only_apis", {})
        seen_risk: Set[str] = set()
        seen_cap:  Set[str] = set()
        dll_list:  List[str] = []

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            try:
                dll_name = entry.dll.decode("utf-8", "ignore")
            except Exception:
                dll_name = "UNKNOWN"
            dll_list.append(dll_name)

            for imp in entry.imports:
                if not imp.name:
                    continue
                try:
                    func = imp.name.decode("utf-8", "ignore")
                except Exception:
                    continue

                
                matched = False
                for api, meta in risk_apis.items():
                    if api not in seen_risk and self._api_match(api, func):
                        seen_risk.add(api)
                        w = meta["weight"]
                        t = meta.get("technique", "")
                        c = meta.get("category", "unknown")
                        result["risk_score"] += w
                        result["suspicious_apis"].append({
                            "api": api, "dll": dll_name,
                            "weight": w, "technique": t, "category": c,
                        })
                        result["api_categories"][c].append(api)
                        if t:
                            result["mitre_techniques"].add(t)
                        matched = True
                        break

                
                if not matched:
                    for api, meta in cap_apis.items():
                        if api not in seen_cap and self._api_match(api, func):
                            seen_cap.add(api)
                            t = meta.get("technique", "")
                            c = meta.get("category", "unknown")
                            result["capability_apis"].append({
                                "api": api, "dll": dll_name,
                                "technique": t, "category": c,
                            })
                            result["api_categories"][c].append(api)
                            if t:
                                result["mitre_techniques"].add(t)
                            break

        result["imported_dlls"] = dll_list

    @staticmethod
    def _api_match(pattern: str, func_name: str) -> bool:
        """
        Match API name with Windows A/W suffix handling.
        'LoadLibrary' matches 'LoadLibraryA', 'LoadLibraryW', 'LoadLibrary'.
        """
        if func_name == pattern:
            return True
        if func_name == pattern + "A" or func_name == pattern + "W":
            return True
        if pattern.endswith(("A", "W")) and func_name == pattern[:-1]:
            return True
        return False

    def _analyze_exports(self, pe, result: Dict):
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            return

        suspicious = {
            "dllregisterserver", "dllinstall", "servicemain",
            "startw", "inithelperdll",
        }

        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            try:
                name = exp.name.decode("utf-8", "ignore") if exp.name else f"Ordinal_{exp.ordinal}"
            except Exception:
                name = f"Ordinal_{exp.ordinal}"

            result["exports"].append({
                "name":    name,
                "ordinal": exp.ordinal,
                "address": hex(exp.address) if exp.address else "N/A",
            })

            if name.lower() in suspicious:
                result["risk_score"] += 2
                result["warnings"].append(f"Suspicious export: {name}")

    def _analyze_sections(self, pe, result: Dict):
        threshold = self.config.get("entropy_threshold_section", 7.0)
        bad_names = {
            "upx0", "upx1", "upx2", ".vmp0", ".vmp1",
            ".themida", ".aspack", ".packed", ".ndata",
        }

        for section in pe.sections:
            try:
                name = section.Name.decode("utf-8", "ignore").strip("\x00").strip()
            except Exception:
                name = "UNKNOWN"

            ent = section.get_entropy()
            result["sections"].append({
                "name":            name,
                "virtual_address": hex(section.VirtualAddress),
                "virtual_size":    section.Misc_VirtualSize,
                "raw_size":        section.SizeOfRawData,
                "entropy":         round(ent, 4),
                "characteristics": hex(section.Characteristics),
            })

            if ent > threshold:
                result["risk_score"] += 4
                result["packed_sections"].append(f"{name} (entropy: {ent:.2f})")

            if name.lower() in bad_names:
                result["risk_score"] += 3
                result["warnings"].append(f"Suspicious section: {name}")

            
            chars = section.Characteristics
            if (chars & 0x80000000) and (chars & 0x20000000):
                result["risk_score"] += 4
                result["warnings"].append(f"W^X violation: {name}")

    def _detect_packers(self, raw: bytes, result: Dict):
        for name, sig in self.config.get("packer_signatures", {}).items():
            if isinstance(sig, str):
                sig = sig.encode()
            if sig in raw:
                result["packer_detected"].append(name)
                result["risk_score"] += 3
                result["warnings"].append(f"Packer: {name}")
                result["mitre_techniques"].add("T1027.002")

    def _analyze_resources(self, pe, result: Dict):
        threshold = self.config.get("entropy_threshold_resource", 7.2)
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return

        def walk(entries, path=""):
            for entry in entries:
                n = str(entry.name) if entry.name else str(entry.id)
                cur = f"{path}/{n}" if path else n
                if hasattr(entry, "directory"):
                    walk(entry.directory.entries, cur)
                elif hasattr(entry, "data"):
                    try:
                        rva  = entry.data.struct.OffsetToData
                        size = entry.data.struct.Size
                        data = pe.get_data(rva, min(size, 65536))
                        ent  = calculate_entropy(data)
                        result["resources"].append({
                            "path": cur, "size": size,
                            "entropy": round(ent, 4),
                        })
                        if ent > threshold and size > 1024:
                            result["risk_score"] += 3
                            result["warnings"].append(
                                f"High-entropy resource: {cur} "
                                f"({ent:.2f}, {human_size(size)})"
                            )
                    except Exception:
                        pass

        walk(pe.DIRECTORY_ENTRY_RESOURCE.entries)

    def _analyze_overlay(self, pe, raw: bytes, result: Dict):
        try:
            offset = pe.get_overlay_data_start_offset()
        except Exception:
            return

        if offset and offset < len(raw):
            overlay = raw[offset:]
            size = len(overlay)
            ent = calculate_entropy(overlay[:4096])
            result["overlay"] = {
                "offset":     offset,
                "size":       size,
                "size_human": human_size(size),
                "entropy":    round(ent, 4),
            }
            if size > 10240 and ent > 7.0:
                result["risk_score"] += 4
                result["warnings"].append(
                    f"Suspicious overlay: {human_size(size)}, entropy {ent:.2f}"
                )

    def _check_tls_callbacks(self, pe, result: Dict):
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
                tls = pe.DIRECTORY_ENTRY_TLS
                if hasattr(tls, "struct") and tls.struct:
                    cb = tls.struct.AddressOfCallBacks
                    if cb and cb != 0:
                        result["tls_callbacks"] = True
                        result["risk_score"] += 4
                        result["warnings"].append("TLS callbacks detected")
                        result["mitre_techniques"].add("T1622")
        except Exception:
            pass

    def _analyze_debug(self, pe, result: Dict):
        if not hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            return

        suspicious_pdb = [
            r"\\users\\[^\\]+\\desktop\\",
            r"\\users\\[^\\]+\\documents\\",
            r"\\tmp\\", r"\\temp\\",
            r"malware", r"payload", r"exploit",
            r"hack", r"\brat\b", r"trojan",
            r"keylog", r"inject", r"crypter",
            r"\bfud\b", r"\bstub\b",
        ]

        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            if hasattr(dbg, "entry") and hasattr(dbg.entry, "PdbFileName"):
                try:
                    pdb = dbg.entry.PdbFileName.decode("utf-8", "ignore").strip("\x00")
                except Exception:
                    continue
                result["debug_info"].append({"pdb_path": pdb})
                for pat in suspicious_pdb:
                    if re.search(pat, pdb, re.IGNORECASE):
                        result["risk_score"] += 4
                        result["warnings"].append(f"Suspicious PDB: {pdb}")
                        break

    def _analyze_strings(self, raw: bytes, result: Dict):
        strings = extract_strings(raw, min_length=6)
        patterns   = _get_compiled_patterns(self.config)
        wl_ips     = self.config.get("whitelisted_ips", [])
        wl_domains = self.config.get("whitelisted_domains", [])
        ent_thresh = self.config.get("entropy_threshold_string", 5.0)
        max_per    = self.config.get("max_string_results_per_pattern", 20)
        max_ent    = self.config.get("max_high_entropy_strings", 20)

        for s in strings:
            if len(s) > 1024:
                continue

            s_lower = s.lower()

            for pname, compiled in patterns.items():
                current = result["suspicious_strings"].get(pname, [])
                if len(current) >= max_per:
                    continue

                try:
                    for match in compiled.finditer(s):
                        m = match.group()

                        
                        if pname == "ipv4":
                            if any(m.startswith(wl) for wl in wl_ips):
                                continue
                            
                            parts = m.split(".")
                            try:
                                if all(int(p) < 20 for p in parts):
                                    continue
                            except ValueError:
                                pass

                        
                        if pname in ("domain", "url", "email"):
                            if any(wl in m.lower() for wl in wl_domains):
                                continue

                        if m not in current:
                            result["suspicious_strings"].setdefault(pname, []).append(m)
                            current = result["suspicious_strings"].get(pname, [])
                            if len(current) >= max_per:
                                break
                except Exception:
                    pass

            # High entropy
            if len(s) > 30 and len(result["high_entropy_strings"]) < max_ent:
                s_ent = calculate_entropy(s.encode("utf-8", errors="ignore"))
                if s_ent > ent_thresh:
                    result["high_entropy_strings"].append({
                        "string":  s[:80],
                        "entropy": round(s_ent, 4),
                        "length":  len(s),
                    })

        # Conservative string scoring
        scores = {
            "url": 2, "ipv4": 1, "domain": 1,
            "btc_wallet": 6, "eth_wallet": 6, "xmr_wallet": 6,
            "powershell_cmd": 5, "cmd_exec": 3,
            "certutil_decode": 5, "bitsadmin_transfer": 5,
            "mshta_exec": 5, "file_path_suspicious": 2,
            "registry_run": 3, "mutex": 1, "email": 0,
        }

        for pname, matches in result["suspicious_strings"].items():
            if matches:
                base = scores.get(pname, 0)
                result["risk_score"] += min(base * min(len(matches), 2), 10)

        mitre_map = {
            "powershell_cmd": "T1059.001", "cmd_exec": "T1059.003",
            "certutil_decode": "T1140", "bitsadmin_transfer": "T1197",
            "mshta_exec": "T1218.005",
        }
        for pname, tech in mitre_map.items():
            if result["suspicious_strings"].get(pname):
                result["mitre_techniques"].add(tech)

    def _detect_shellcode_patterns(self, raw: bytes, result: Dict):
        patterns = {
            "API_Hash_ROR13":  (rb'\xC1\xCF\x0D',                           7, True),
            "Egg_Hunter":      (rb'\x66\x81\xCA\xFF\x0F',                   7, True),
            "Shikata_Ga_Nai":  (rb'\xDA\xC2\xD9\x74\x24\xF4',              8, True),
            "GetPC_FSTENV":    (rb'\xD9\xEE\xD9\x74\x24\xF4',              7, True),
            "PEB_x86":         (rb'\x64\xA1\x30\x00\x00\x00',              5, True),
            "PEB_x64":         (rb'\x65\x48\x8B\x04\x25\x60\x00\x00\x00',  5, True),
            "NOP_Sled_16":     (rb'\x90' * 16,                              3, False),
        }

        for name, (pat, score, high_conf) in patterns.items():
            count = raw.count(pat)
            if count > 0 and (high_conf or count > 2):
                result["risk_score"] += score
                result["warnings"].append(f"SHELLCODE: {name} ({count}x)")
                result["mitre_techniques"].add("T1055")

    def _detect_anomalies(self, pe, result: Dict):
        # Entry point location
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        for section in pe.sections:
            if (section.VirtualAddress <= ep <
                    section.VirtualAddress + section.Misc_VirtualSize):
                name = section.Name.decode("utf-8", "ignore").strip("\x00").strip()
                standard = {".text", ".code", "code", ".init", ""}
                if name.lower() not in standard:
                    result["risk_score"] += 3
                    result["warnings"].append(f"Entry point in section: {name}")
                break

        # Checksum
        try:
            claimed = pe.OPTIONAL_HEADER.CheckSum
            actual  = pe.generate_checksum()
            if claimed != 0 and claimed != actual:
                result["warnings"].append(
                    f"Checksum mismatch: {hex(claimed)} vs {hex(actual)}"
                )
        except Exception:
            pass

        # Section count
        nsec = pe.FILE_HEADER.NumberOfSections
        if nsec > 10:
            result["warnings"].append(f"High section count: {nsec}")
            result["risk_score"] += 1

    def _compute_capability_combos(self, result: Dict):
        """Award bonus points for dangerous API combinations."""
        cats = result["api_categories"]

        # Injection chain
        inj = set(cats.get("injection", []))
        if len(inj) >= 3:
            result["risk_score"] += 5
            result["warnings"].append(f"INJECTION COMBO: {', '.join(list(inj)[:5])}")

        # Credential theft
        cred = set(cats.get("credential_access", []))
        if len(cred) >= 2:
            result["risk_score"] += 4
            result["warnings"].append("CREDENTIAL COMBO: Multiple credential APIs")

        # Ransomware
        crypto = set(cats.get("crypto", []))
        fileio = set(cats.get("file_io", []))
        wallets = any(
            result["suspicious_strings"].get(w)
            for w in ("btc_wallet", "eth_wallet", "xmr_wallet")
        )
        if crypto and fileio and wallets:
            result["risk_score"] += 8
            result["warnings"].append("RANSOMWARE: Crypto + File I/O + Wallet addresses")

        # Keylogger
        collection = set(cats.get("collection", []))
        keylog_apis = {"GetAsyncKeyState", "GetKeyboardState", "SetWindowsHookEx"}
        overlap = collection & keylog_apis
        if len(overlap) >= 2:
            result["risk_score"] += 4
            result["warnings"].append("KEYLOGGER: Multiple input capture APIs")

        # Anti-analysis
        evasion = set(cats.get("evasion", []))
        timing  = set(cats.get("timing", []))
        if evasion and timing:
            result["risk_score"] += 3
            result["warnings"].append("EVASION: Anti-debug + timing checks")

    def _map_capabilities(self, result: Dict):
        labels = {
            "injection":            "Process Injection",
            "execution":            "Code Execution",
            "network":              "Network Communication",
            "collection":           "Data Collection",
            "evasion":              "Anti-Analysis / Evasion",
            "persistence":          "Persistence",
            "privilege_escalation": "Privilege Escalation",
            "credential_access":    "Credential Access",
            "crypto":               "Cryptographic Operations",
            "defense_evasion":      "Defense Evasion",
            "memory":               "Memory Manipulation",
            "file_io":              "File Operations",
            "timing":               "Timing / Sleep",
        }
        for cat, apis in result["api_categories"].items():
            if apis:
                result["capabilities"].add(
                    labels.get(cat, cat.replace("_", " ").title())
                )



    def print_result(self, result: Dict, use_color: bool = True):
        if HAS_RICH and self.console and use_color:
            self._print_rich(result)
        else:
            self._print_plain(result, use_color)

    def _print_rich(self, r: Dict):
        styles = {
            "MALICIOUS": "bold red",
            "SUSPICIOUS": "bold yellow",
            "CLEAN": "bold green",
        }
        style = styles.get(r["verdict"], "white")

        hdr = Text(f"[{r['verdict']}] {r['file']} ", style=style)
        hdr.append(f"(Score: {r['risk_score']})", style="bold white")
        self.console.print(hdr)

        tbl = Table(show_header=False, box=box.SIMPLE, padding=(0, 2))
        tbl.add_column("Key", style="cyan", width=22)
        tbl.add_column("Value")

        tbl.add_row("Path",     r["full_path"])
        tbl.add_row("Size",     r["file_size_human"])
        tbl.add_row("SHA256",   r["hashes"].get("sha256", "N/A"))
        tbl.add_row("MD5",      r["hashes"].get("md5", "N/A"))
        if r["hashes"].get("ssdeep"):
            tbl.add_row("SSDeep", r["hashes"]["ssdeep"])
        tbl.add_row("ImpHash",  r["imphash"])
        tbl.add_row("Compiled", r["timestamp_info"].get("compile_time", "N/A"))

        if r["is_dotnet"]:
            tbl.add_row("Type", ".NET Assembly")
        if r["is_driver"]:
            tbl.add_row("Type", "Kernel Driver")

        if r["capabilities"]:
            tbl.add_row("Capabilities", ", ".join(r["capabilities"]))
        if r["suspicious_apis"]:
            apis = [a["api"] if isinstance(a, dict) else str(a) for a in r["suspicious_apis"]]
            tbl.add_row("Risky APIs", ", ".join(apis[:10]))
        if r["packed_sections"]:
            tbl.add_row("Packed", ", ".join(r["packed_sections"]))
        if r["packer_detected"]:
            tbl.add_row("Packers", ", ".join(r["packer_detected"]))
        if r["mitre_techniques"]:
            tbl.add_row("MITRE ATT&CK", ", ".join(r["mitre_techniques"][:10]))
        if r["tls_callbacks"]:
            tbl.add_row("TLS Callbacks", "⚠ Detected")

        for pname, matches in r.get("suspicious_strings", {}).items():
            if matches:
                disp = ", ".join(str(m) for m in matches[:5])
                if len(matches) > 5:
                    disp += f" (+{len(matches) - 5})"
                tbl.add_row(f"Strings [{pname}]", disp)

        self.console.print(tbl)

        if r["warnings"]:
            warns = "\n".join(f"  ⚠ {w}" for w in r["warnings"][:12])
            self.console.print(Panel(warns, title="Warnings", border_style="yellow"))

        self.console.print("")

    def _print_plain(self, r: Dict, use_color: bool = True):
        v = r["verdict"]
        if use_color:
            c = {"MALICIOUS": "\033[91m", "SUSPICIOUS": "\033[93m", "CLEAN": "\033[92m"}
            color, reset = c.get(v, ""), "\033[0m"
        else:
            color = reset = ""

        print(f"{color}[{v}] {r['file']} (Score: {r['risk_score']}){reset}")
        print(f"    SHA256: {r['hashes'].get('sha256', 'N/A')}")
        print(f"    ImpHash: {r['imphash']}")
        if r["capabilities"]:
            print(f"    Caps: {', '.join(r['capabilities'])}")
        if r["suspicious_apis"]:
            apis = [a["api"] if isinstance(a, dict) else str(a) for a in r["suspicious_apis"]]
            print(f"    APIs: {', '.join(apis[:10])}")
        if r["packed_sections"]:
            print(f"    Packed: {', '.join(r['packed_sections'])}")
        if r["warnings"]:
            for w in r["warnings"][:8]:
                print(f"    ⚠ {w}")
        print("")

    def print_summary(self, use_color: bool = True):
        if HAS_RICH and self.console and use_color:
            self._summary_rich()
        else:
            self._summary_plain()

    def _summary_rich(self):
        self.console.print("")
        self.console.rule("[bold cyan]Scan Summary[/bold cyan]")

        tbl = Table(title="Statistics", box=box.ROUNDED)
        tbl.add_column("Metric", style="cyan")
        tbl.add_column("Count", justify="right")
        tbl.add_row("Total Scanned",              str(self.stats["total_scanned"]))
        tbl.add_row("Skipped",                    str(self.stats["total_skipped"]))
        tbl.add_row("[red]Malicious[/red]",        str(self.stats["malicious"]))
        tbl.add_row("[yellow]Suspicious[/yellow]", str(self.stats["suspicious"]))
        tbl.add_row("[green]Clean[/green]",        str(self.stats["clean"]))
        tbl.add_row("Errors",                     str(self.stats["errors"]))
        self.console.print(tbl)

        clusters = self.cluster_by_imphash()
        if clusters:
            self.console.print("\n[bold cyan]ImpHash Clusters:[/bold cyan]")
            for ih, files in clusters.items():
                self.console.print(f"  {ih}: {', '.join(files)}")

        ssd = self.cluster_by_ssdeep()
        if ssd:
            self.console.print("\n[bold cyan]SSDeep Groups:[/bold cyan]")
            for i, g in enumerate(ssd):
                self.console.print(f"  Group {i+1}: {', '.join(g)}")

        threats = sorted(
            [r for r in self.results if r["verdict"] != "CLEAN"],
            key=lambda x: -x["risk_score"],
        )
        if threats:
            self.console.print("\n[bold cyan]Top Threats:[/bold cyan]")
            tt = Table(box=box.SIMPLE)
            tt.add_column("File")
            tt.add_column("Score", justify="right")
            tt.add_column("Verdict")
            tt.add_column("Capabilities")
            for t in threats[:10]:
                sty = "red" if t["verdict"] == "MALICIOUS" else "yellow"
                tt.add_row(
                    t["file"], str(t["risk_score"]),
                    f"[{sty}]{t['verdict']}[/{sty}]",
                    ", ".join(t["capabilities"][:3]),
                )
            self.console.print(tt)

    def _summary_plain(self):
        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        for k, v in self.stats.items():
            print(f"  {k.replace('_', ' ').title()}: {v}")
        clusters = self.cluster_by_imphash()
        if clusters:
            print("\nImpHash Clusters:")
            for ih, files in clusters.items():
                print(f"  {ih}: {', '.join(files)}")
        print("=" * 60)

    

    def export_json(self, output_path: str):
        output_path = ensure_output_path(output_path)

        report = {
            "tool":              f"ArtifactReaper v{__version__}",
            "scan_time":         datetime.datetime.now().isoformat(),
            "statistics":        self.stats,
            "imphash_clusters":  self.cluster_by_imphash(),
            "results":           self.results,
        }

        def default_serializer(obj):
            if isinstance(obj, (defaultdict,)):
                return dict(obj)
            if isinstance(obj, (set, frozenset)):
                return sorted(obj)
            if isinstance(obj, bytes):
                return obj.hex()
            raise TypeError(f"Not serializable: {type(obj)}")

        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=default_serializer,
                      ensure_ascii=False)

        logger.info(f"JSON report: {output_path}")
        print(f"[+] JSON report saved: {output_path}")

    def export_html(self, output_path: str):
        output_path = ensure_output_path(output_path)

        if HAS_JINJA2:
            self._export_html_jinja(output_path)
        else:
            self._export_html_basic(output_path)

    def _export_html_jinja(self, output_path: str):
        template_str = textwrap.dedent("""\
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>ArtifactReaper Report</title>
            <style>
                *{margin:0;padding:0;box-sizing:border-box}
                body{font-family:'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;padding:20px}
                .wrap{max-width:1400px;margin:0 auto}
                h1{color:#58a6ff;margin-bottom:5px}
                h2{color:#58a6ff;margin:25px 0 10px;border-bottom:1px solid #30363d;padding-bottom:5px}
                .ts{color:#8b949e;font-size:.85em;margin-bottom:20px}
                .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:15px 0}
                .sc{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;text-align:center}
                .sc .n{font-size:1.7em;font-weight:bold}
                .sc .l{color:#8b949e;font-size:.82em;margin-top:3px}
                .mal{color:#f85149}.sus{color:#d29922}.cln{color:#3fb950}
                .card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin:10px 0}
                .card.v-mal{border-left:4px solid #f85149}
                .card.v-sus{border-left:4px solid #d29922}
                .card.v-cln{border-left:4px solid #3fb950}
                .hdr{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px;margin-bottom:8px}
                .hdr strong{word-break:break-all}
                .b{padding:3px 9px;border-radius:10px;font-size:.78em;font-weight:bold;display:inline-block}
                .b.mal{background:#f8514920;border:1px solid #f85149;color:#f85149}
                .b.sus{background:#d2992220;border:1px solid #d29922;color:#d29922}
                .b.cln{background:#3fb95020;border:1px solid #3fb950;color:#3fb950}
                .b.sc{background:#30363d;border:1px solid #484f58;color:#c9d1d9}
                table{width:100%;border-collapse:collapse}
                td{padding:3px 8px;border-bottom:1px solid #21262d;font-size:.86em;vertical-align:top}
                td:first-child{color:#8b949e;width:155px;white-space:nowrap}
                code{background:#0d1117;padding:1px 4px;border-radius:3px;font-size:.83em;word-break:break-all}
                .w{color:#d29922;font-size:.8em;margin:2px 0}
                .tag{display:inline-block;background:#30363d;padding:2px 6px;border-radius:4px;margin:1px;font-size:.76em}
            </style>
        </head>
        <body>
        <div class="wrap">
            <h1>&#128300; ArtifactReaper v{{ version }}</h1>
            <p class="ts">{{ scan_time }}</p>

            <h2>Statistics</h2>
            <div class="grid">
                <div class="sc"><div class="n">{{ stats.total_scanned }}</div><div class="l">Scanned</div></div>
                <div class="sc"><div class="n mal">{{ stats.malicious }}</div><div class="l">Malicious</div></div>
                <div class="sc"><div class="n sus">{{ stats.suspicious }}</div><div class="l">Suspicious</div></div>
                <div class="sc"><div class="n cln">{{ stats.clean }}</div><div class="l">Clean</div></div>
                <div class="sc"><div class="n">{{ stats.total_skipped }}</div><div class="l">Skipped</div></div>
                <div class="sc"><div class="n">{{ stats.errors }}</div><div class="l">Errors</div></div>
            </div>

            {% if clusters %}
            <h2>ImpHash Clusters</h2>
            {% for ih, files in clusters.items() %}
            <div class="card"><strong>{{ ih }}:</strong> {{ files|join(', ') }}</div>
            {% endfor %}
            {% endif %}

            <h2>Results ({{ results|length }})</h2>
            {% for r in results %}
            <div class="card v-{{ r.verdict|lower|truncate(3, True, '') }}">
                <div class="hdr">
                    <strong>{{ r.file }}</strong>
                    <span>
                        <span class="b {{ r.verdict|lower|truncate(3, True, '') }}">{{ r.verdict }}</span>
                        <span class="b sc">Score: {{ r.risk_score }}</span>
                    </span>
                </div>
                <table>
                    <tr><td>Path</td><td>{{ r.full_path }}</td></tr>
                    <tr><td>Size</td><td>{{ r.file_size_human }}</td></tr>
                    <tr><td>SHA256</td><td><code>{{ r.hashes.sha256 or 'N/A' }}</code></td></tr>
                    <tr><td>MD5</td><td><code>{{ r.hashes.md5 or 'N/A' }}</code></td></tr>
                    <tr><td>ImpHash</td><td><code>{{ r.imphash }}</code></td></tr>
                    <tr><td>Compiled</td><td>{{ r.timestamp_info.compile_time or 'N/A' }}</td></tr>
                    {% if r.capabilities %}<tr><td>Capabilities</td><td>{% for c in r.capabilities %}<span class="tag">{{ c }}</span>{% endfor %}</td></tr>{% endif %}
                    {% if r.mitre_techniques %}<tr><td>MITRE</td><td>{% for t in r.mitre_techniques %}<span class="tag">{{ t }}</span>{% endfor %}</td></tr>{% endif %}
                    {% if r.suspicious_apis %}<tr><td>Risky APIs</td><td>{% for a in r.suspicious_apis %}<span class="tag">{{ a.api if a is mapping else a }}</span>{% endfor %}</td></tr>{% endif %}
                    {% if r.packed_sections %}<tr><td>Packed</td><td>{{ r.packed_sections|join(', ') }}</td></tr>{% endif %}
                    {% if r.packer_detected %}<tr><td>Packers</td><td>{{ r.packer_detected|join(', ') }}</td></tr>{% endif %}
                </table>
                {% if r.warnings %}
                <div style="margin-top:6px;padding:6px;background:#1c1e24;border-radius:4px">
                    {% for w in r.warnings %}<div class="w">&#9888; {{ w }}</div>{% endfor %}
                </div>
                {% endif %}
            </div>
            {% endfor %}

            <p class="ts" style="margin-top:30px;text-align:center">ArtifactReaper v{{ version }}</p>
        </div>
        </body>
        </html>
        """)

        template = JinjaTemplate(template_str)

        sorted_results = sorted(
            self.results,
            key=lambda x: (
                0 if x["verdict"] == "MALICIOUS" else
                1 if x["verdict"] == "SUSPICIOUS" else 2,
                -x["risk_score"],
            ),
        )

        html = template.render(
            version=__version__,
            scan_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            stats=self.stats,
            clusters=self.cluster_by_imphash(),
            results=sorted_results,
        )

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)

        logger.info(f"HTML report: {output_path}")
        print(f"[+] HTML report saved: {output_path}")

    def _export_html_basic(self, output_path: str):
        """Fallback HTML without jinja2."""
        lines = [
            "<!DOCTYPE html><html><head><meta charset='UTF-8'>",
            f"<title>ArtifactReaper v{__version__}</title>",
            "<style>body{font-family:monospace;background:#111;color:#ccc;padding:20px}",
            ".m{color:#f55}.s{color:#da2}.c{color:#5b5}",
            ".card{border:1px solid #333;padding:10px;margin:8px 0}</style></head><body>",
            f"<h1>ArtifactReaper v{__version__}</h1>",
            f"<p>Scanned: {self.stats['total_scanned']} | "
            f"Malicious: {self.stats['malicious']} | "
            f"Suspicious: {self.stats['suspicious']} | "
            f"Clean: {self.stats['clean']}</p><hr>",
        ]

        for r in sorted(self.results, key=lambda x: -x["risk_score"]):
            v = r["verdict"]
            cls = "m" if v == "MALICIOUS" else "s" if v == "SUSPICIOUS" else "c"
            lines.append(
                f"<div class='card'>"
                f"<span class='{cls}'>[{v}]</span> <b>{r['file']}</b> "
                f"(Score: {r['risk_score']})<br>"
                f"SHA256: {r['hashes'].get('sha256', 'N/A')}<br>"
                f"ImpHash: {r['imphash']}<br>"
            )
            if r["capabilities"]:
                lines.append(f"Caps: {', '.join(r['capabilities'])}<br>")
            if r["warnings"]:
                for w in r["warnings"][:8]:
                    lines.append(f"<span class='s'>⚠ {w}</span><br>")
            lines.append("</div>")

        lines.append("</body></html>")

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

        print(f"[+] HTML report saved: {output_path}")

    def export_yara_rules(self, output_path: str, min_score: Optional[int] = None):
        output_path = ensure_output_path(output_path)

        if min_score is None:
            min_score = self.config.get("score_suspicious", 15)

        rules = [
            f"// Auto-generated by ArtifactReaper v{__version__}",
            f"// Generated: {datetime.datetime.now().isoformat()}",
            'import "pe"',
            "",
        ]

        count = 0
        for result in self.results:
            if result["risk_score"] >= min_score:
                rules.append(self.generate_yara_rule(result))
                count += 1

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(rules))

        print(f"[+] YARA rules saved ({count} rules): {output_path}")

    

    def run(
        self,
        target_path: str,
        threads: int = 4,
        use_color: bool = True,
        min_score: int = 0,
        json_out: Optional[str] = None,
        html_out: Optional[str] = None,
        yara_out: Optional[str] = None,
        yara_rules: Optional[str] = None,
    ):
        """
        Main scan entry point.

        Collects target files, scans with thread pool,
        prints results, and exports reports.
        """
        
        target_path = os.path.abspath(target_path.strip().strip("'\""))

        
        thresh_s = self.config.get("score_suspicious", 15)
        thresh_m = self.config.get("score_malicious", 35)

        if HAS_RICH and self.console and use_color:
            self.console.print(Panel(
                f"[bold cyan]ArtifactReaper v{__version__}[/bold cyan]\n"
                "[dim]Advanced Offline Threat Intel Pipeline[/dim]",
                border_style="cyan", expand=False,
            ))
            self.console.print(f"[cyan]Target:[/cyan]     {target_path}")
            self.console.print(f"[cyan]Threads:[/cyan]    {threads}")
            self.console.print(f"[cyan]Thresholds:[/cyan] Suspicious ≥ {thresh_s} | Malicious ≥ {thresh_m}")

            dep_status = []
            dep_status.append(f"[green]pefile[/green]")
            dep_status.append(f"[green]rich[/green]" if HAS_RICH else "[red]rich[/red]")
            dep_status.append(f"[green]ssdeep[/green]" if HAS_SSDEEP else "[dim]ssdeep[/dim]")
            dep_status.append(f"[green]yara[/green]" if HAS_YARA else "[dim]yara[/dim]")
            dep_status.append(f"[green]jinja2[/green]" if HAS_JINJA2 else "[dim]jinja2[/dim]")
            self.console.print(f"[cyan]Modules:[/cyan]    {' | '.join(dep_status)}")
            self.console.print("")
        else:
            print(f"\n{'=' * 60}")
            print(f"  ArtifactReaper v{__version__}")
            print(f"{'=' * 60}")
            print(f"  Target:     {target_path}")
            print(f"  Threads:    {threads}")
            print(f"  Thresholds: Suspicious ≥ {thresh_s} | Malicious ≥ {thresh_m}")
            print(f"{'─' * 60}")

        
        if not os.path.exists(target_path):
            print(f"[!] Path not found: {target_path}")
            sys.exit(1)

        
        files: List[str] = []
        exts = set(self.config.get("scan_extensions", [".exe", ".dll", ".sys"]))

        if os.path.isfile(target_path):
            files.append(target_path)
        elif os.path.isdir(target_path):
            for root, _dirs, fnames in os.walk(target_path):
                if _shutdown_event.is_set():
                    break
                for fname in fnames:
                    fpath = os.path.join(root, fname)
                    ext = os.path.splitext(fname)[1].lower()
                    if ext in exts:
                        files.append(fpath)
                    else:
                        try:
                            with open(fpath, "rb") as fh:
                                if fh.read(2) == b"MZ":
                                    files.append(fpath)
                                else:
                                    self.stats["total_skipped"] += 1
                        except (PermissionError, OSError):
                            self.stats["total_skipped"] += 1

        total = len(files)
        if total == 0:
            print("[!] No scannable files found.")
            return

        print(f"[*] Found {total} file(s) to scan\n")

        
        def process(fpath: str) -> Optional[Dict]:
            if _shutdown_event.is_set():
                return None
            try:
                result = self.scan_pe_file(fpath)
                if result:
                    
                    if yara_rules and os.path.isfile(yara_rules) and HAS_YARA:
                        try:
                            compiled = _yara.compile(filepath=yara_rules)
                            matches = compiled.match(fpath)
                            if matches:
                                result["yara_matches"] = [
                                    {"rule": m.rule, "tags": list(m.tags)}
                                    for m in matches
                                ]
                                result["risk_score"] += min(len(matches) * 5, 20)
                                
                                if result["risk_score"] >= thresh_m:
                                    result["verdict"] = "MALICIOUS"
                                elif result["risk_score"] >= thresh_s:
                                    result["verdict"] = "SUSPICIOUS"
                        except Exception as exc:
                            logger.debug(f"YARA error on {fpath}: {exc}")

                    with self._lock:
                        self.results.append(result)
                        self.stats["total_scanned"] += 1
                        v = result["verdict"]
                        if v == "MALICIOUS":
                            self.stats["malicious"] += 1
                        elif v == "SUSPICIOUS":
                            self.stats["suspicious"] += 1
                        else:
                            self.stats["clean"] += 1
                    return result
                else:
                    with self._lock:
                        self.stats["total_skipped"] += 1
                    return None
            except Exception as exc:
                logger.debug(f"Scan error {fpath}: {exc}")
                with self._lock:
                    self.stats["errors"] += 1
                return None

        
        if HAS_RICH and self.console and use_color:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TextColumn("({task.completed}/{task.total})"),
                TimeRemainingColumn(),
                console=self.console,
            ) as progress:
                task = progress.add_task("Scanning...", total=total)
                with ThreadPoolExecutor(max_workers=threads) as pool:
                    futures = {pool.submit(process, f): f for f in files}
                    for future in as_completed(futures):
                        if _shutdown_event.is_set():
                            pool.shutdown(wait=False, cancel_futures=True)
                            break
                        future.result()  
                        progress.update(task, advance=1)

            if _shutdown_event.is_set():
                self.console.print("\n[yellow]Scan interrupted by user.[/yellow]")

            self.console.print("")
            sorted_r = sorted(self.results, key=lambda x: -x["risk_score"])
            for result in sorted_r:
                if result["risk_score"] >= min_score:
                    self.print_result(result, use_color)
                    if result["risk_score"] >= thresh_m:
                        self.console.print(
                            f"[yellow][+] YARA rule for {result['file']}[/yellow]"
                        )
                        self.console.print(Panel(
                            self.generate_yara_rule(result),
                            title="YARA", border_style="yellow",
                        ))
        else:
            with ThreadPoolExecutor(max_workers=threads) as pool:
                futures = {pool.submit(process, f): f for f in files}
                done = 0
                for future in as_completed(futures):
                    if _shutdown_event.is_set():
                        break
                    future.result()
                    done += 1
                    sys.stdout.write(f"\r[*] Progress: {done}/{total}")
                    sys.stdout.flush()
                print("")

            if _shutdown_event.is_set():
                print("\n[!] Scan interrupted.")

            sorted_r = sorted(self.results, key=lambda x: -x["risk_score"])
            for result in sorted_r:
                if result["risk_score"] >= min_score:
                    self.print_result(result, use_color)
                    if result["risk_score"] >= thresh_m:
                        print(f"\033[93m[+] YARA for {result['file']}\033[0m")
                        print(self.generate_yara_rule(result))
                        print("-" * 60)

        
        self.print_summary(use_color)

        if json_out:
            self.export_json(json_out)
        if html_out:
            self.export_html(html_out)
        if yara_out:
            self.export_yara_rules(yara_out)




def load_config(path: Optional[str]) -> Dict[str, Any]:
    """Load YAML config, merge with defaults."""
    config = dict(DEFAULT_CONFIG)

    if not path or not os.path.isfile(path):
        return config

    if not HAS_YAML:
        print("[!] pyyaml needed for config files: pip install pyyaml")
        return config

    try:
        with open(path, "r", encoding="utf-8") as fh:
            user = _yaml.safe_load(fh)
    except Exception as exc:
        print(f"[!] Config load error: {exc}")
        return config

    if not user or not isinstance(user, dict):
        return config

    
    for key in ("risk_apis", "capability_only_apis", "packer_signatures",
                "string_patterns"):
        if key in user and isinstance(user[key], dict):
            config[key] = {**config.get(key, {}), **user.pop(key)}

    
    for key in ("whitelisted_ips", "whitelisted_domains", "scan_extensions"):
        if key in user and isinstance(user[key], list):
            existing = config.get(key, [])
            config[key] = list(set(existing + user.pop(key)))

    
    config.update(user)

    print(f"[+] Config loaded: {path}")
    return config




def main():
    parser = argparse.ArgumentParser(
        prog="artifact_reaper",
        description=f"ArtifactReaper v{__version__} — Threat Intel Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          %(prog)s C:\\Windows\\System32
          %(prog)s suspicious.exe --json report.json --html report.html
          %(prog)s /opt/samples/ --threads 8 --min-score 15
          %(prog)s . --yara-out rules.yar --config config.yaml
          %(prog)s malware/ --no-color --verbose 2>debug.log
        """),
    )

    parser.add_argument("target",
                        help="File or directory to scan")
    parser.add_argument("--json", dest="json_out", metavar="FILE",
                        help="Export JSON report")
    parser.add_argument("--html", dest="html_out", metavar="FILE",
                        help="Export HTML report")
    parser.add_argument("--yara-out", dest="yara_out", metavar="FILE",
                        help="Export auto-generated YARA rules")
    parser.add_argument("--yara-rules", dest="yara_rules", metavar="FILE",
                        help="Scan against external YARA rule file")
    parser.add_argument("--config", dest="config_path", metavar="FILE",
                        help="YAML configuration file")
    parser.add_argument("--threads", type=int, default=4, metavar="N",
                        help="Scanner threads (default: 4)")
    parser.add_argument("--min-score", type=int, default=0, metavar="N",
                        help="Minimum score to display (default: 0)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    parser.add_argument("--verbose", action="store_true",
                        help="Enable debug logging to stderr")
    parser.add_argument("--version", action="version",
                        version=f"ArtifactReaper v{__version__}")

    args = parser.parse_args()

    # Logging
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )

    config = load_config(args.config_path)
    engine = ForensicEngine(config=config, verbose=args.verbose)

    try:
        engine.run(
            target_path=args.target,
            threads=max(1, args.threads),
            use_color=not args.no_color,
            min_score=max(0, args.min_score),
            json_out=args.json_out,
            html_out=args.html_out,
            yara_out=args.yara_out,
            yara_rules=args.yara_rules,
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        sys.exit(130)
    except Exception as exc:
        logger.exception("Fatal error")
        print(f"\n[FATAL] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()