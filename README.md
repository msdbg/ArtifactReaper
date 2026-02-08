<div align="center">

# 🔬 ArtifactReaper

### Threat Intelligence Pipeline

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20|%20Linux%20|%20macOS-lightgrey.svg)]()

Static analysis tool for Windows PE binaries that scores malware risk,
maps MITRE ATT&CK techniques, detects packers and shellcode, clusters variant families,
and auto-generates YARA hunting rules.

[Features](#features) · [Installation](#installation) · [Usage](#usage) · [How Scoring Works](#how-scoring-works) · [Output Formats](#output-formats) · [Configuration](#configuration)

</div>

---

## ArtifactReaper v1.0

I've been working on a useful initial triage tool for threat hunters, check this out, for now i've added some basic capabilites like MITRE mapping, and HTML export, contributions are welcomed.

![alt text](output.png)


---

## Features

### Basic features

| Capability | Description |
|---|---|
| **Import Scoring** | Suspicious APIs scored with calibrated weights. Common APIs (LoadLibrary, Sleep, etc.) tracked for capability mapping but don't inflate scores |
| **Capability Combos** | Bonus scoring when dangerous API combinations appear together (injection chain, credential theft, ransomware pattern) |
| **MITRE ATT&CK Mapping** | Every finding tagged with technique IDs (T1055, T1486, T1622, etc.) |
| **Packer Detection** | Signature-based detection for UPX, ASPack, PECompact, Themida, plus entropy-based packing indicators |
| **Shellcode Detection** | Patterns including Shikata Ga Nai, egg hunters, API hashing (ROR13), PEB access, FSTENV GetPC |
| **String Intelligence** | 17 regex patterns extracting IPs, URLs, domains, crypto wallets, LOLBin commands, mutex names, registry paths |
| **PE Anomaly Detection** | W^X violations, timestomping, checksum mismatches, ASLR/DEP disabled, non-standard entry point sections, TLS callbacks |
| **Resource Analysis** | High-entropy resource detection for embedded payloads |
| **Overlay Analysis** | Detection of data appended after PE structure |
| **Debug/PDB Analysis** | Flags suspicious development paths (Desktop, Temp, "malware", "rat", "crypter") |
| **Multi-Hash** | MD5, SHA1, SHA256, and SSDeep fuzzy hashing |

### Others

| Feature | Description |
|---|---|
| **Multi-threaded** | Configurable thread pool for scanning large directories |
| **ImpHash Clustering** | Groups files by import hash to identify variant families |
| **SSDeep Clustering** | Fuzzy hash similarity grouping to find near-duplicates |
| **YARA Generation** | Auto-generates hunting rules for flagged binaries |
| **External YARA Scanning** | Scan files against your existing YARA rule sets |
| **JSON Export** | Structured output ready for SIEM/SOAR ingestion (Splunk, Elastic, Sentinel) |
| **HTML Reports** | Shareable reports with statistics dashboard |
| **YAML Configuration** | Externalize all weights, thresholds, and patterns |
| **Rich Terminal UI** | Progress bars, colored tables, panels (graceful fallback to plain text) |
| **MZ Auto-Detection** | Scans extensionless PE files by checking magic bytes |

---

## Installation


### Minimum (2 dependencies)

```bash
git clone https://github.com/msdbg/ArtifactReaper.git
cd ArtifactReaper
pip install -r requirements.txt
```

## Basic Usage

```bash
# Scan a single file
python artifact_reaper.py suspicious.exe

# Scan a directory recursively
python artifact_reaper.py C:\Users\victim\AppData\

# Scan with all exports
python artifact_reaper.py ./samples/ --json report.json --html report.html --yara-out rules.yar
```

## All Options

```bash
usage: artifact_reaper.py [-h] [--json JSON_OUT] [--html HTML_OUT]
                          [--yara-out YARA_OUT] [--yara-rules YARA_RULES]
                          [--config CONFIG_PATH] [--threads N]
                          [--min-score N] [--no-color] [--verbose]
                          target

positional arguments:
  target                File or directory to scan

options:
  --json FILE           Export JSON report
  --html FILE           Export HTML report
  --yara-out FILE       Export auto-generated YARA rules
  --yara-rules FILE     Scan against external YARA rule file
  --config FILE         Load YAML configuration
  --threads N           Scanner threads (default: 4)
  --min-score N         Minimum risk score to display (default: 0)
  --no-color            Disable colored terminal output
  --verbose             Enable debug logging
```

## Examples

```bash
# Quick triage of a user's download folder
python artifact_reaper.py "C:\Users\msdbg\Downloads" --html ir_report.html --min-score 10

# Scan collected samples and generate YARA rules
python artifact_reaper.py /opt/malware_zoo/ --json hunt_results.json --yara-out hunt_rules.yar --threads 8

# Deep scan a single binary with verbose output
python artifact_reaper.py lockbit.exe --verbose

# Check build artifacts (non-zero exit if malicious found)
python artifact_reaper.py ./build/output/ --json scan.json --min-score 35 --no-color

# Use custom scoring config
python artifact_reaper.py ./samples/ --config strict_config.yaml
```
## Output Formats

### JSON
```bash
python artifact_reaper.py ./samples/ --json report.json
```
```json
{
  "tool": "ArtifactReaper v1.0",
  "scan_time": "2025-01-15T14:30:00",
  "statistics": {
    "total_scanned": 150,
    "malicious": 3,
    "suspicious": 12,
    "clean": 135
  },
  "imphash_clusters": {
    "a1b2c3d4...": ["variant1.exe", "variant2.exe"]
  },
  "results": [
    {
      "file": "payload.exe",
      "risk_score": 47,
      "verdict": "MALICIOUS",
      "hashes": { "sha256": "...", "md5": "...", "ssdeep": "..." },
      "mitre_techniques": ["T1055.001", "T1555", "T1622"],
      "capabilities": ["Process Injection", "Credential Access"],
      "suspicious_apis": [...],
      "warnings": [...]
    }
  ]
}
```
### HTML
```bash
python artifact_reaper.py ./samples/ --html report.html
```
![alt text](html-report.png)

### YARA

#### Auto-generates YARA rules for all files exceeding the suspicious threshold, using:

* Import hash matching
* Suspicious API string patterns
* Extracted IOCs (URLs, domains, mutex names)
* File size constraints

