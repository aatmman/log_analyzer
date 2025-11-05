# log_analyzer

CLI Web Server Log Analyzer — actionable Apache/Nginx security insights from access logs.

## Overview
`log_analyzer` parses web server access logs (Common/Combined) and produces:
- Request summaries (top IPs/endpoints, status distribution, requests per minute)
- Lightweight security insights (basic brute-force bursts, 404 spikes, and suspicious query hints)
- Machine-readable outputs (JSON summary) and tabular datasets (CSV of parsed rows)

## Features
- Parse Apache/Nginx access logs (Common/Combined)
- Extract fields: ip, time, method, url, proto, status, size, referrer, user agent
- Summaries: top IPs, top endpoints, status code counts, requests per minute
- Security flags: brute-force to `/login`, 404 spikes, suspicious queries (e.g., UNION SELECT, `../`, `<script`)
- Outputs: JSON summary or CSV of parsed rows

## Installation
You can run the script directly or install the CLI locally.

### Option A — Run without install
```powershell
cd "C:\Users\Aatmman C Patil\Desktop\cyber project\log_analyzer"
python analyzer.py --log sample_logs\access.log --out report.json --top 20
python analyzer.py --log sample_logs\access.log --out parsed.csv
```

### Option B — Install editable CLI (recommended for repeated use)
```powershell
cd "C:\Users\Aatmman C Patil\Desktop\cyber project\log_analyzer"
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e .

# Now the console command is available in the virtual environment
log-analyzer --log sample_logs\access.log --out report.json --top 20
log-analyzer --log sample_logs\access.log --out parsed.csv
```

> Note: `--log` expects a file path (e.g., `sample_logs/access.log`), not a directory.

## Quick Start
- JSON summary (includes security flags):
```powershell
log-analyzer --log sample_logs\access.log --out report.json --top 20
```

- CSV of parsed rows:
```powershell
log-analyzer --log sample_logs\access.log --out parsed.csv
```

## Usage
```text
usage: analyzer.py [-h] --log LOG --out OUT [--top TOP]
                   [--format {apache,nginx}] [--config CONFIG]
                   [--bf-threshold BF_THRESHOLD] [--bf-window BF_WINDOW]
                   [--nf404-threshold NF404_THRESHOLD] [--nf404-window NF404_WINDOW]
```

### Common flags
- `--top` Top-N for IPs and endpoints (default: 20)
- `--format` Force `apache` or `nginx` (otherwise auto-detected)
- `--config` Path to a JSON config file
- `--bf-threshold`, `--bf-window` Configure brute-force detection
- `--nf404-threshold`, `--nf404-window` Configure 404 spike detection

## Configuration
You can configure thresholds via CLI or a JSON file.

### Config via file (default `config.json` in package directory or pass `--config`)
```json
{
  "brute_force": {
    "threshold": 10,
    "window_seconds": 300
  },
  "not_found": {
    "threshold": 10,
    "window_seconds": 300
  }
}
```

### Example with overrides
```powershell
log-analyzer --log sample_logs\access.log --out report.json \
  --bf-threshold 5 --bf-window 300 --nf404-threshold 2 --nf404-window 300
```

## Outputs
- `report.json` — summary plus security findings
- `parsed.csv` — one row per parsed request

## Log format notes
- Expects Common/Combined log formats; timestamps like `10/Oct/2000:13:55:36 -0700` parsed via `%d/%b/%Y:%H:%M:%S %z`
- Lines that do not match the expected format are skipped

## Project structure
- `analyzer.py` — CLI entrypoint
- `rules.py` — security helper functions and detectors
- `report.py` — parsing and summary helpers
- `sample_logs/access.log` — synthetic sample log
- `tests/` — unit tests for parser and rules

## Development
```powershell
cd "C:\Users\Aatmman C Patil\Desktop\cyber project\log_analyzer"
.venv\Scripts\Activate.ps1
python -m pip install -e .[dev]
pytest -q
```

## Security & Ethics
Analyze only logs you are authorized to access. Keep analysis outputs secure and avoid exfiltrating sensitive data. This is a learning-oriented utility and not a replacement for a full SIEM or production monitoring stack.

## License
MIT — see the project metadata.
