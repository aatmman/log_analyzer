#!/usr/bin/env python3
"""CLI entrypoint for the log_analyzer project.

Usage examples:
  python analyzer.py --log sample_logs/access.log --out report.json --top 20
  python analyzer.py --log sample_logs/access.log --out parsed.csv

"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import List, Dict, Optional

from rules import suspicious_query, is_bruteforce_window, detect_404_spikes, auto_detect_format
from report import summarize, parse_log_file


def write_json(out_path: str, summary: Dict):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, default=str)


def write_csv(out_path: str, rows: List[Dict]):
    fieldnames = ["ip", "time", "method", "url", "proto", "status", "size", "referrer", "user_agent"]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            out = {k: r.get(k, "") for k in fieldnames}
            writer.writerow(out)


def load_config(config_path: str) -> Dict:
    """Load config.json if it exists, otherwise return defaults."""
    try:
        with open(config_path) as f:
            return json.load(f)
    except Exception:
        return {
            "brute_force": {"threshold": 10, "window_seconds": 300},
            "not_found": {"threshold": 10, "window_seconds": 300}
        }

def main(argv: Optional[List[str]] = None):
    parser = argparse.ArgumentParser(description="CLI Web Server Log Analyzer — Apache/Nginx Security Insights")
    parser.add_argument("--log", required=True, help="Path to access log")
    parser.add_argument("--out", required=True, help="Output file. .json for summary, .csv for parsed rows")
    parser.add_argument("--top", type=int, default=20, help="Top N for IPs/endpoints")
    parser.add_argument("--format", choices=["apache", "nginx"], help="Force log format")
    parser.add_argument("--config", help="Path to config.json")
    parser.add_argument("--bf-threshold", type=int, help="Brute-force threshold: number of 401s to /login")
    parser.add_argument("--bf-window", type=int, help="Brute-force window in seconds")
    parser.add_argument("--nf404-threshold", type=int, help="404 spike threshold per endpoint in window")
    parser.add_argument("--nf404-window", type=int, help="404 spike window in seconds")

    args = parser.parse_args(argv)

    # Load config and override with CLI args
    config_path = args.config or os.path.join(os.path.dirname(__file__), "config.json")
    config = load_config(config_path)
    
    bf_threshold = args.bf_threshold if args.bf_threshold is not None else config["brute_force"]["threshold"]
    bf_window = args.bf_window if args.bf_window is not None else config["brute_force"]["window_seconds"]
    nf404_threshold = args.nf404_threshold if args.nf404_threshold is not None else config["not_found"]["threshold"]
    nf404_window = args.nf404_window if args.nf404_window is not None else config["not_found"]["window_seconds"]
    
    log_path = args.log
    if not os.path.exists(log_path):
        print(f"Log file not found: {log_path}")
        sys.exit(2)

    fmt = args.format
    if fmt is None:
        fmt = auto_detect_format(log_path)
        print(f"Auto-detected format: {fmt}")

    rows = parse_log_file(log_path, fmt=fmt)

    summary = summarize(rows, top_n=args.top)

    # Security detectors
    # Brute-force detection for /login (group rows by IP first)
    bruteforce_flags = []
    by_ip = {}
    for r in rows:
        by_ip.setdefault(r["ip"], []).append(r)

    for ip, entries in by_ip.items():
        if is_bruteforce_window(entries, threshold=bf_threshold, window_sec=bf_window):
            bruteforce_flags.append({
                "ip": ip,
                "reason": f">={bf_threshold} 401s to /login within {bf_window} seconds",
            })

    # 404 spikes
    spikes = detect_404_spikes(rows, window_sec=nf404_window, threshold=nf404_threshold)

    # Suspicious queries
    susp = []
    for r in rows:
        s = suspicious_query(r.get("url", ""))
        if s:
            susp.append({"ip": r.get("ip"), "time": r.get("time"), "url": r.get("url"), "matches": s})

    security = {
        "bruteforce": bruteforce_flags,
        "404_spikes": spikes,
        "suspicious_queries": susp,
    }

    out_path = args.out
    if out_path.lower().endswith(".json"):
        out_obj = {"summary": summary, "security": security}
        write_json(out_path, out_obj)
        print(f"Wrote JSON summary to {out_path}")
    elif out_path.lower().endswith(".csv"):
        write_csv(out_path, rows)
        print(f"Wrote parsed rows to {out_path}")
    else:
        print("Unsupported --out extension. Use .json or .csv")
        sys.exit(3)


if __name__ == "__main__":
    main()
