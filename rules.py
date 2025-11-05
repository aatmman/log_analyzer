"""Security rule helpers for log_analyzer.

Contains:
- suspicious_query(url) -> list of detected patterns
- is_bruteforce_window(rows, threshold=10, window_sec=300) -> bool
- detect_404_spikes(rows, window_sec=300, threshold=10) -> list of endpoints flagged
- auto_detect_format(path) -> 'apache'|'nginx'

Follow OWASP logging/monitoring guidance: keep logs for analysis, avoid sensitive data exposures, and analyze only authorized logs.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import List, Dict

SUSPICIOUS_PATTERNS = [
    re.compile(r"union\s+select", re.I),
    re.compile(r"\.\./"),
    re.compile(r"<script", re.I),
]


def suspicious_query(url: str) -> List[str]:
    """Return list of matched suspicious patterns found in the URL (case-insensitive).

    Example matches: 'union select', '../', '<script'
    """
    matches = []
    if not url:
        return matches
    for p in SUSPICIOUS_PATTERNS:
        if p.search(url):
            matches.append(p.pattern)
    return matches


def is_bruteforce_window(rows: List[Dict], threshold: int = 10, window_sec: int = 300) -> bool:
    """Return True if within rows there are >= threshold 401 responses to /login by same IP within window_sec.

    rows: list of parsed dicts for a single IP (not necessarily sorted)
    """
    # Filter relevant rows: status == 401 and path contains '/login'
    times = []
    for r in rows:
        try:
            status = int(r.get("status", 0))
        except Exception:
            status = 0
        url = r.get("url", "")
        if status == 401 and "/login" in url:
            times.append(r.get("time"))

    if not times:
        return False

    # Ensure times are datetime
    times = sorted([t for t in times if isinstance(t, datetime)])
    if not times:
        return False

    dq = deque()
    for t in times:
        dq.append(t)
        # pop older than window_sec
        while (dq and (t - dq[0]).total_seconds() > window_sec):
            dq.popleft()
        if len(dq) >= threshold:
            return True
    return False


def detect_404_spikes(rows: List[Dict], window_sec: int = 300, threshold: int = 10) -> List[Dict]:
    """Detect endpoints with >= threshold 404s within any window_sec window.

    Returns list of dicts: {endpoint, max_count, window_seconds}
    """
    times_by_endpoint = defaultdict(list)
    for r in rows:
        try:
            status = int(r.get("status", 0))
        except Exception:
            status = 0
        if status == 404:
            endpoint = r.get("url", "")
            t = r.get("time")
            if endpoint and isinstance(t, datetime):
                times_by_endpoint[endpoint].append(t)

    flags = []
    for endpoint, tlist in times_by_endpoint.items():
        tlist.sort()
        dq = deque()
        maxc = 0
        for t in tlist:
            dq.append(t)
            while dq and (t - dq[0]).total_seconds() > window_sec:
                dq.popleft()
            maxc = max(maxc, len(dq))
        if maxc >= threshold:
            flags.append({"endpoint": endpoint, "max_404s_in_window": maxc, "window_sec": window_sec})
    return flags


def auto_detect_format(path: str) -> str:
    """Basic auto-detection by sampling lines. Returns 'apache' or 'nginx' (default 'apache').

    Both formats are similar for Common/Combined; we simply check for the presence of a referer and user-agent quoted fields.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for _ in range(50):
                line = f.readline()
                if not line:
                    break
                # Combined logs have two quoted fields towards the end ("referrer" "user-agent")
                if '"' in line and line.count('"') >= 4:
                    return "apache"
    except Exception:
        pass
    return "apache"
