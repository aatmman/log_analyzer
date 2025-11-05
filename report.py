"""Parsing and reporting helpers for log_analyzer.

Provides parse_log_file and summarize functions.
"""
from __future__ import annotations

import re
from datetime import datetime
from collections import Counter, defaultdict
from typing import List, Dict, Tuple, Optional

# Regex to parse Apache/Nginx Combined Log Format (common + referer + user agent)
COMBINED_REGEX = re.compile(
    r'(?P<ip>\S+) '                                   # remote host
    r'(?P<ident>\S+) '                                # ident
    r'(?P<auth>\S+) '                                 # authentication
    r'\[(?P<time>[^\]]+)\] '                        # time
    r'"(?P<request>[^"]*)" '                        # request line
    r'(?P<status>\d{3}) '                             # status
    r'(?P<size>\S+)'                                  # size
    r'(?: "(?P<referrer>[^"]*)")?'                  # referrer (optional)
    r'(?: "(?P<agent>[^"]*)")?'                     # user agent (optional)
)


def _parse_request(request: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not request:
        return None, None, None
    parts = request.split()
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1], None
    return None, request, None


def _parse_time(timestr: str) -> Optional[datetime]:
    # Expected format: 10/Oct/2000:13:55:36 -0700
    try:
        return datetime.strptime(timestr, "%d/%b/%Y:%H:%M:%S %z")
    except Exception:
        return None


def parse_line(line: str) -> Optional[Dict]:
    m = COMBINED_REGEX.match(line.strip())
    if not m:
        return None
    gd = m.groupdict()
    method, url, proto = _parse_request(gd.get("request", ""))
    t = _parse_time(gd.get("time", ""))

    size = gd.get("size")
    if size == "-":
        size_val = 0
    else:
        try:
            size_val = int(size)
        except Exception:
            size_val = 0

    parsed = {
        "ip": gd.get("ip"),
        "time": t,
        "method": method,
        "url": url,
        "proto": proto,
        "status": int(gd.get("status") or 0),
        "size": size_val,
        "referrer": gd.get("referrer") or "",
        "user_agent": gd.get("agent") or "",
    }
    return parsed


def parse_log_file(path: str, fmt: str = "apache") -> List[Dict]:
    rows = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            p = parse_line(line)
            if p:
                rows.append(p)
    return rows


def summarize(rows: List[Dict], top_n: int = 20) -> Dict:
    ips = Counter()
    endpoints = Counter()
    status = Counter()
    rpm = Counter()  # requests per minute, key is iso minute

    for r in rows:
        ips[r.get("ip")] += 1
        url = r.get("url") or ""
        endpoints[url] += 1
        status[str(r.get("status"))] += 1
        t = r.get("time")
        if t is not None:
            key = t.strftime("%Y-%m-%dT%H:%M")
            rpm[key] += 1

    top_ips = ips.most_common(top_n)
    top_endpoints = endpoints.most_common(top_n)

    return {
        "total_requests": len(rows),
        "top_ips": top_ips,
        "top_endpoints": top_endpoints,
        "status_counts": dict(status),
        "requests_per_minute": dict(rpm),
    }
