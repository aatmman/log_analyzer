import datetime
from report import parse_line

def test_parse_line_combined():
    line = '127.0.0.1 - - [05/Nov/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
    result = parse_line(line)
    assert result is not None
    assert result["ip"] == "127.0.0.1"
    assert result["method"] == "GET"
    assert result["url"] == "/index.html"
    assert result["proto"] == "HTTP/1.1"
    assert result["status"] == 200
    assert result["size"] == 512
    assert result["referrer"] == "-"
    assert result["user_agent"] == "Mozilla/5.0"
    assert isinstance(result["time"], datetime.datetime)
    assert result["time"].strftime("%Y-%m-%d %H:%M:%S%z") == "2025-11-05 10:00:01+0000"

def test_parse_line_with_quotes():
    line = '198.51.100.16 - - [05/Nov/2025:10:09:02 +0000] "GET /profile?name=<script>alert(1)</script> HTTP/1.1" 200 300 "-" "Mozilla/5.0"'
    result = parse_line(line)
    assert result is not None
    assert result["url"] == "/profile?name=<script>alert(1)</script>"
    assert result["status"] == 200

def test_parse_line_invalid():
    line = 'invalid log line'
    result = parse_line(line)
    assert result is None

def test_parse_line_empty():
    result = parse_line("")
    assert result is None

def test_parse_line_size_dash():
    # Test that size "-" becomes 0
    line = '127.0.0.1 - - [05/Nov/2025:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 - "-" "Mozilla/5.0"'
    result = parse_line(line)
    assert result is not None
    assert result["size"] == 0