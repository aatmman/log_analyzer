from rules import suspicious_query, is_bruteforce_window, detect_404_spikes
from datetime import datetime, timedelta

def test_suspicious_query():
    assert suspicious_query("/normal/path") == []
    assert suspicious_query("/path?q=UNION SELECT") == ["union\\s+select"]
    assert suspicious_query("/../../../etc/passwd") == ["\\.\\./"]
    assert suspicious_query("/path?x=<script>alert(1)") == ["<script"]
    assert suspicious_query("/path?x=<SCRIPT>alert(1)") == ["<script"]  # case insensitive
    assert suspicious_query(None) == []
    assert suspicious_query("") == []

def test_is_bruteforce_window():
    # Create sample entries for an IP
    base_time = datetime(2025, 11, 5, 10, 0, 0)
    entries = []
    
    # Add 5 failed logins within 2 minutes
    for i in range(5):
        entries.append({
            "time": base_time + timedelta(seconds=i*20),
            "status": 401,
            "url": "/login"
        })
    
    # Should detect with threshold=5
    assert is_bruteforce_window(entries, threshold=5, window_sec=300)
    # Should not detect with higher threshold
    assert not is_bruteforce_window(entries, threshold=6, window_sec=300)
    # Should not detect with smaller window
    assert not is_bruteforce_window(entries, threshold=5, window_sec=60)

def test_detect_404_spikes():
    base_time = datetime(2025, 11, 5, 10, 0, 0)
    entries = []
    
    # Add 3 404s to same endpoint within 1 minute
    for i in range(3):
        entries.append({
            "time": base_time + timedelta(seconds=i*20),
            "status": 404,
            "url": "/missing"
        })
    
    # Add some other status codes
    entries.append({
        "time": base_time,
        "status": 200,
        "url": "/found"
    })
    
    # Should detect with threshold=3
    spikes = detect_404_spikes(entries, threshold=3, window_sec=300)
    assert len(spikes) == 1
    assert spikes[0]["endpoint"] == "/missing"
    assert spikes[0]["max_404s_in_window"] == 3
    
    # Should not detect with higher threshold
    spikes = detect_404_spikes(entries, threshold=4, window_sec=300)
    assert len(spikes) == 0