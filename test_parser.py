import pytest
from parser import detect_failed_ips

def test_detects_exactly_five_failed_attempts():
    logs = [
        "2025-01-10 10:00:01 IP=192.168.0.1 STATUS=FAIL",
        "2025-01-10 10:00:02 IP=192.168.0.1 STATUS=FAIL",
        "2025-01-10 10:00:03 IP=192.168.0.1 STATUS=FAIL",
        "2025-01-10 10:00:04 IP=192.168.0.1 STATUS=FAIL",
        "2025-01-10 10:00:05 IP=192.168.0.1 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == {"192.168.0.1"}

def test_does_not_detect_below_threshold():
    logs = [
        "2025-01-10 IP=192.168.0.2 STATUS=FAIL",
        "2025-01-10 IP=192.168.0.2 STATUS=FAIL",
        "2025-01-10 IP=192.168.0.2 STATUS=FAIL",
        "2025-01-10 IP=192.168.0.2 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == set()

def test_ignores_success_logins():
    logs = [
        "2025-01-10 IP=10.0.0.1 STATUS=FAIL",
        "2025-01-10 IP=10.0.0.1 STATUS=SUCCESS",
        "2025-01-10 IP=10.0.0.1 STATUS=FAIL",
        "2025-01-10 IP=10.0.0.1 STATUS=FAIL",
        "2025-01-10 IP=10.0.0.1 STATUS=FAIL",
        "2025-01-10 IP=10.0.0.1 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == {"10.0.0.1"}

def test_detects_multiple_ips():
    logs = [
        "2025-01-10 IP=1.1.1.1 STATUS=FAIL",
        "2025-01-10 IP=1.1.1.1 STATUS=FAIL",
        "2025-01-10 IP=1.1.1.1 STATUS=FAIL",
        "2025-01-10 IP=1.1.1.1 STATUS=FAIL",
        "2025-01-10 IP=1.1.1.1 STATUS=FAIL",
        "2025-01-10 IP=2.2.2.2 STATUS=FAIL",
        "2025-01-10 IP=2.2.2.2 STATUS=FAIL",
        "2025-01-10 IP=2.2.2.2 STATUS=FAIL",
        "2025-01-10 IP=2.2.2.2 STATUS=FAIL",
        "2025-01-10 IP=2.2.2.2 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == {"1.1.1.1", "2.2.2.2"}

def test_supports_custom_threshold():
    logs = [
        "2025-01-10 IP=9.9.9.9 STATUS=FAIL",
        "2025-01-10 IP=9.9.9.9 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs, threshold=2)
    assert result == {"9.9.9.9"}

def test_ignores_invalid_log_lines():
    logs = [
        "",
        "INVALID LINE",
        "2025-01-10 IP= STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == set()

def test_handles_empty_log_input():
    result = detect_failed_ips([])
    assert result == set()

def test_handles_mixed_timestamp_formats():
    logs = [
        "2025-01-10 10:00:01 IP=7.7.7.7 STATUS=FAIL",
        "2025-01-10T10:00:02Z IP=7.7.7.7 STATUS=FAIL",
        "2025-01-10 10:00:03+00:00 IP=7.7.7.7 STATUS=FAIL",
        "2025-01-10 10:00:04 IP=7.7.7.7 STATUS=FAIL",
        "2025-01-10 10:00:05 IP=7.7.7.7 STATUS=FAIL",
    ]
    result = detect_failed_ips(logs)
    assert result == {"7.7.7.7"}
