import re
from collections import defaultdict

def detect_failed_ips(log_lines, threshold=5):
    fail_count = defaultdict(int)
    result = set()
    pattern = re.compile(r"IP=([0-9.]+)\s+STATUS=FAIL")
    
    for line in log_lines:
        if not line:
            continue
        match = pattern.search(line)
        if match:
            ip = match.group(1)
            fail_count[ip] += 1
            if fail_count[ip] >= threshold:
                result.add(ip)
    return result
