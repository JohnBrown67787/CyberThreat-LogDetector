import json
import re
from parser import detect_failed_ips

# Configuration
LOG_FILE = "sample_logs.txt"
OUTPUT_FILE = "flagged_IPs.json"
FAILED_LOGIN_THRESHOLD = 5

def main():
    try:
        # 1. Read log lines
        with open(LOG_FILE, "r") as f:
            log_lines = [line.strip() for line in f if line.strip()]
        
        # 2. Detect failed IPs using the parser logic
        detected_ips = detect_failed_ips(log_lines, threshold=FAILED_LOGIN_THRESHOLD)
        
        # 3. Map IPs to rules, count attempts, and track timestamps
        from collections import defaultdict
        fail_count = defaultdict(int)
        last_seen = {}
        
        # Regex to capture timestamp at start of line
        ts_pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")

        for line in log_lines:
            if "STATUS=FAIL" in line:
                for ip in detected_ips:
                    if f"IP={ip}" in line:
                        fail_count[ip] += 1
                        ts_match = ts_pattern.search(line)
                        if ts_match:
                            last_seen[ip] = ts_match.group(1)

        flagged_ips = []
        for ip in detected_ips:
            flagged_ips.append({
                "ip": ip,
                "failed_attempts": fail_count[ip],
                "last_seen": last_seen.get(ip, "Unknown"),
                "rule_triggered": f"REGEX_MATCH: {FAILED_LOGIN_THRESHOLD}+ failed login attempts"
            })

        # 4. Output to flagged_IPs.json
        with open(OUTPUT_FILE, "w") as f:
            json.dump(flagged_ips, f, indent=4)

        print(f"Analysis complete. {len(flagged_ips)} suspicious IPs flagged.")
        print(f"Results saved to {OUTPUT_FILE}")

    except FileNotFoundError:
        print(f"Error: {LOG_FILE} not found. Please create it first.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    main()


