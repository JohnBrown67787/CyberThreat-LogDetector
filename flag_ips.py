import json

# Example parsed IPs input: mapping IP -> list of events
# Replace this with your actual parsed IPs from first task
parsed_ips = {
    "192.168.0.1": ["FAIL", "FAIL", "FAIL"],
    "10.0.0.1": ["FAIL", "SUCCESS", "FAIL"],
    "1.1.1.1": ["FAIL", "FAIL", "FAIL"]
}

# Detection rule: flag IPs with 3+ failed logins
FAILED_LOGIN_THRESHOLD = 3

flagged_ips = []

for ip, events in parsed_ips.items():
    fail_count = events.count("FAIL")
    if fail_count >= FAILED_LOGIN_THRESHOLD:
        flagged_ips.append({
            "ip": ip,
            "failed_attempts": fail_count,
            "rule_triggered": f"{FAILED_LOGIN_THRESHOLD}+ failed logins"
        })

# Output to flagged_IPs.json
with open("flagged_IPs.json", "w") as f:
    json.dump(flagged_ips, f, indent=4)

print(f"{len(flagged_ips)} IPs flagged. Output saved to flagged_IPs.json")
