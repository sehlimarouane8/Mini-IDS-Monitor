import time
import re
from collections import defaultdict

LOG_FILE = "auth.log"
THRESHOLD = 5

def monitor_logs():
    attempts = defaultdict(int)

    with open(LOG_FILE, "r") as file:
        for line in file:
            if "Failed password" in line:
                ip = re.findall(r"\d+\.\d+\.\d+\.\d+", line)
                if ip:
                    attempts[ip[0]] += 1

    print("⚠️ Suspicious activity detected:")
    for ip, count in attempts.items():
        if count >= THRESHOLD:
            print(f"{ip} -> {count} failed attempts")

if __name__ == "__main__":
    print("Mini IDS started...")
    time.sleep(2)
    monitor_logs()
