import socket
import json
import re
import math
import sys

# --- CONFIGURATION: KNOWN ATTACK SIGNATURES ---
ATTACK_PATTERNS = [
    r"(?i)(union\s+select|select\s+.*\s+from)",  # SQL Injection
    r"(?i)(<script>|javascript:|onerror=)",      # XSS
    r"(?i)(\.\./\.\./|/etc/passwd|c:\\windows)", # Path Traversal
    r"(?i)(cmd\.exe|/bin/sh|bash\s+-i)",         # Command Injection
    r"(?i)(1=1|' OR '1'='1)",                    # Basic SQLi Auth Bypass
]

COMPILED_PATTERNS = [re.compile(p) for p in ATTACK_PATTERNS]

def calculate_entropy(text):
    """
    Calculates Shannon Entropy to detect random/encrypted payloads.
    """
    if not text:
        return 0
    prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
    entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy

def print_alert(alert_type, details, full_log):
    """
    Pretty-prints the full anomaly details.
    """
    print("\n" + "="*60, flush=True)
    print(f"🚨 FINAL ANOMALY DETECTED: {alert_type}", flush=True)
    print("="*60, flush=True)
    print(f"👉 Detection Reason: {details}", flush=True)
    print("-" * 60, flush=True)
    print("📄 FULL LOG DETAILS:", flush=True)
    print(json.dumps(full_log, indent=4), flush=True) # Pretty print the JSON
    print("="*60 + "\n", flush=True)

def analyze_log(log_entry):
    path = log_entry.get('path', '')
    payload = log_entry.get('payload', '') 
    message = log_entry.get('message', '')  # <--- ADD THIS

    # Combine ALL fields to catch attacks anywhere
    combined_text = f"{path} {payload} {message}" 
    
    # ... rest of the code is the same ...
    # 1. Regex Scan (Known Signatures)
    for i, pattern in enumerate(COMPILED_PATTERNS):
        if pattern.search(combined_text):
            print_alert("KNOWN ATTACK SIGNATURE", f"Matched Pattern: {ATTACK_PATTERNS[i]}", log_entry)
            return # Stop after first match

    # 2. Entropy Scan (Unknown/Obfuscated Attacks)
    entropy_score = calculate_entropy(combined_text)
    
    # Threshold Tuning:
    # - Normal English/URLs: 3.5 - 4.4
    # - High Entropy (Encrypted/Compressed/Shellcode): > 4.6
    if entropy_score > 4.6 and len(combined_text) > 40:
        print_alert("HIGH ENTROPY ANOMALY", f"Entropy Score: {entropy_score:.2f} (Suspicious Randomness)", log_entry)
        return

    # 3. Status Code Check (Optional: Catch Server Crashes)
    # We treat 500 errors as operational anomalies, not necessarily attacks
    status = int(log_entry.get('status', 0))
    if status >= 500:
         print(f"[Warning] Operational Anomaly (Status {status}): {path}", flush=True)

def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(('0.0.0.0', 9000))
    server_socket.listen(1)
    print("✅ Fast Analyzer (Regex+Entropy) listening on port 9000...", flush=True)

    while True:
        try:
            conn, addr = server_socket.accept()
            with conn:
                buffer = ""
                while True:
                    data = conn.recv(1024)
                    if not data:
                        break
                    buffer += data.decode('utf-8')
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        if line.strip():
                            try:
                                log_entry = json.loads(line)
                                # Filter: Only analyze errors or non-200 OK traffic to save CPU
                                status = int(log_entry.get('status', 0))
                                if status != 200: 
                                    analyze_log(log_entry)
                            except json.JSONDecodeError:
                                print(f"Error parsing JSON: {line}", flush=True)
        except Exception as e:
            print(f"Server Error: {e}", flush=True)

if __name__ == "__main__":
    start_server()