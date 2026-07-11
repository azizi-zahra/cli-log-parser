import argparse
import gzip
import json
import unittest
import multiprocessing
import sys
import time
import re
from dataclasses import dataclass
from collections import Counter
from typing import Set

# Example line:
# 203.0.113.42 - - [01/Jun/2026:09:14:22 +0000] "GET /products/1877 HTTP/1.1" 200 5324 "-" "Mozilla/5.0 ..."
LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+'                 
    r'\S+\s+'
    r'\S+\s+'
    r'\[(?P<date>[^:]+):(?P<hour>\d{2}):(?P<minute>\d{2}):\d{2}\s+[^\]]+\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)' 
)

@dataclass
class ChunkMetrics:
    total_requests: int = 0
    corrupted_lines: int = 0
    ips: Set[str] = None
    endpoints: Counter = None
    errors_5xx: int = 0
    errors_4xx: int = 0
    hours: Counter = None
    login_401_ips: Counter = None
    window_requests: Counter = None
    window_5xx: Counter = None

    def __post_init__(self):
        if self.ips is None:
            self.ips = set()
        if self.endpoints is None:
            self.endpoints = Counter()
        if self.hours is None:
            self.hours = Counter()
        if self.login_401_ips is None:
            self.login_401_ips = Counter()
        if self.window_requests is None:
            self.window_requests = Counter()
        if self.window_5xx is None:
            self.window_5xx = Counter()

def get_window_key(date: str, hour: str, minute: str) -> str:
    """Rounds the minute down to the nearest 5 for a 5-minute window key."""
    min_int = int(minute)
    window_min = (min_int // 5) * 5
    return f"{date}:{hour}:{window_min:02d}"   

def chunk_generator(filepath: str, chunk_size: int = 10000):
    chunk = []

    is_gzipped = filepath.endswith('.gz')
    open_func = gzip.open if is_gzipped else open
    mode = 'rt' if is_gzipped else 'r'
    
    with open_func(filepath, mode) as f:
        for line in f:
            chunk.append(line)
            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []
    if chunk:
        yield chunk

def process_chunk(lines: list) -> ChunkMetrics:
    metrics = ChunkMetrics()
    for line in lines:
        line = line.strip()
        if not line:
            continue

        match = LOG_PATTERN.search(line)
        if not match:
            metrics.corrupted_lines += 1
            continue

        metrics.total_requests += 1

        ip = match.group("ip")
        if ip and ip != "-":
            metrics.ips.add(ip)

        path = None
        request = match.group("request")
        if request and request != "-":
            parts = request.split() # format is: "method path protocol"
            if len(parts) >= 2: 
                path = parts[1]
                metrics.endpoints[path] += 1

        status = match.group("status")

        # Detecting suspicious activintiy
        if path == "/login" and status == "401" and ip and ip != "-":
            metrics.login_401_ips[ip] += 1
            
        date = match.group("date")
        hour = match.group("hour")
        minute = match.group("minute")
    
        if hour:
            metrics.hours[hour] += 1

        # Error Spike Window Tracking
        if date and hour and minute:
            window_key = get_window_key(date, hour, minute)
            metrics.window_requests[window_key] += 1
            
            if status.startswith("5"):
                metrics.window_5xx[window_key] += 1
                
        if status.startswith("5"):
            metrics.errors_5xx += 1
        elif status.startswith("4"):
            metrics.errors_4xx += 1

    return metrics

def analyze_suspicious_activity(login_401_ips: Counter, threshold: int = 10):
    suspicious = {}
    for ip, count in login_401_ips.items():
        if count >= threshold:
            suspicious[ip] = count
    return suspicious

def detect_error_spikes(window_requests: Counter, window_5xx: Counter, threshold_pct: float = 10.0, min_requests: int = 50):
    spikes = []
    for window, requests in window_requests.items():
        if requests >= min_requests:
            errors = window_5xx.get(window, 0)
            err_pct = (errors / requests) * 100
            if err_pct >= threshold_pct:
                spikes.append({
                    "window": window,
                    "requests": requests,
                    "errors_5xx": errors,
                    "error_rate_pct": round(err_pct, 2)
                })
    return sorted(spikes, key=lambda x: x["window"])

class TestLogParser(unittest.TestCase):
    def test_valid_line(self):
        line = '203.0.113.42 - - [01/Jun/2026:09:14:22 +0000] "GET /products/1877 HTTP/1.1" 200 5324 "-" "Mozilla/5.0 ..."'
        metrics = process_chunk([line])
        self.assertEqual(metrics.total_requests, 1)
        self.assertEqual(metrics.corrupted_lines, 0)
        self.assertIn("203.0.113.42", metrics.ips)
        self.assertEqual(metrics.endpoints["/products/1877"], 1)

    def test_corrupted_line(self):
        line = '203.0.113.42 - - 01/Jun/2026:09:14:22 +0000] "/products/1877 HTTP/1.1" 200 5324 "-" "Mozilla/5.0 ..."'
        metrics = process_chunk([line])
        self.assertEqual(metrics.total_requests, 0)
        self.assertEqual(metrics.corrupted_lines, 1)
       
    def test_suspicious_activity(self):
        line = '1.2.3.4 - - [11/Jul/2026:21:17:22 +0000] "POST /login HTTP/1.1" 401 123 "-" "-"'
        metrics = process_chunk([line] * 15) # 15 failed logins
        suspicious = analyze_suspicious_activity(metrics.login_401_ips, threshold=10)
        self.assertIn("1.2.3.4", suspicious)
        self.assertEqual(suspicious["1.2.3.4"], 15)

    def test_error_spike(self):
        line_ok = '1.2.3.4 - - [11/Jul/2026:21:15:22 +0000] "GET / HTTP/1.1" 200 123 "-" "-"'
        line_err = '1.2.3.4 - - [11/Jul/2026:21:19:22 +0000] "GET / HTTP/1.1" 500 123 "-" "-"'
        metrics = process_chunk([line_ok] * 100 + [line_err] * 20)
        spikes = detect_error_spikes(metrics.window_requests, metrics.window_5xx, threshold_pct=10.0, min_requests=50)
        self.assertEqual(len(spikes), 1)
        self.assertEqual(spikes[0]["window"], "11/Jul/2026:21:15")

def main():
    parser = argparse.ArgumentParser(description="Access Log Parser CLI")
    parser.add_argument("filepath", help="Path to the access.log (or .gz) file")
    parser.add_argument("--top", type=int, default=10, help="Number of top endpoints to display")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    parser.add_argument("--test", action="store_true", help="Run self-tests and exit")
    args = parser.parse_args()

    if args.test:
        sys.argv = [sys.argv[0]] # clear args so unittest doesn't get confused
        unittest.main()
        return

    if not args.filepath:
        parser.print_help()
        sys.exit(1)

    start_time = time.time()

    global_metrics = ChunkMetrics()
    
    pool_size = multiprocessing.cpu_count()

    try:   
        with multiprocessing.Pool(processes=pool_size) as pool:
            results = pool.imap_unordered(process_chunk, chunk_generator(args.filepath))

            for chunk_metrics in results:
                global_metrics.total_requests += chunk_metrics.total_requests
                global_metrics.corrupted_lines += chunk_metrics.corrupted_lines
                global_metrics.ips.update(chunk_metrics.ips)
                global_metrics.endpoints.update(chunk_metrics.endpoints)
                global_metrics.errors_5xx += chunk_metrics.errors_5xx
                global_metrics.errors_4xx += chunk_metrics.errors_4xx
                global_metrics.hours.update(chunk_metrics.hours)
                global_metrics.login_401_ips.update(chunk_metrics.login_401_ips)
                global_metrics.window_requests.update(chunk_metrics.window_requests)
                global_metrics.window_5xx.update(chunk_metrics.window_5xx)
    except FileNotFoundError:
        print(f"Error: file '{args.filepath}' not found.", file=sys.stderr)
        sys.exit(1)
    
    execution_time = time.time() - start_time

    total_errors = global_metrics.errors_5xx + global_metrics.errors_4xx
    error_rate = (total_errors / global_metrics.total_requests * 100) if global_metrics.total_requests > 0 else 0
    
    suspicious_ips = analyze_suspicious_activity(global_metrics.login_401_ips)
    spikes = detect_error_spikes(global_metrics.window_requests, global_metrics.window_5xx)

    if args.json:
        report = {
            "execution_time_seconds": execution_time,
            "total_requests": global_metrics.total_requests,
            "corrupted_lines": global_metrics.corrupted_lines,
            "unique_ips": len(global_metrics.ips),
            "error_rate_pct": error_rate,
            "status_codes": {
                "4xx": global_metrics.errors_4xx,
                "5xx": global_metrics.errors_5xx,
                "other": global_metrics.total_requests - total_errors
            },
            "top_endpoints": dict(global_metrics.endpoints.most_common(args.top)),
            "time_distribution": dict(sorted(global_metrics.hours.items())),
            "suspicious_activity": suspicious_ips,
            "error_spikes": spikes
        }
        print(json.dumps(report, indent=2))
        return

    print("=" * 60)
    print("ACCESS LOG REPORT")
    print("=" * 60)
    print(f"Total valid requests:    {global_metrics.total_requests}")
    print(f"Corrupted/skipped lines: {global_metrics.corrupted_lines}")
    print(f"Unique IP addresses:     {len(global_metrics.ips)}")
    print(f"Error rate (4xx/5xx):    {error_rate:.2f}%")
    print("-" * 60)

    print(f"Top {args.top} highest-traffic endpoints:")
    for path, count in global_metrics.endpoints.most_common(args.top):
       print(f"  {path}: {count} requests") 
    print("-" * 60)
    
    print("Suspicious Activity (Potential Brute-force):")
    if suspicious_ips:
        for ip, count in suspicious_ips.items():
            print(f"  [WARNING] IP {ip} had {count} 401s on /login")
    else:
        print("  None detected.")
    print("-" * 60)
    
    print("Automated Error Spike Detection (5-min windows):")
    if spikes:
        for s in spikes:
            print(f"  [ALERT] Window {s['window']} -> {s['error_rate_pct']}% error rate ({s['errors_5xx']} 5xx errors / {s['requests']} reqs)")
    else:
        print("  No significant 5xx spikes detected.")
    print("-" * 60)

    print("Time Distribution (Requests per Hour):")
    max_requests_hour = max(global_metrics.hours.values(), default=1)
    
    for hour in sorted(global_metrics.hours.keys()):
        count = global_metrics.hours[hour]
        bar_len = int((count / max_requests_hour) * 20)
        bar = "#" * bar_len
        print(f"  {hour}:00 - {hour}:59 | {count:<8} {bar}")
        
    print("=" * 60)
    print(f"Execution time: {execution_time:.2f} seconds")

if __name__ == "__main__":
    main()