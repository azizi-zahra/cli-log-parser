import argparse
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
    r'\[(?P<date>[^:]+):(?P<hour>\d{2}):\d{2}:\d{2}\s+[^\]]+\]\s+'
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
    errors: int = 0
    hours: Counter = None

    def __post_init__(self):
        if self.ips is None:
            self.ips = set()
        if self.endpoints is None:
            self.endpoints = Counter()
        if self.hours is None:
            self.hours = Counter()

def chunk_generator(filepath: str, chunk_size: int = 10000):
    chunk = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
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

        request = match.group("request")
        if request and request != "-":
            parts = request.split() # format is: "method path protocol"
            if len(parts) >= 2: 
                metrics.endpoints[parts[1]] += 1

        status = match.group("status")
        if status and status.startswith(("4", "5")):
            metrics.errors += 1
            
        hour = match.group("hour")
        if hour:
            metrics.hours[hour] += 1

    return metrics

def main():
    parser = argparse.ArgumentParser(description="Access Log Parser CLI")
    parser.add_argument("filepath", help="Path to the access log file")
    args = parser.parse_args()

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
                global_metrics.errors += chunk_metrics.errors
                global_metrics.hours.update(chunk_metrics.hours)
    except FileNotFoundError:
        print(f"Error: file '{args.filepath}' not found.", file=sys.stderr)
        sys.exit(1)
    
    execution_time = time.time() - start_time

    print("=" * 50)
    print("ACCESS LOG REPORT")
    print("=" * 50)
    print(f"Total valid requests: {global_metrics.total_requests}")
    print(f"Corrupted lines: {global_metrics.corrupted_lines}")
    print(f"Unique IP addresses: {len(global_metrics.ips)}")
    
    error_rate = 0.0
    if global_metrics.total_requests > 0:
        error_rate = (global_metrics.errors / global_metrics.total_requests) * 100
    print(f"Error rate (4xx/5xx): {error_rate:.2f}%")
    print("-" * 50)
    
    print("Top 10 highest-traffic endpoints:")
    for path, count in global_metrics.endpoints.most_common(10):
        print(f"  {path}: {count} requests")
    print("-" * 50)
    
    print("Time Distribution (Requests per Hour):")
    max_requests_hour = max(global_metrics.hours.values(), default=1)
    
    for hour in sorted(global_metrics.hours.keys()):
        count = global_metrics.hours[hour]
        bar_len = int((count / max_requests_hour) * 20)
        bar = "#" * bar_len
        print(f"  {hour}:00 - {hour}:59 | {count:<8} {bar}")
        
    print("=" * 50)
    print(f"Execution time: {execution_time:.2f} seconds")

if __name__ == "__main__":
    main()