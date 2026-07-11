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

    print(f"file path: {args.filepath}")

if __name__ == "__main__":
    main()