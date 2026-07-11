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
    pass