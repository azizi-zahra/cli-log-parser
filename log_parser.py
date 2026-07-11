import re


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