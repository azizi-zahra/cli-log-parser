# Log Parser CLI & Visualizer

A fast, concurrent command-line tool suite to parse, analyze, and visualize large `access.log` files in the standard Combined Log Format.

## Features

- **Line-by-Line Concurrent Processing:** Reads the file lazily line-by-line and processes chunks concurrently using Python's `multiprocessing` pool.
- **Resilience:** Safely skips corrupted lines without crashing.
- **Reporting:** Outputs total requests, unique IPs, error rate (4xx/5xx), top endpoints, and a time-based histogram.
- **Compressed File Support:** Reads `.gz` files natively without manual extraction.
- **Suspicious Activity Detection:** Identifies potential brute-force attacks by tracking unresonable `401 Unauthorized` responses on the `/login` endpoint per IP address.
- **Automated Error Spike Detection:** Groups requests into 5-minute windows to automatically flag windows where the `5xx` error rate exceeds a 10% threshold.

## Execution Instructions

Ensure you have Python 3 installed.

### Running the Parser

Run the application against a `.log` or `.gz` file:

```bash
python log_parser.py path/to/access.log
python log_parser.py path/to/access.log.gz
```

`--top N` to limit the top endpoints output.

```bash
python log_parser.py path/to/access.log --top 5
```

### Running the Unit Tests

```bash
python log_parser.py --test
```

### Export JSON

```bash
python log_parser_bonus.py --json > report.json
```

## Core Architectural Choices

- **Producer-Consumer Concurrency:** To avoid loading huge files into memory, the file is read lazily by a generator and batched into chunks. These chunks are processed by a `multiprocessing.Pool`. We use `imap_unordered` because we don't care about the order chunks are completed in, making it highly efficient.
- **Local Aggregation:** Workers summarize their own chunk metrics (like endpoint counters and sets of IPs) *before* returning them to the main process. This drastically reduces Inter-Process Communication (IPC) overhead.
- **Extensibility:** To cleanly separate the CLI output formats, all metrics are aggregated globally and can optionally be serialized to standard JSON instead of text.

## Specific Issue Encountered & Resolution

**Issue:** Splitting string manipulation (`line.split()`) versus Regular Expressions for parsing the combined log format. 
Initially, naive splitting by space caused issues with malformed strings or spaces inside the user-agent string, leading to crashes when a line was corrupt.

**Resolution:** Instead of naive `split()`, I utilized a robust compiled Regular Expression (`LOG_PATTERN`) that matches the expected IP, date blocks, request line, and status fields while allowing trailing garbage. If `re.match()` fails, it safely increments a `corrupted_lines` counter. 