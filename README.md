# Log Parser CLI & Visualizer

A fast, concurrent command-line tool suite to parse, analyze, and visualize large `access.log` files in the standard Combined Log Format.

## Features

- **Line-by-Line Concurrent Processing:** Reads the file lazily line-by-line and processes chunks concurrently using Python's `multiprocessing` pool.
- **Resilience:** Safely skips corrupted lines without crashing.
- **Reporting:** Outputs total requests, unique IPs, error rate (4xx/5xx), top endpoints, and a time-based histogram.


## Execution Instructions

Ensure you have Python 3 installed.

### Running the Parser

Run the application against a `.log` file:

```bash
python log_parser.py path/to/access.log
```

## Core Architectural Choices

- **Producer-Consumer Concurrency:** To avoid loading huge files into memory, the file is read lazily by a generator and batched into chunks. These chunks are processed by a `multiprocessing.Pool`. We use `imap_unordered` because we don't care about the order chunks are completed in, making it highly efficient.
- **Local Aggregation:** Workers summarize their own chunk metrics (like endpoint counters and sets of IPs) *before* returning them to the main process. This drastically reduces Inter-Process Communication (IPC) overhead.

## Specific Issue Encountered & Resolution

**Issue:** Splitting string manipulation (`line.split()`) versus Regular Expressions for parsing the combined log format. 
Initially, naive splitting by space caused issues with malformed strings or spaces inside the user-agent string, leading to crashes when a line was corrupt.

**Resolution:** Instead of naive `split()`, I utilized a robust compiled Regular Expression (`LOG_PATTERN`) that matches the expected IP, date blocks, request line, and status fields while allowing trailing garbage. If `re.match()` fails, it safely increments a `corrupted_lines` counter. 