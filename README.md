
# SQL Injection Scanner

A powerful, modular, and configurable SQL Injection (SQLi) vulnerability scanner written in Python. It automates the discovery of web endpoints and tests them against a battery of SQLi techniques with intelligent detection and reporting.
## Features

- **🔍 Smart Crawling**: Discovers endpoints from links, forms (GET/POST), hidden inputs, and inline JavaScript.
- **🧪 Multi-Technique Testing**:
  - **Error-Based**: Detects database errors in responses.
  - **Boolean-Based**: Identifies logical differences between true/false conditions.
  - **Blind (Fingerprint)**: Advanced heuristic analysis using content fingerprinting and similarity scoring.
  - **Time-Based**: Confirms vulnerabilities with response delay injections.
  - **Union-Based**: Attempts data extraction via `UNION SELECT` with unique random markers.
- **⚙️ Flexible Configuration**: Choose specific techniques, enable fast mode, or dive deep with strong blind detection.
- **📊 Professional Reporting**: Generate detailed findings in JSON, CSV, and styled HTML formats.
- **🎯 Confidence Scoring**: Findings are tagged with `low`, `medium`, or `high` confidence to prioritize manual verification.
- **🧹 Intelligent Deduplication**: Normalizes URLs and parameters to avoid testing the same endpoint twice.
## Installation

1.  **Clone the repository**:
    ```bash
    git clone <your-repo-url>
    cd sqli-scanner
    ```

2.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```


## Usage

The scanner operates in two primary modes: **Manual** (specify parameters) and **Crawl** (automatically discover parameters).

### Basic Manual Scan
Test a specific URL with known parameters.

```bash
# Test GET parameters
python sqli_scanner.py http://example.com/vuln.php --get id user --value 1
```

```bash
# Test POST parameters
python sqli_scanner.py http://example.com/login.php --post username password --value test
```

```bash
# Crawl the site with a depth of 2 and test everything found
python sqli_scanner.py http://example.com/ --crawl --crawl-depth 2
```

```bash
# Run a fast crawl (skips time-based tests)
python sqli_scanner.py http://example.com/ --crawl --fast
```

```bash
# Use advanced blind SQLi detection during the crawl
python sqli_scanner.py http://example.com/ --crawl --blind-strong
```

## Advanced Options

```bash
# Use a custom user-agent and session cookies
python sqli_scanner.py http://example.com/ --crawl --user-agent "Mozilla/5.0 (Legit Browser)" --cookie "session=abc123; PHPSESSID=def456"
```

```bash
# Add custom headers (e.g., for authentication)
python sqli_scanner.py http://example.com/ --crawl --header "Authorization: Bearer token123" --header "X-Custom-Header: value"
```

```bash
# Run only specific techniques (comma-separated, no spaces)
python sqli_scanner.py http://example.com/ --crawl --techniques error,union
```

```bash
# Generate all report formats with a custom filename
python sqli_scanner.py http://example.com/ --crawl --json --csv --html --out-prefix my_scan_results
```


## Full Option Reference
| Argument | Description | Default |
| :--- | :--- | :--- |
| `url` | Target URL to scan. | (Required) |
| `--get` | List of GET parameter names to test. | `None` |
| `--post` | List of POST parameter names to test. | `None` |
| `--value` | Default value for non-injected parameters. | `"test"` |
| `--timeout` | HTTP request timeout in seconds. | `8` |
| `--delay-threshold` | Delay time for time-based payloads. | `5` |
| `--user-agent` | Custom User-Agent string. | `` |
| `--cookie` | Set a cookie (`name=value`). Can be used multiple times. | `[]` |
| `--header` | Add a custom header (`Name: Value`). Can be used multiple times. | `[]` |
| `--json` | Output report in JSON format. | `False` |
| `--csv` | Output report in CSV format. | `False` |
| `--html` | Output report in HTML format. | `False` |
| `--out-prefix` | Custom prefix for output report filenames. | `sqli_{host}_{timestamp}` |
| `--crawl` | Enable crawler to discover endpoints. | `False` |
| `--crawl-depth` | Maximum depth for the crawler. | `2` |
| `--no-dedup` | Disable endpoint deduplication. | `False` (dedup on) |
| `--fast` | Skip time-based tests and reduce union payloads. | `False` |
| `--blind-strong` | Enable advanced blind SQLi fingerprinting. | `False` |
| `--techniques` | Comma-separated list of techniques to run: `error`,`boolean`,`blind`,`time`,`union`. | All non-time if `--fast`, else all. |


