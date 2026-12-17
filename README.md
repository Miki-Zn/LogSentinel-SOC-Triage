# LogSentinel SOC Triage · v1.0.0

A Python 3.11+ command-line tool for reviewing exported SSH and web access logs. Start with **demo.cmd** on Windows with Python installed, or run the demo command below. It uses fictional devices, synthetic logs and no network connection.

## Problem & use case

A shift analyst needs to know which clients generated unusual activity, whether an authentication succeeded after repeated failures, and which original records to review. LogSentinel combines exported files from one investigation, sorts records by client and UTC time, and writes a Markdown brief and a complete JSON result. It never connects to a monitored host, changes access controls or blocks a client. A finding is a lead for human review.

## Quick demo

Extract the entire archive. In the project directory, use Python 3.11 or later. On Windows the examples use the Python launcher. On other platforms replace `py -3` with `python3`.

```powershell
py -3 -m logsentinel --auth-log tests/fixtures/auth.log --web-log tests/fixtures/nginx_access.log --year 2026 --raw-evidence --output-dir reports/demo
```

Expect 27 parsed lines, one deliberately damaged record and five alerts. The two addresses in the table are from documentation ranges. No API credentials, capture driver or third-party packages are needed for this particular command. Each run needs fresh output filenames. The Windows launcher chooses a new directory and opens it after a successful run.

## Detection matrix

| Rule | Input | Trigger per client | Priority |
|---|---|---|---|
| SSH-01 | OpenSSH | More than 10 failure records in 300 s | MEDIUM |
| SSH-01 | OpenSSH | More than 20 failures or more than 5 distinct account names in 300 s | HIGH |
| SSH-02 | OpenSSH | First accepted password or public key on any account within 900 s of the last qualifying failure | CRITICAL |
| WEB-01 | Combined | More than 10 responses with status 403 or 404 in 60 s | MEDIUM |
| WEB-01 | Combined | Sensitive path, traversal indicator or suspicious query pattern | HIGH |
| WEB-02 | Combined | User-Agent matches sqlmap, nikto, dirbuster, gobuster, masscan or nuclei | HIGH |

Window boundaries include the last second. Repeated threshold alerts are suppressed until activity falls back or severity increases. A successful login resets the SSH episode. Failed password and invalid user records both count. Some servers emit both for one attempt, so the count represents log records. A closed connection alone is context. Only one WEB-01 alert is emitted per line. A matching agent may also trigger WEB-02. Query patterns are heuristics, and a client can supply an arbitrary User-Agent.

## Setup & configuration

For tests, YAML overrides, optional lookups and installation, create a private environment.

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m pip install .
.venv\Scripts\logsentinel --help
```

On Linux and macOS use `.venv/bin/python` and `.venv/bin/logsentinel`. The source tree includes `settings.example.yaml`. Pass `--config settings.example.yaml` to apply it. Override any subset of the six keys using integers from 1 to 10000. Both window values for SSH and the web window are in seconds. The high failure threshold is twice `ssh_failures`.

### Input and time

- Use local UTF-8 exports. Repeat a log option or supply several paths after it. Use a single case or server per run because correlation is by client IP across all supplied files.
- SSH supports traditional syslog dates and ISO timestamps. Dates without a zone use UTC. Supply the first year of each yearless file with `--year`, which defaults to the current UTC year. A backward jump of more than 180 days in one yearless file advances the year. Convert mixed-year exports with different starting years to explicit dates before combining them.
- Web input uses the standard Apache or Nginx Combined format with a numeric address, English month and explicit offset. Forwarded-IP chains and custom formats are outside this release.
- Record order for tied timestamps follows input order within each source type. Avoid overlapping exports. Each physical line counts once per file. Unsupported records, invalid UTF-8 and lines over 65536 bytes including the line ending count as unparsed.
- The parser streams lines into a temporary SQLite index and processes one client at a time. Allow local disk space for the index, alert records and reports. The temporary directory is removed on normal completion. Use a private working directory and check for leftover temporary files after an interruption.

## Usage examples

```powershell
py -3 -m logsentinel --auth-log tests/fixtures/auth.log --year 2026 --output-dir reports/ssh
py -3 -m logsentinel --web-log tests/fixtures/nginx_access.log --output-dir reports/web
.venv\Scripts\python -m logsentinel --auth-log tests/fixtures/auth.log --web-log tests/fixtures/nginx_access.log --year 2026 --enrich --max-enrich 5 --output-dir reports/combined
```

Exit code 0 means both reports were written, including when enrichment is unavailable. Invalid arguments, invalid settings and file errors return 2. Existing reports are protected.

### Optional IP reputation

Network access requires `--enrich` and at least one configured environment variable. Use the empty `.env.example` as a reference. If your environment manager uses a local `.env`, create a private copy and load it with that manager. The program itself reads only the process environment. Never place keys in arguments, reports or version control.

| Variable | Read-only lookup | Returned context |
|---|---|---|
| `ABUSEIPDB_API_KEY` | [AbuseIPDB v2 Check](https://docs.abuseipdb.com/#check-endpoint) | Confidence score, country and ISP |
| `VT_API_KEY` | [VirusTotal v3 IP report](https://docs.virustotal.com/reference/ip-info) | [Malicious verdict count, country, ASN and owner](https://docs.virustotal.com/reference/ip-object) |

Only enable this option if the client addresses may be shared with those providers. Requests contain the eligible IP and provider authentication, with no log lines or account names. The tool excludes non-public addresses from detection except documentation ranges, which are eligible for local analysis only. The included examples never trigger a lookup. IPv4-mapped IPv6 addresses are normalized.

The default limit is 20 distinct eligible clients ranked by observed event count. A limit of 0 disables lookups. Each configured provider receives at most one lookup per selected IP. Successful fields are cached by provider and address for 24 hours in `.cache/reputation.db` or the file specified with `--cache`. Restrict access to this local database. Use a dedicated fresh path. A timeout, authentication failure, 429 or server error stops new requests to that provider for the run. Other providers can continue. Check the provider terms and account limits before use.

## Output and privacy

- `incident_report.md` lists the time range, totals, top 20 addresses, high and critical evidence and actions for human review.
- `triage_summary.json` contains metadata, per-source counters, all alerts including medium priority, all flagged clients and reputation results. Source labels refer to the numbered input order, with auth files first. Numbering starts at 1. Unavailable values are distinct from a measured zero.
- Summary mode omits original lines, account names and request details. Reports still contain IP addresses, timestamps and line numbers. `--raw-evidence` includes the original matching lines in both files. Use this only for synthetic or explicitly approved inputs. Treat logs, temporary files, reports and cached addresses as sensitive.

## Sample incident report

The following extract comes from the bundled synthetic demo.

## Top Suspicious IP Addresses

| IP | Events | Alerts | Rules | Country | ASN | ISP / owner | Abuse score | VT malicious |
|---|---:|---:|---|---|---|---|---:|---:|
| 198.51.100.27 | 12 | 3 | WEB-01, WEB-02 | — | — | — | — | — |
| 203.0.113.8 | 12 | 2 | SSH-01, SSH-02 | — | — | — | — | — |

Events include all parsed observations for each flagged address. A dash means no data.

## Critical & High Priority Findings

### HIGH · WEB-01 · 198.51.100.27

Sensitive path or traversal indicator.

**Evidence** web-2 · line 12 · 2026-12-14T08:01:14+00:00

    198.51.100.27 - - [14/Dec/2026:09:01:14 +0100] "GET /.env HTTP/1.1" 403 128 "-" "nikto/fixture"

## Verification

See [RELEASE.md](RELEASE.md) for the checks and limits. The tests use mock HTTP responses and temporary inputs. No service access or administrator rights are needed.
