# LogSentinel SOC Triage · v1.1.0

Review **exported** SSH and web logs together on a local machine. The tool builds an ordered timeline, identifies activity worth checking and saves a Markdown brief plus machine-readable JSON. Each finding points back to the original records. No collector, listener, administrator privileges or API key is needed for the demo. No access controls are changed.

## Run the offline demo

Extract the complete ZIP. On Windows with Python 3.11+ and the Python launcher installed, open **demo.cmd**. The launcher uses only six bundled fictional exports, creates a fresh reports folder and opens it after success. The command-line equivalent is below. On Linux and macOS replace `py -3` with `python3`.

```powershell
py -3 -m logsentinel --year 2026 --default-tz UTC --trusted-proxy 192.0.2.250 --quiet-static --auth-log tests/fixtures/auth.log tests/fixtures/auth.log.1.gz tests/fixtures/auth.ndjson --web-log tests/fixtures/nginx_access.log tests/fixtures/access.log.1.gz tests/fixtures/web.json --output-dir reports/demo
```

Expect **40 parsed records, one intentionally damaged record and 12 alerts** across seven rules. The two compressed inputs can be passed directly. The proxy address in this example is a fictional fixture.

1. Open `incident_report.md`. Start with source coverage, especially any unparsed or excluded records and the XFF counts.
2. Find `CORR-01` for `203.0.113.61`. The first pair links a flagged request to a failed SSH login five seconds later. The second pair includes a successful login. Check both source references.
3. Find the `SSH-03` entry for six clients. Its account label also appears in the login evidence. That label is valid only for this run.
4. Open `triage_summary.json` for per-alert signals, time differences, counts and evidence. Only the supplied fictional exports contribute to these observations.

Run `py -3 -m logsentinel --help` for all options. Each command needs a fresh output directory or an existing directory without the two target files. Exit code 0 means both reports were written. Invalid options, unusable inputs and output failures return 2. A completed run can include unparsed records.

## Inputs

Use a single investigation and account namespace per invocation. Multiple files can follow either log option, or repeat the option. Each file should appear once. Avoid overlapping exports. A quoted filename pattern with `*` or `?` expands in filename order without visiting subdirectories.

```powershell
py -3 -m logsentinel --auth-log tests/fixtures/auth.log.1.gz tests/fixtures/auth.ndjson --web-log "tests/fixtures/access.log.*.gz" --year 2026 --default-tz +00:00 --trusted-proxy 192.0.2.250 --output-dir reports/rotations
```

### Formats

| Source | Accepted representation |
|---|---|
| SSH | OpenSSH syslog with English month or ISO date, sshd and sshd-session, including password and public-key failures and successes, invalid users and closed connections |
| Web | Nginx or Apache Combined with a numeric peer, English month, explicit offset, quoted request, referer and agent. Optionally append X-Forwarded-For as the final field |
| Both | UTF-8 JSON object, top-level array of objects, NDJSON or JSONL, optionally gzip compressed. Separate SSH and HTTP inputs using the respective log options |

Use one object per line for NDJSON. Use `.json` for an indented object or an array. JSON array evidence includes the one-based element number and its starting line. The legacy JSON fields `parsed_lines` and `unparsed_lines` count records, including individual array elements. Duplicate JSON keys and non-finite numeric constants are rejected. An invalid NDJSON line increments the unparsed counter. A structurally broken array, damaged gzip stream or expanded size violation fails the run without publishing partial results.

Each input has a default expanded size limit of 512 MiB. Change it with `--max-input-mib` from 1 to 65536 when sufficient private disk space is available. The per-record limit is 65536 bytes, including the line ending for line-based input. Oversized text lines are skipped. An oversized multiline JSON document or array element can stop the import. Keep records small.

### JSON field guide

```json
{"timestamp":"2026-12-14T08:04:00Z","action":"failed_password","username":"simulated","src_ip":"203.0.113.61"}
```

```json
{"time_iso8601":"2026-12-14T08:03:55Z","remote_addr":"192.0.2.250","http_x_forwarded_for":"203.0.113.61","request":"GET /catalog HTTP/1.1","status":200,"http_user_agent":"Fixture"}
```

| Meaning | Common keys |
|---|---|
| Timestamp | `@timestamp`, `timestamp`, `time`, `ts`, `time_iso8601`, `time_local`. ISO timestamps, local syslog dates, Combined dates or numeric Unix seconds/milliseconds |
| Client or direct HTTP peer | `remote_addr`, `remote_ip`, `source.ip`, `src_ip`, `source_ip`, `client.ip`, `client_ip`, `ip`. The direct peer takes precedence for web input |
| SSH | `user`, `username`, `user.name` or `account`. Use `action`, `event.action`, `event.outcome`, `result`, `status` or `event` with values such as `failed_password`, `invalid_user`, `accepted_publickey`, `failure` or `success`. A supported sshd record or sshd message in `message` also works |
| Web | `request` or `method` + `uri`. Also accepts `request_method`, `request_uri`, `path`, `url.path`, `http.request.method`, `status`, `status_code`, `http.response.status_code`, `query_string`, `args`, `user_agent` and `http_user_agent` |
| XFF | `http_x_forwarded_for`, `x_forwarded_for`, `X-Forwarded-For`, `xff`, `headers.x-forwarded-for`. A comma-separated string or list of address strings |

Dotted aliases support nested objects. Custom export schemas may need field mapping before use. Send SSH records only to `--auth-log`. Generic structured success or failure events in that stream are treated as SSH.

### Time and forwarding

- `--year` sets the starting local year of **each** yearless file. The default is the current UTC year. A backward calendar jump of more than 180 days advances the year inside that file. Convert files with different starting years to explicit timestamps before combining them.
- `--default-tz UTC` is the default for timestamps without an offset. Fixed offsets such as `+05:30` and `-04:00` work without extra packages. Regional names such as `Europe/Berlin` use installed IANA data from the OS or the optional Python tzdata package. Repeated or nonexistent local times during clock changes need explicit offsets. Explicit offsets and numeric Unix timestamps take precedence. All timelines and login hours use UTC.
- Combined can end with an extra field such as `"203.0.113.61, 192.0.2.249"`. By default the immediate peer supplies the client IP. A forwarded address can only replace that peer when it matches an explicitly configured `--trusted-proxy IP_OR_CIDR`. Repeat the option for each verified proxy hop. Configure the **actual forwarding infrastructure** for the selected export.
- The parser walks right to left past trusted hops and stops at the first untrusted numeric address. It normalizes IPv4-mapped IPv6. A trusted peer with no usable client, an invalid required hop or more than 32 entries is treated as unparsed. Untrusted peers cannot override their own IP. Internal clients are excluded from correlation. Documentation ranges are eligible locally for demonstrations only.

## Detection and interpretation

| Rule | Default condition | Priority |
|---|---|---|
| SSH-01 | More than 10 failures from one IP within 300 seconds | MEDIUM |
| SSH-01 | More than 20 failures or more than 5 distinct account names from one IP within 300 seconds | HIGH |
| SSH-02 | First successful login from the same IP within 900 seconds of a qualifying failure series | CRITICAL |
| SSH-03 | More than 5 failures on one case-sensitive account within 300 seconds, including across IPs and files | HIGH |
| SSH-04 | Successful login after a failure from the same IP within 900 seconds, with a new or rare successful client for the account or an unusual UTC hour | MEDIUM with limited history, otherwise HIGH |
| WEB-01 | More than 10 responses with status 403 or 404 in 60 seconds, per client | MEDIUM |
| WEB-01 | Sensitive path, traversal indicator, SQL injection or cross-site scripting pattern in the query | HIGH |
| WEB-02 | A known scanner name in the User-Agent field | HIGH |
| CORR-01 | A flagged web event and an SSH failure or acceptance for the same client within 900 seconds in either order | HIGH |

Window boundaries include the last second. Account and client failure counters use log records. A server may write several records per attempt. A success resets its account and IP failure episodes. Multiple failures in one episode produce a threshold alert and any applicable escalation. A connection close alone supplies no trigger.

- SSH-03 lists the distinct clients in its threshold window and refers to the triggering IP. The alert counts once globally. Each contributing address also receives a link in its own totals.
- SSH-04 learns from **strictly earlier successes for the same account in these files**. Zero prior successes from this client means new. Exactly one prior success from it with sufficient history means rare. An hour with no earlier success for that account becomes a signal after at least three prior successes by default. A first observation in a short export is weak evidence. The report shows whether the prior failure concerned the same account. SSH-02 takes precedence over SSH-04.
- WEB-01 keeps a single alert per event with all matching labels in `signals`. Labels are `status_burst`, `sensitive_path`, `path_traversal`, `query_sqli` and `query_xss`. WEB-02 remains independent. `--quiet-static` omits ordinary 403/404 responses for .css, .js, .png and .ico from burst counts. It preserves suspicious signals, including scanner agents, and counts the omissions.
- CORR-01 links two evidence records and reports the time gap. Equal timestamps are explicitly labelled. Repeats are suppressed within the correlation window, with one additional alert if a failed login is followed by a success. Check shared gateways and clock differences before attribution. Matching IP addresses alone cannot establish identity or prove an incident.

## Configuration and reports

The offline demo uses the Python standard library. SQLite 3.28+ is required for history windows. Use an environment with PyYAML for `--config settings.example.yaml`, requests for optional reputation and pytest for testing. Dependencies can be supplied from a local wheel directory.

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install --no-index --find-links YOUR_LOCAL_WHEEL_DIRECTORY -r requirements.txt
.venv\Scripts\python -m pytest -q
```

The example YAML lists all nine optional keys. Values must be integers from 1 to 10000. Windows are in seconds. The high SSH failure threshold equals twice `ssh_failures`. Set `ssh_account_failures`, `baseline_logins` and `cross_window` to adjust the new logic. Only known keys are accepted.

- **incident_report.md** includes coverage, totals, all priority levels, up to 20 flagged addresses and analyst review steps.
- **triage_summary.json** includes all flagged clients, findings, signals, per-source counts, time references, context and evidence. Missing reputation data is shown separately from measured zero. Source references are numbered from 1 in argument order, SSH files first. Tied timestamps within a client timeline follow input order.
- Summary mode omits names, request details and raw lines. Account references are generated with a random per-run key. They can be used to connect evidence **within one run only**. IPs, timestamps, line numbers and alert labels remain visible. `--raw-evidence` includes the original matching text or JSON element. Use that option only for explicitly approved records. Keep exports, reports, cache and working files private.
- A temporary SQLite index stores event details while processing and is removed on normal completion. Allow working disk space for the index and reports. Check private temporary locations after interruptions. There is no stored login baseline between runs.

### Optional IP reputation

Network access requires `--enrich` and at least one configured environment variable. Use the empty `.env.example` as a reference. If your environment manager uses a local `.env`, create a private copy and load it with that manager. The program itself reads only the process environment. Never place keys in arguments, reports or version control.

| Variable | Read-only lookup | Returned context |
|---|---|---|
| `ABUSEIPDB_API_KEY` | [AbuseIPDB v2 Check](https://docs.abuseipdb.com/#check-endpoint) | Confidence score, country and ISP |
| `VT_API_KEY` | [VirusTotal v3 IP report](https://docs.virustotal.com/reference/ip-info) | [Malicious verdict count, country, ASN and owner](https://docs.virustotal.com/reference/ip-object) |

Only enable this option if the client addresses may be shared with those providers. Requests contain the eligible IP and provider authentication, with no log lines or account names. The tool excludes non-public addresses from detection except documentation ranges, which are eligible for local analysis only. The included examples never trigger a lookup. IPv4-mapped IPv6 addresses are normalized.

The default limit is 20 distinct eligible clients ranked by observed event count. A limit of 0 disables lookups. Each configured provider receives at most one lookup per selected IP. Successful fields are cached by provider and address for 24 hours in `.cache/reputation.db` or the file specified with `--cache`. Restrict access to this local database. Use a dedicated fresh path. A timeout, authentication failure, 429 or server error stops new requests to that provider for the run. Other providers can continue. Check the provider terms and account limits before use.

## Verification

See [RELEASE.md](RELEASE.md) for the version checks. All bundled log files and examples are synthetic. Optional reputation providers use mocked responses in the tests.
