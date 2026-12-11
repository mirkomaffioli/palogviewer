# palogviewer

Command-line tool that checks, in the Strata Logging Service logs (Palo Alto Strata Cloud
Manager), whether traffic matching a filter got through the firewalls. Read-only.

It runs on Linux, macOS and Windows.

> **Warning:** it uses the SCM Log Viewer endpoint, which Palo Alto does **not** document.
> The path and the response format may change.

## Install

```bash
python3 -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Configuration (environment only, never on the command line)

| Variable | Meaning |
| --- | --- |
| `SCM_CLIENT_ID`, `SCM_CLIENT_SECRET`, `SCM_TSG_ID` | SCM service account |
| `SCM_LOG_HOST` | regional host, `<name>.api.prismaaccess.com` (or `--host`), see [below](#finding-scm_log_host) |
| `SSL_CERT_FILE` | internal CA bundle, if the company proxy re-signs TLS (`REQUESTS_CA_BUNDLE` takes precedence) |
| `SCM_IF_FOLDER`, `SCM_IF_MAP` | optional defaults for `--if-folder` / `--if-map` |

### Finding `SCM_LOG_HOST`

Read it from the requests that the Strata Cloud Manager web interface sends:

1. Sign in to Strata Cloud Manager and open the Log Viewer.
2. Open the browser developer tools (F12, or Cmd+Option+I on macOS) and select the **Network** tab.
3. Run a search on the firewall traffic logs.
4. Filter the requests by `logviewer` and select the one whose path is
   `/api/sase/v3.0/resource/query/logviewer/firewall_traffic`.
5. Copy only the host name from its URL, without `https://` and without the path.

```bash
export SCM_LOG_HOST=pa-us01.api.prismaaccess.com     # example: use your own host
# Windows PowerShell: $env:SCM_LOG_HOST = "pa-us01.api.prismaaccess.com"
```

## Usage

The filter uses tcpdump (pcap-filter) syntax. Always quote it. In the logs `src` is the side
that opened the session.

```bash
python3 palogviewer.py 'host 192.0.2.25'
python3 palogviewer.py 'src net 192.0.2.0/24 and tcp dst port 443'
python3 palogviewer.py 'net 192.0.2.0/24' --from "2026-12-04 09:00" --to "2026-12-04 10:00" --csv result.csv
python3 palogviewer.py 'host 192.0.2.25' --if-folder "My-Folder"              # interface aliases from SCM
python3 palogviewer.py 'host 192.0.2.25' --columns +firewall,user             # add columns
python3 palogviewer.py 'host 192.0.2.25' --action deny,drop                   # by Action
python3 palogviewer.py 'host 192.0.2.25' --end-reason 'tcp-rst*'              # by Session End Reason
python3 palogviewer.py 'host 192.0.2.25' --output json --quiet > result.json  # JSON on stdout only
python3 palogviewer.py 'host 192.0.2.25 and port 53' --explain                # no API call
```

`python3 palogviewer.py --help` and `--list-columns` show every option.
If the filter could start with `-`, put it after `--`.

## Output and exit codes

- The default table shows `ACTION` and `SESSION END` as written in the logs. The matched rule is shown
  by `--output detail`; in the table, wide and JSON outputs only on request (`--columns +rule`).
- `--csv` writes every field, `rule` included; with `--columns` only the chosen columns.
- `--action VALUE` and `--end-reason VALUE` filter on Action and Session End Reason (case
  insensitive, `*` matches any text; comma separated or repeated values mean "any of them"; with
  both options, both must match). The threat logs of a session count too. The filters are applied
  locally, after the page limit (`--max-pages`).
- `--output json` writes only the JSON array to stdout; progress, warnings and errors go to stderr
  (`--progress-format json` makes them one JSON object per line).
- `0` results, `2` no records or no match (stdout `[]`), `1` error, `130` interrupted. argparse also uses `2`
  for a usage error, with an empty stdout.
- `TIME` is shown in the local time zone of the process (set `TZ` to change it).

## Tests

```bash
pip install pytest
python -m pytest -q tests      # offline: no network, no credentials
```
## Contributors

- mirkomaffioli
- Claude (Anthropic)
