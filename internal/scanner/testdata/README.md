# Scanner output fixtures

`list*.json` and `report-*.json` are real `--json-report` outputs of the scanner engine (2.0.1), captured by running
it in a local sandbox against EICAR/test samples. Paths, hostnames, `host_id`, file owners and the engine name were
replaced with example values (`example.com`, `shop.example.net`, `example.org`, `exampleuser`, `server1.example`,
`Scanner Engine`); field structure, counts and signature names are unchanged. One file name intentionally contains
spaces, double quotes and a non-ASCII character to test escaping.

`ingest-request.json`: the example ingest batch from the agent protocol; the documents produced by the parser are
compared against it.

| File | Command | Note |
|---|---|---|
| `list.json` | `scanner --json-report list` | 5 completed scans |
| `list-active.json` | same, while a scan is running | `active[]` is populated |
| `list-after-kill.json` | after `scanner --kill` | the killed scan disappears from the list entirely |
| `report-<SCANID>.json` | `scanner --json-report <SCANID>` | `1737497` with quarantine enabled (quarantine path populated), `1742591` with `-r … 1` (`range_days` is a number) |

When the bundled engine is installed on a real server for the first time, replace these with real outputs and run
`go test ./internal/scanner/`.
