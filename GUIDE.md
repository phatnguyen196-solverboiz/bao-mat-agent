# Bảo Mật Agent

Four agents review security evidence from a website or application. The Vietnamese report answers three questions: What does the application protect? Where are its weaknesses? Under what conditions could a weakness have an impact?

## Assign the review to Codex agents

Open this repository as a Codex project. Place a copy of the source or configuration in `evidence/app/` and saved response headers in `evidence/headers.txt`, or specify other paths. Send the following request in the project chat:

> Use the web_source, web_deployment, web_http, and web_access agents as described in AGENTS.md to review evidence/app and evidence/headers.txt. Summarize weaknesses, protections, and items that require verification. For each item, record the evidence, impact, and conditions for that impact.

| Agent | Review question |
|---|---|
| `web_source` | Where does input enter sensitive operations, and which calls already have safeguards? |
| `web_deployment` | With what permissions does the process start? Are the image and manifest configurations consistent? |
| `web_http` | What policy does the browser receive on each response? Which cookies have security flags? |
| `web_access` | Who can read or modify which objects? Does the request handler enforce the API contract? |

The coordinating agent compares evidence across roles. For example, an API can declare authentication requirements, but source evidence is needed to see whether a query ties each record to the authenticated user. Role definitions are TOML files in `.codex/agents/`; Codex handles model calls. [Coordination workflow](AGENTS.md) · [Codex subagent documentation](https://learn.chatgpt.com/docs/agent-configuration/subagents)

## Run the CLI

Use Python 3.10 or later. Run the following example from the directory containing `audit.py`. The CLI uses the Python standard library, runs four rule sets locally in parallel, and defaults to a Markdown report. No API key is required.

```console
python audit.py scan examples/app --headers examples/headers.txt
```

| Available evidence | Command |
|---|---|
| Source and configuration directory | `python audit.py scan evidence/app` |
| One saved web response | `python audit.py scan --headers evidence/headers.txt` |
| Two saved responses in different states | `python audit.py scan --headers login.txt --headers account.txt` |
| Saved browser session export | `python audit.py scan --har examples/navigation.har` |
| Source plus a saved browser capture | `python audit.py scan examples/app --har examples/navigation.har` |
| API specification | `python audit.py scan evidence/openapi.json` |
| JSON report in a new file | `python audit.py scan examples/app --headers examples/headers.txt --format json --output ket-qua.json` |

To install the CLI in a Python environment, run `python -m pip install -e .`, then use `bao-mat scan …` or `python -m baomat_agent scan …`. Installation requires setuptools 64 or later. You can run `audit.py` directly from an extracted copy without installing it.

### Review saved browser evidence

In Chrome DevTools, open **Network**, carry out the workflow you are authorized to review, and choose **Export HAR (sanitized)**. Save the file locally and pass it with `--har`. Each response is processed separately. The report counts processed and skipped entries and explains the reasons for skips. A sanitized export can omit `Set-Cookie`; the absence of that header in the capture does not establish that the site does not use cookies. [Chrome HAR export guide](https://developer.chrome.com/docs/devtools/network/reference/#save-as-har)

Only the attributes needed to assess response policy are passed to the rules. The report retains the supplied file name and uses references such as `har/01/navigation.har#entry-2`. An `evidence_pointer` such as `/log/entries/1/response/headers/1` identifies the second header in the second response of the original HAR. For an absent header, the pointer identifies the full header list for that response. Findings do not include URLs, request or response bodies, or cookie values. [Example HAR](examples/navigation.har) · [Example HAR report in Vietnamese](examples/bao-cao-har.md)

Alternatively, select a response in the browser's **Network** view and copy its **Response Headers** into a UTF-8 file, with one `Header-Name: value` per line. An initial HTTP status line is optional. Keep one file per response, one `Set-Cookie` per line, and leave flags intact. Replace cookie or token values with `REDACTED` before sharing a file with an agent. Use distinct names for login, account, and API captures. [Example capture](examples/headers.txt)

## What the CLI checks

| Evidence | Checks |
|---|---|
| Python | Syntax-tree checks for recognized calls, such as certificate verification in `requests`, safe handling of shell arguments and serialized data, digest comparison, and HTML text encoding. |
| `requirements.txt`, `requirements-*.txt`, `package.json`, `package-lock.json` v2/v3 | Package download protocols, pip host trust options, and integrity metadata for HTTPS npm lockfile entries. |
| Dockerfile | The final stage's `USER` setting, including when the identity is inherited or cannot be resolved. |
| Kubernetes JSON | Container privileges and root filesystem settings in supported Pod, Deployment, StatefulSet, DaemonSet, and Job API versions. |
| Saved headers and HAR | HSTS, selected CSP directives for HTML documents, `nosniff`, per-cookie `Secure` and `HttpOnly` flags, and whether response policy permits browser reads across origins. |
| OpenAPI 3.0/3.1 JSON | Root authentication requirements, operation overrides, alternatives that permit anonymous access, and unresolved references. [OpenAPI security requirements](https://spec.openapis.org/oas/v3.1.1.html#security-requirement-object) |

The agents can review JavaScript, TypeScript, Java, PHP, YAML, and other technologies using their role instructions. The CLI checks less than a contextual source review. Business logic, object-level permissions, production authentication settings, and dependency patch status require separate evidence. A capture represents only the responses it contains.

The sample HAR illustrates why CORS findings are conditional: browsers do not allow a wildcard origin to authorize cross-origin reads with credentials, while a wildcard can be appropriate for a public resource used without credentials. The report records the relevant conditions and what still needs verification. HAR data also helps distinguish HSTS policy on domain-based HTTPS responses from responses served over HTTP or by IP address. [Fetch standard](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials) · [RFC 6797, section 8.1](https://www.rfc-editor.org/rfc/rfc6797#section-8.1)

## Compare reviews

Save a JSON report from each review. The example assumes two local snapshots in `lan-1/app` and `lan-2/app`. Keep file names, relative paths, and capture order consistent across reviews.

```console
python audit.py scan lan-1/app --format json --output truoc.json
python audit.py scan lan-2/app --format json --output sau.json
python audit.py compare truoc.json sau.json
```

The `compare` command also accepts `--format json` and `--output`. It compares findings, processed files, read errors, rule versions, and omissions. Moving the line number of the same evidence need not change the result. If the later review is missing an entire source file, earlier findings move to **input missing for comparison**. Entry numbers in independent HAR captures can point to different resources, so compare only what each capture actually observed.

## Read a report

A **weakness** describes a specific configuration or behavior and the conditions under which it creates risk. A **protection** describes a safeguard within the evidence covered. **Needs verification** means more evidence is required, such as the source of input data or actual server permissions. Impact and confidence are separate.

In the sample, the final Dockerfile stage sets UID 0. The report lists this as a weakness on the assumption that the image runs on Linux and its configured identity is retained. The OpenAPI specification declares authentication for reading notes. That is a protection in the **specification**; enforcement still needs to be verified. [Example CLI report in Vietnamese](examples/bao-cao-mau.md)

JSON uses `schema_version: 1`. Each object in `findings` includes `agent`, `rule_id`, `status`, `severity`, `title`, `path`, `line`, `evidence`, `impact`, and `conditions`. When `line` is `null`, the evidence can refer to a JSON key, an entry in `paths`, or a missing header instead. `summary` counts findings by type. `coverage` records files processed by each reader and errors. A name like `headers/02/account.txt` preserves the input order of separate response captures. `skipped`, `entry_limit_reached`, and `limitations` describe what the report did not cover.

The CLI reads UTF-8. A `scan` reads at most 2 MiB per ordinary file, 16 MiB per HAR, and 32 MiB in total. One scan can handle up to 2,000 input files, 2,000 HTTP responses, and 25,000 listed entries. The HAR 1.2 reader examines the first 256 entries of each file and up to 256 headers per entry. It counts malformed entries, cache-dependent HTTP 304 responses, and over-limit items separately. `compare` accepts schema 1 JSON reports of up to 32 MiB each, including reports from version 1.0.

Coverage records limits, input errors, unsupported types, dependency and build directories, and links. An invalid `--headers` file or invalid top-level `--har` structure stops the command before it writes output. Exit status `0` means it produced output; `2` signals an argument, required input, or output error. `--output` writes a new file in an existing directory.

## Run tests

From the repository root in PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

On macOS and Linux, run `PYTHONPATH=src python -m unittest discover -s tests -v`.
