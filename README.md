# Bảo Mật Agent

Bảo Mật Agent reviews saved evidence from a web application and writes a security report in Vietnamese. Four Codex agent roles examine source code, deployment settings, HTTP responses, and access control. A Python CLI runs local checks and records the evidence, impact, and conditions for each finding.

## Try a review

From the repository root, run the sample with Python 3.10 or later. The CLI uses the standard library and works offline.

```sh
python audit.py scan examples/app --headers examples/headers.txt
python audit.py scan examples/app --har examples/navigation.har --format json --output review.json
```

The first command prints a Markdown report. The second includes saved browser responses and writes a new JSON file. Reports distinguish observed weaknesses, observed protections, and questions that need more evidence. For example, an OpenAPI specification can declare authentication for an endpoint. Checking whether the deployed application enforces it requires separate evidence.

## What you can review

| Input | Examples of evidence |
| --- | --- |
| Source and dependency files | Python calls with security implications, package download protocols, and integrity metadata |
| Deployment configuration | The final Docker image user and container privileges in supported Kubernetes JSON manifests |
| HTTP headers and HAR captures | Cookie flags, transport security, content policies, and cross-origin response headers |
| OpenAPI 3.0 or 3.1 JSON | Authentication requirements and operation-level overrides |

Save a JSON report from each review to compare findings and input coverage with `python audit.py compare before.json after.json`. The comparison identifies missing inputs separately so a missing file does not appear as a fixed issue.

The [English user guide](GUIDE.md) covers supported inputs, scan limits, and report fields. See also the [Vietnamese user guide](GUIDE.vi.md), [sample report](examples/bao-cao-mau.md), and [agent assignments](AGENTS.md).
