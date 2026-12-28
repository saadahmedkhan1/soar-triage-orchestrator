# SOAR Triage Orchestrator

**Threat intelligence enrichment, deterministic risk scoring and AI-assisted analyst triage.**

[![Offline workflow checks](https://github.com/saadahmedkhan1/soar-triage-orchestrator/actions/workflows/offline-tests.yml/badge.svg?branch=portfolio%2Fsoar-evidence-v2)](https://github.com/saadahmedkhan1/soar-triage-orchestrator/actions/workflows/offline-tests.yml)

[Workflow export](Automated%20Threat%20Intelligence%20%26%20Triage%20Orchestrator.json) · [Test suite](tests/workflow.test.cjs) · [Verified CI run](https://github.com/saadahmedkhan1/soar-triage-orchestrator/actions/runs/52387428459)

## Problem and approach

Security alert triage often requires repetitive reputation lookups of IP indicators. The prototype validates a pending alert from Google Sheets, enriches it with VirusTotal and AbuseIPDB, calculates an explainable priority score, generates an advisory AI summary and records the result. High-priority items are routed to analysts rather than automatically blocked.

## Architecture — evidence scoring v2

```mermaid
flowchart LR
    A[Sheet alert queue] --> B[Pending only]
    B --> C[Validate alert ID and public IPv4]
    C --> D[VirusTotal]
    D --> E[AbuseIPDB]
    E --> F[Validate evidence and score]
    F --> G[Generate advisory summary]
    G --> H[Validate summary]
    H --> I[Update by Alert ID]
    I --> J{High priority?}
    J -->|Yes| K[Slack analyst review]
    J -->|No| L[Recorded]
    C -. invalid .-> M[Stop for review]
    F -. invalid .-> M
```

## Explainable risk heuristic

| Evidence | Points |
|---|---:|
| AbuseIPDB confidence (0–100) × 0.6, rounded | 0–60 |
| VirusTotal malicious flags: zero | 0 |
| VirusTotal malicious flags: 1–2 | 10 |
| VirusTotal malicious flags: 3–5 | 20 |
| VirusTotal malicious flags: 6+ | 40 |

Low: 0–29; Medium: 30–69; High: 70–100. Country is informational only and never changes the score. Missing, invalid or mismatched intelligence stops scoring instead of being treated as zero risk. A score is a demo prioritization heuristic, not a probability or confirmation of compromise.

| Synthetic confidence | Synthetic flags | Expected score | Priority |
|---:|---:|---:|---|
| 0 | 0 | 0 | Low |
| 48 | 0 | 29 | Low |
| 50 | 0 | 30 | Medium |
| 82 | 3 | 69 | Medium |
| 83 | 3 | 70 | High |
| 95 | 8 | 97 | High |
| missing | 8 | Rejected | Manual review |

## Reproduce the offline tests

No n8n instance, API credentials or real incident data required. JavaScript is executed from the exported workflow using mocked node context. The suite verifies the graph, Pending filter, Alert ID matching, input validation, score boundaries, country neutrality, invalid enrichment, distinct alerts for the same IP, summary validation and spreadsheet formula neutralization.

```bash
node --test tests/workflow.test.cjs
```

GitHub Actions runs the same command on pushes and pull requests. Documentation IP addresses are used only as synthetic response fixtures; no reputation service is contacted.

## Technical walkthrough — reproducible without credentials

**Quick demo:** run `node --test --test-name-pattern="synthetic demo" tests/workflow.test.cjs` to select the synthetic demonstration case, or open the [verified demonstration run](https://github.com/saadahmedkhan1/soar-triage-orchestrator/actions/runs/52387428459) and expand the test step to see the JSON diagnostic. No external API calls are made.

1. Open the export and locate Validate Alert, Calculate: Risk Scoring Engine and Validate Summary. The test helper `run()` pulls the actual JavaScript from these Code nodes and supplies synthetic provider responses with mocked linked-node context.
2. Run `node --test tests/workflow.test.cjs` from the repository root, or open Actions → Offline workflow checks → a successful run. The same command runs in CI; a reviewer can start it manually from Actions.
3. Follow the synthetic low and high risk cases: a confidence of 0 with 0 malicious detections yields 0 (Low), while confidence 95 with 8 malicious detections yields 97 (High). These are invented provider results, not current reputation intelligence.
4. Review threshold boundaries, mismatched evidence, malformed indicators and invalid summaries. The simulated pipeline skips Scanned rows, updates separate alert IDs and only records a high-priority notification after a successful simulated sheet write. A test failure does not notify any real people.

**Engineering decisions:** Provider evidence, not the LLM, determines the score and routing. The LLM supplies advisory text only; analysts retain response decisions. The heuristic is explainable but not calibrated against real incidents. The earlier workflow is preserved on [master](https://github.com/saadahmedkhan1/soar-triage-orchestrator/tree/master).

## Optional integration setup

1. Import the inactive n8n export into a test instance.
2. Create a test Google Sheet with Alert ID (unique), IP Address, Status (Pending), Risk Score, Risk Level and AI Summary. Set the spreadsheet and sheet placeholders.
3. Configure Google Sheets, VirusTotal (HTTP Header Auth with x-apikey), AbuseIPDB (HTTP Header Auth with Key), OpenAI and a test Slack destination in the credential manager. Never embed keys in public JSON.
4. Review the rubric and use only authorized test indicators. Verify both high-priority notification and lower-priority recording paths before activation.

Additional mock pipeline simulations chain the actual Code-node functions and use in-memory sheet/notification effects. They cover separate alerts, low/high routing, skipped scanned rows, malformed evidence, invalid summaries and failed writes. A limited high-confidence literal secret-pattern guard scans the n8n export; it is not a full security audit.

## Evidence and limitations

The offline CI run is verified, but live n8n execution, external API responses, provider timeout/retry behavior, spreadsheet writes and Slack notifications have not been independently integration-tested for this revision. No containment actions are automated. IP reputation may be stale or incomplete; scores require corroboration with internal logs. Validation failures stop execution and need manual investigation. Queue processing is not a transactional exactly-once guarantee. This prototype accepts canonical public IPv4 indicators only, not IPv6, domains or URLs.

[Earlier workflow demo video](https://www.youtube.com/watch?v=9Q3KuFhh50c) — historical evidence, not proof of this revision's live behavior. Do not send sensitive indicators or incident data to third parties without authorization.

Built by [Saad Umar Ahmed Khan](https://github.com/saadahmedkhan1). [License](LICENSE).
