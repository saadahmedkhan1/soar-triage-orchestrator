# SOAR Triage Orchestrator

> **Tested v2 candidate available:** [Explore the updated workflow, architecture and automated tests](https://github.com/saadahmedkhan1/soar-triage-orchestrator/tree/portfolio/soar-evidence-v2). The [GitHub Actions offline checks](https://github.com/saadahmedkhan1/soar-triage-orchestrator/actions/workflows/offline-tests.yml) succeeded on the review branch; live integration remains unverified. This default branch retains the earlier workflow for reference.

**Threat intelligence enrichment, deterministic risk scoring and AI-assisted alert triage**

`n8n` · `VirusTotal` · `AbuseIPDB` · `JavaScript` · `OpenAI` · `Slack`

[Watch the demo](https://www.youtube.com/watch?v=9Q3KuFhh50c) · [Workflow export](Automated%20Threat%20Intelligence%20%26%20Triage%20Orchestrator.json) · [Setup](#setup) · [Limitations](#validation-and-limitations)

## Problem and solution

Security alert triage often requires repetitive lookups of IP indicators. This portfolio prototype automates enrichment using two threat intelligence services, converts the results into a consistent risk score and generates an AI-assisted summary. It routes high-risk results for human review rather than automatically taking containment actions.

## Architecture

~~~mermaid
flowchart TD
  A[Google Sheets IP queue] --> B{Already scanned?}
  B -->|Yes| C[Skip]
  B -->|No| D[VirusTotal]
  B -->|No| E[AbuseIPDB]
  D --> F[JavaScript risk scoring]
  E --> F
  F --> G[OpenAI summary]
  G --> H[Update Google Sheets]
  H --> I{High risk?}
  I -->|Yes| J[Slack notification]
  I -->|No| K[Record without notification]
~~~

| Stage | Implementation |
| --- | --- |
| Intake and state | Poll a Google Sheet for IP addresses; skip records marked Scanned |
| Enrichment | Collect reputation and confidence data from VirusTotal and AbuseIPDB |
| Risk scoring | Parse nested JSON with JavaScript and assign a score from 0 to 100 and a Low, Medium or High tier |
| Summarisation | Generate a human-readable triage summary using OpenAI (gpt-4o-mini in the documented workflow) |
| Routing | Update the queue with score, risk level, summary and status; notify Slack for high-risk results |

## Engineering highlights

- Per-item processing for multiple IP addresses, with distinct enrichment results.
- State-based filtering to avoid unnecessary repeated lookups.
- Deterministic logic separates numerical risk scoring from the LLM's narrative summary.
- Conditional notification routing based on risk level.

## Setup

1. Import [the n8n workflow export](Automated%20Threat%20Intelligence%20%26%20Triage%20Orchestrator.json) into your own n8n instance.
2. Create a test Google Sheet with columns: `IP Address`, `Status`, `Risk Score`, `Risk Level`, `AI Summary`.
3. Configure your own Google Sheets, VirusTotal, AbuseIPDB, OpenAI and Slack connections. Do not include API keys in exported workflows.
4. Review the scoring weights, thresholds, node mappings and notification target; run manually on authorised test indicators before activating automation.

## Validation and limitations

This is a triage prototype, not a production SOC platform or a threat-confirmation system. Reputation scores can be stale, incomplete or incorrect. A high score is a prioritisation signal, not proof of compromise, and an LLM summary requires human verification. API quotas and availability affect the workflow.

Suggested acceptance checks:

- Already-scanned records are skipped; separate indicators remain independently processed.
- A known test input produces the expected score and tier according to configured rules.
- High-risk results route to a test Slack channel; low-risk results are recorded without notification.
- API timeouts, missing responses and contradictory intelligence are handled safely before production use.

These are recommended checks, not a claim that the tests have been completed. Do not send sensitive indicators or incident data to third parties without authorisation.

---

Built by [Saad Umar Ahmed Khan](https://github.com/saadahmedkhan1). See [LICENSE](LICENSE).
