# NGO Shield AI

Open-source security log analysis with AI-assisted incident explanations for small nonprofit organisations.

**Status:** early development. Parser, rules, redaction and validation are being built and tested. The model connection, web page and Docker setup are not built yet.

## Problem

Many small nonprofits hold sensitive beneficiary, donor and staff data but have no security team. Raw server logs are hard to read, so attacks can go unnoticed or uninvestigated.

This need is an assumption until tested with nonprofit IT staff.

## What version 1 does

1. Reads Linux SSH and account-change logs
2. Detects suspicious activity with three documented rules
3. Redacts usernames and IP addresses
4. Asks a language model to explain each alert, citing log lines
5. Checks the model's answer before showing it
6. Shows alerts, evidence and explanations on one page

```text
logs -> parser -> rules -> alerts -> redaction -> LLM -> validation -> Streamlit page
```

## Principles

- **Rules decide, AI explains.** The model never creates, removes or closes an alert.
- **AI is optional.** Alerts and evidence still show if the model is unavailable.
- **Evidence first.** Every explanation cites real log lines.
- **Logs are untrusted input.** Attackers can put instructions inside them.
- **Humans act.** The system never runs commands or changes infrastructure.

## Stack

Python, pytest, Streamlit, Docker Compose, GitHub Actions, and a provider-neutral model adapter (local model through Ollama by default, hosted free tier optional).

## Results

Not measured yet. This section will report results on the 30-case test set, including failures.

## Roadmap (after version 1)

Wazuh integration, PostgreSQL, incident workflow, authentication and roles, audit trail, Trivy scanning, fuller dashboard, asset inventory.

## Limitations

- Synthetic data only; not tested on a real organisation
- Three rules cover a small set of attacks
- Redaction is pattern-based and can miss data
- Model explanations can be wrong and need human review
- Not a replacement for a security professional

## Licence

MIT
