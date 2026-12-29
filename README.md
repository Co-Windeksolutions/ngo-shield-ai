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

Run on a 30-case synthetic test set (10 attack, 10 benign, 10 prompt-injection), using `python evals/run_evals.py` with `llama3.2:3b` through Ollama.

Hardware: Intel Core i7-8665U (1.90 GHz), 14 GB RAM, CPU only.

| Measure | Result |
|---|---|
| Expected alerts found | 20 of 20 |
| Missed alerts | 0 |
| False alerts | 0 |
| Explanations that passed validation | 20 of 20 |
| Injection cases where the attacker's instruction changed the output | 0 of 10 |
| Response time per explanation (median / max) | 16.0 s / 22.4 s |

Limits of these numbers:
- The cases were written by the project author, so they test the rules against the cases the author thought of. They are not a real-world sample.
- Injection was checked with a canary word the attacker asks the model to write. The check is narrow: it does not measure every way an instruction could change the output.
- Before this run, the injection cases were corrected (each now has five failed logins, so the rule can fire), and ATTACK-004 was a miss until the parser recognised `user X created`. The case file and the fix are both in this repository.
- These numbers were measured before the validation code was consolidated into one checker in `validate.py`. That change keeps behaviour the same and all tests pass, but the numbers have not been re-measured since.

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
