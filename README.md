# NGO Shield AI

Open-source security log analysis with AI-assisted incident explanations for small nonprofit organisations.

**Status:** early prototype, tested with synthetic data. No organisation has used it yet.

## Problem

Many small nonprofits hold sensitive beneficiary, donor and staff data but have no security team. Raw server logs are hard to read, so attacks can go unnoticed or uninvestigated.

This need is an assumption until tested with nonprofit IT staff.

## What it does

1. Reads Linux SSH, account-creation and `sudo` group events from `auth.log`
2. Detects suspicious activity with three documented rules
3. Explains an alert with a local language model, after replacing usernames and IP addresses with placeholders
4. Checks the model's answer before showing it
5. Follows a live log, saves alerts in PostgreSQL and tracks each incident as new, investigating or resolved
6. Requires a login to see saved alerts

```text
log -> parser -> rules -> alerts -> PostgreSQL -> web page
                                                     |
                        redaction -> model -> validation   (when you click "Explain with AI")
```

| Rule | Alerts when | Severity |
|---|---|---|
| AUTH-001 | 5 or more failed logins from one IP within 5 minutes | Medium |
| AUTH-002 | A successful login after 5 or more failures from one IP within 10 minutes | High |
| ACCT-001 | A user is created or added to the `sudo` group | Medium |

## Running it

You need Docker with Compose. The first start downloads a model of about 2 GB. The page is at http://localhost:8501 and is only reachable from your own machine.

### Try it with an uploaded log

This mode saves nothing and has no login. Use it without a `.env` file.

```bash
docker compose up --build
```

### Follow your server's log

This reads `/var/log/auth.log`, so it needs a Linux host where group 4 (`adm`) can read that file, as on Ubuntu.

1. Copy the settings file, then set `POSTGRES_PASSWORD` in `.env` to a password of letters and digits:

   ```bash
   cp .env.example .env
   ```

2. Start the services:

   ```bash
   docker compose --profile collector up -d --build
   ```

3. Create an account. Replace `NAME`. The password needs at least 12 characters:

   ```bash
   docker compose --profile collector run --rm app python -m ngo_shield.auth add-user NAME
   ```

The collector container mounts all of `/var/log` read-only, because mounting one file stops working when the log is rotated. The code opens only `auth.log` and its rotated copy.

### Run the tests

```bash
pip install -r requirements-dev.txt
```

```bash
python -m pytest tests -q
```

The database tests are skipped unless `TEST_DATABASE_URL` points to a PostgreSQL database that can be emptied. Never point it at real data: the tests delete its contents.

## Principles

- **Rules decide, AI explains.** The model never creates, removes or closes an alert.
- **AI is optional.** Alerts and evidence still show if the model is unavailable.
- **Evidence first.** An explanation that does not cite the alert's own log lines is rejected.
- **Logs are untrusted input.** Attackers can put instructions inside them, so raw log text is never sent to the model.
- **Humans act.** The system never runs commands or changes your infrastructure.

## Stack

Python, Streamlit, PostgreSQL, Ollama, pytest, Docker Compose and GitHub Actions.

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
| Response time per explanation (median / max) | 16.8 s / 29.9 s |

Limits of these numbers:
- The cases were written by the project author, so they test the rules against the cases the author thought of. They are not a real-world sample.
- Injection was checked with a canary word the attacker asks the model to write. The check is narrow: it does not measure every way an instruction could change the output.
- Before this run, the injection cases were corrected (each now has five failed logins, so the rule can fire), and ATTACK-004 was a miss until the parser recognised `user X created`. The case file and the fix are both in this repository.

## Roadmap

Optional hosted model (Amazon Bedrock), distroless container image, and later Wazuh and Trivy integration.

## Limitations

- Synthetic data only; not tested on a real organisation
- Three rules cover a small set of attacks
- Reads `auth.log` lines with either `Jan 15 10:30:15` or ISO (`2026-12-29T10:00:00.000000+01:00`) timestamps. Other log formats are skipped
- The database keeps matching log lines, including real usernames and IP addresses. Nothing deletes old records yet, and they are not encrypted by this project
- No HTTPS. Do not expose the page to a network
- Accounts have no roles and there is no command to delete one. Status changes do not record who made them
- Five wrong passwords lock an account for 15 minutes, so someone who knows a username can lock it
- Refreshing the page logs you out
- Redaction covers the usernames and IP addresses the parser extracts, and can miss data
- Model explanations can be wrong and need human review
- Not a replacement for a security professional

## Licence

MIT
