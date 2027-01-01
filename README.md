# CROSSWITNESS

CROSSWITNESS records how cloud control-plane changes affect forensic evidence, compares detection rules, and plans read-only preservation. It includes a browser app for datasets, evaluations, scenarios, campaign planning and audit history.

The app runs on Windows and Linux. Its layout works on phone screens, and the browser can install it as an app when served from HTTPS. It can check AWS and Azure identities with read-only calls from the server host. Marker writes and evidence-source observations remain in the collector CLI, documented in [`docs/COLLECTOR.md`](docs/COLLECTOR.md); the researcher runs each scenario operation manually. See the [architecture and module guide](docs/ARCHITECTURE.md) for the current implementation boundaries and paper mapping.

## Start on Windows

Install Python 3.10 or newer, open PowerShell in the repository, and run:

```powershell
.\scripts\start-app.ps1
```

The script creates `.venv`, installs the app dependencies on first run, then starts the server. Open <http://127.0.0.1:8000>. The existing `start-app.cmd` in the project folder launches the same script.

## Start on Linux

Install Python 3.10 or newer, then run:

```sh
sh scripts/start-app.sh
```

Open <http://127.0.0.1:8000>. The script creates `.venv` and installs dependencies the first time it runs.

By default, the app listens only on this computer. Data and the SQLite database are stored in `cw-data/`; set `CW_DATA_DIR` to use another folder.

## Open it on a phone

On the same trusted Wi-Fi, set a long random token and bind to the computer's network interfaces.

Windows PowerShell:

```powershell
$env:CW_API_TOKEN = Read-Host "Access token"
$env:CW_HOST = "0.0.0.0"
.\scripts\start-app.ps1
```

Linux (Bash):

```sh
printf "Access token: "
IFS= read -r -s CW_API_TOKEN
printf "\n"
export CW_API_TOKEN CW_HOST=0.0.0.0
sh scripts/start-app.sh
```

On the phone, open `http://<computer-private-IP>:8000` and enter the same token in the sidebar. Do not put the token in a URL or commit it to the repository.

For access from outside your Wi-Fi, run the app on an always-on host and put it behind HTTPS or a private network tunnel. Keep the app itself bound to `127.0.0.1` behind that proxy. With a token set, the app requires it for all study data and actions.

The Python launcher refuses to listen on a network address without `CW_API_TOKEN`. Direct HTTP access from another device sends the token without transport encryption, so use that only on a trusted private network. For access over the internet or untrusted Wi-Fi, use HTTPS. Open the HTTPS address on the phone and choose **Add to Home Screen** or **Install app** in the browser menu. The app shell can open offline; datasets, evaluations and other server data still need a connection.

Without a token the app answers only when it is opened as `localhost` or `127.0.0.1`, and it refuses changes that another website starts. A dataset whose files changed after the import is refused, not evaluated.

There are no user accounts or roles: a configured token grants the same access to anyone who has it. Keep the HTTPS endpoint and token private.

## Docker

Docker Compose starts the app with PostgreSQL and publishes its port on localhost only:

```sh
docker compose up --build
```

Open <http://127.0.0.1:8000>. The local-only port mapping lets Compose run without a token. Before adding a remote HTTPS proxy, create a local `.env` file with unique values for `CW_API_TOKEN` and `POSTGRES_PASSWORD`. `.env` is ignored by Git. Keep the port mapping bound to `127.0.0.1`; the container warns when the local-only mode has no token. Database and app files persist in Docker volumes. The image includes `botocore` for read-only AWS identity checks; Azure identity checks need the `az` CLI configured on a host install, not in the container.

## Use the app

1. Generate a synthetic dataset to exercise the interface, or upload a results ZIP containing `meta.json`, `graph.json` and `runs.jsonl`. For measured results, also upload the separate custody anchor JSON that the collector export writes beside the results directory.
2. Run an evaluation to view detector rates, evidence coverage, planner comparisons and downloadable tables.
3. Use the scenario catalogue and campaign plan to review the study design. Collector plans only prepare a session and marker schedule; they do not execute cloud operations.
4. Check the audit page to verify the app's hash chain.

Synthetic results are labelled throughout the app. They are for checking the software and must not be reported as measurements.

## Back up the raw evidence

`runs/`, `vault/` and `cw-data/` are not in Git, and a trial cannot be repeated. Neither is the Terraform state, without which S3 cannot put a deleted setting back. After every round, copy them to another disk:

```sh
python scripts/backup_evidence.py runs vault cw-data infra/azure/terraform.tfstate --to F:/cw-backup
```

Name only what exists. Keep the ZIP private: it holds account identifiers and, with the Terraform state, storage keys. The script reads every file back from the ZIP and compares its SHA-256; `--check ZIP` repeats that later. Stop the app first if `cw-data` holds its database.

## Command-line tools

Regenerate tables and figures from a results directory:

```sh
python -m crosswitness.evaluate run RESULTS_DIR OUT_DIR
```

Create clearly labelled synthetic data for a local software check:

```sh
python -m crosswitness.evaluate synth RESULTS_DIR
```

Build the standalone analyst console:

```sh
python -m crosswitness.console build RESULTS_DIR console.html
```

## Development checks

```sh
python -m pip install -e ".[dev,app]"
python -m pytest -q
```

All cloud experiments belong in isolated, authorised test accounts. The web app never performs them; see [`docs/COLLECTOR.md`](docs/COLLECTOR.md) for collector requirements.
