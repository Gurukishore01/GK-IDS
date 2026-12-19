# GK IDS — Authentication Intrusion Detection System

Local Flask/SQLite cybersecurity portfolio prototype by Gurukishore T. Detects repeated failed authentication against known accounts; not a network IDS or production security product.

## Run locally
```sh
python -m pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. Use the displayed demo credentials only in this isolated lab. Database initializes automatically.

## Architecture
```mermaid
flowchart TD
 A[Local browser] --> B[Flask routes and CSRF checks]
 B --> C[Authentication and detection rules]
 C --> D[(SQLite users, events, alerts)]
 D --> E[Dashboard, logs, alerts and CSV export]
 B --> F[Isolated lab scenarios]
 F --> C
```

## Detection
Five failures within 60 seconds for a known account trigger a 300-second account lockout and an alert. Subsequent attempts are blocked until expiry. Successful authentication resets the failure window. Events record timestamp, account, source IP, outcome and simulation flag. Passwords are hashed with Werkzeug; SQL parameters are bound.

## Tests
```sh
python -m unittest discover -s tests -v
```
Windows Python 3.14 run: 3/3 passed (3.275 seconds). Tests cover lockout/recovery, spaced failures, and six GET routes. The supplied source includes the SQLite connection closure fix. Independent rerun was blocked by missing Flask in the review environment.

## Evidence
![Final dashboard](screenshots/07-dashboard.png)
![Automated tests](screenshots/09-tests.png)

See [project report](documentation/GK-IDS-report.pdf) and [sample CSV](documentation/sample-events.csv). Export contains 10 local events (7 simulated, 3 manual).

## Limitations
Loopback only; demo credentials intentionally public; no administrator authentication for monitoring pages; no external log ingestion, distributed attack correlation or production hardening. Account lockout can be abused to deny service. Unknown usernames are logged but do not trigger this account-based rule. Do not expose to the internet. No live database or backup code is included.
