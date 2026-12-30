# Customer Trust Security Platform

Big offline customer trust & security platform: trust center, disclosure, compliance, privacy, assurance, incident communication and AI data-use readiness — with dashboard, history, roadmap and reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "trust_center_published = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (50)

- [medium] No public trust/security center (transparency)
- [high] No security contact (security.txt) published (transparency)
- [high] No vulnerability disclosure policy (disclosure)
- [medium] No safe-harbor for researchers (disclosure)
- [high] SOC 2 / ISO 27001 status is unclear (compliance)
- [medium] No pentest summary available under NDA (assurance)
- [high] Subprocessors list is not published (privacy)
- [high] No DPA available for customers (privacy)
- [high] Privacy policy is outdated (privacy)
- [medium] Data retention periods are not published (privacy)
- [high] Data deletion process is not documented (privacy)
- [medium] Customers cannot export their data (privacy)
- [medium] SSO/SAML not available for enterprise (identity)
- [high] MFA not available for customers (identity)
- [medium] Customer audit logs are not available (transparency)
- [high] Encryption at rest is not documented (crypto)
- [high] Encryption in transit is not documented (crypto)
- [medium] Key management is not documented (crypto)
- [medium] Backup policy is not documented (resilience)
- [low] No uptime SLA published (resilience)
- [medium] No public status page (transparency)
- [high] No incident communication plan (incident)
- [critical] No breach-notification commitment/timeline (incident)
- [medium] No ready security questionnaire pack (assurance)
- [low] CAIQ/SIG questionnaire not completed (assurance)
- [medium] Employee background checks not done (people)
- [high] Staff security training not done (people)
- [high] Internal access reviews not done (identity)
- [high] Vendor security reviews not done (third-party)
- [medium] Secure SDLC is not documented (appsec)
- [medium] Dependency management is not documented (appsec)
- [medium] Vulnerability remediation SLA not published (disclosure)
- [medium] Patching cadence is not documented (operations)
- [medium] Logging/monitoring is not documented (operations)
- [medium] Data residency options are unclear (privacy)
- [high] GDPR readiness is not documented (compliance)
- [medium] Sector compliance (HIPAA etc.) is unclear (compliance)
- [high] AI data-use policy is not published (privacy)
- [critical] Customer data may train models without consent (privacy)
- [high] Annual pentest is not done (assurance)
- [low] Tabletop / red-team exercise not done (incident)
- [low] Cyber insurance coverage not reviewed (assurance)
- [low] Trust/security requests are not tracked (operations)
- [low] No security changelog / updates (transparency)
- [medium] Open-source licenses are not tracked (compliance)
- [medium] No SBOM available for customers (assurance)
- [medium] Customer security reviews are not supported (assurance)
- [high] Data processing locations are not listed (privacy)
- [low] Right-to-audit is not addressed in contracts (compliance)
- [medium] Security team is not contactable (transparency)

## License

MIT — see [LICENSE](LICENSE).
