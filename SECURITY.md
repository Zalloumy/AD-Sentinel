# Security and privacy

AD-Sentinel is an educational security-auditing and evidence-workflow prototype, **not a production-ready security product**. The included application binds to `127.0.0.1`, and the demo is intentionally synthetic. Never expose this local HTTP server directly to the internet or deploy its token-based demo sign-in mode publicly.

## Never commit

- Real employee records, patient records, HR exports, domain-controller logs, or private findings
- Database files under `data/` or `demo/data/`
- Password files such as `config/portal_users.json`, API tokens, keys, TLS certificates, or session URLs
- Unredacted screenshots showing real staff, organization names, domains, credentials, or tokens

The included `config/sentinel.config.json` contains **sample lab configuration** and synthetic `Healthclinic.local` addresses. Review it before using a different environment.

## Lab-only scripts

The `legacy/phase1` and `scripts/Add-SentinelLabTraps.ps1` files can **create or modify Active Directory users/groups**. They are historical lab setup materials, not part of the read-only demo. Do not execute them on production networks. The **auditor and GUI demo** are separate from those setup helpers.

The PowerShell assessment engine and isolation checks have not yet undergone an independently verified Windows runtime test for this GitHub preparation. Review [validation status](docs/VALIDATION.md) before attempting any real directory assessment.

## Responsible reporting

For a suspected vulnerability, do not post secrets or exploit details in a public GitHub issue. Contact the repository maintainer privately through GitHub.
