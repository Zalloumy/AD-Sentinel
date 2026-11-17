# Contributing to AD-Sentinel

AD-Sentinel is an educational Active Directory security-auditing and access-review prototype. Contributions should prioritize **correctness, evidence, reproducible testing, and safety**.

## Before submitting changes

- Use **synthetic data only** in issues, screenshots, commits, and test fixtures. Never include real HR, employee, patient, or directory records.
- Run the Python suite: `python -m unittest discover -s tests -v`.
- Run the non-executing PowerShell lexical checker: `python tools/check_powershell_lexical.py`.
- If available, validate PowerShell **syntax** in a separate Windows test environment. A lexical pass does not prove PowerShell scripts are safe or functional.
- Document any behavior you did **not** test, including real Ollama and live Active Directory.
- Do not run lab setup scripts or audits against production Active Directory.
- Do not commit secrets, tokens, credential stores, SQLite data files, or private logs.

Security concerns should be shared privately with the repository owner, not posted with sensitive details in public issues.
