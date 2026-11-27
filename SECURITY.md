# Security Policy

## Open-Core Scope

This public repository contains the **Open-Core** infrastructure, cluster orchestration, reconciliation, and security-audit components of SilentConnect:

- `vpn-shop/vpn_shop/` — Core provisioning, SQLite/libSQL replication, 3X-UI reconciler, AmneziaWG multi-node manager & traffic accounting, OpenFlux manager, cluster watchdog, Cloudflare DNS failover, and HMAC bridge verification.
- `scripts/` — Zero-leak security audit scanner, git pre-commit / pre-push gates, 3-way failback merge engine, OpenFlux shard pool provisioner, and node hardening helpers.
- `tests/` — Automated unit, concurrency, failover, and security regression tests for the Open-Core stack.

Commercial/private components (payment gateways, Telegram bot storefront, web checkout UI, subscription delivery service, and production node configurations) are intentionally excluded from this repository and maintained privately.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please report them privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the **Security** tab of this repository.
2. Click **Advisories** -> **Report a vulnerability**.
3. Provide a clear description of the vulnerability, affected file(s) or component(s), steps to reproduce, and potential impact.

### Response Timeline

- **Acknowledgement**: Within 48 hours of submission.
- **Triage & Assessment**: Within 5 business days.
- **Remediation & Coordinated Disclosure**: Confirmed vulnerabilities are prioritized for immediate patching. Once a fix is released, we will coordinate disclosure and credit the reporter (if desired).

## Supported Versions

| Component | Supported |
| --- | --- |
| `main` branch (latest Open-Core release) | Yes |
| Older commits / unmaintained forks | No |

## Built-In OpSec & Zero-Leak Controls

Contributors should keep the repository's local git hooks enabled:

```bash
git config core.hooksPath .githooks
```

Every commit and pull request is verified by:
- `scripts/git_pre_commit.py` — Secret pattern scanning, conflict marker detection, and Python syntax checks.
- `scripts/security_audit_scanner.py --strict` — Full-tree zero-leak audit for credentials, private keys, production IPs, and forbidden binaries.
- `ruff` static analysis and `pytest` regression tests via GitHub Actions CI.
