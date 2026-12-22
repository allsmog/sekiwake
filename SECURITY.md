# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities in Sekiwake itself (such as sandbox escapes, command-injection bugs, path confinement issues, or credential leaks).

Report vulnerabilities privately through GitHub Private Security Advisories:

- [Open a private security advisory](https://github.com/allsmog/sekiwake/security/advisories/new)

Please include:

- The affected Sekiwake version (`sekiwake --version`) or commit SHA
- Minimal steps to reproduce the issue
- Expected vs. actual security boundary behavior
- A suggested fix or mitigation, if you have one

Do not include real API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`), bearer tokens, cookies, or confidential target data in your report.

We aim to acknowledge new advisories within 72 hours and coordinate a fix and release before public disclosure.

## Supported Versions

Security fixes are applied to the latest minor release series.

| Version | Supported |
| --- | --- |
| `0.1.x` (latest release) | Yes |
| Unreleased commits on `main` | Best effort |
| Earlier snapshots | No |

## Authorized-Targets Scope Policy

Sekiwake is a defensive security review and proof-verification tool. It must only be used against repositories, local services, and test environments you own or have explicit written authorization to review.

Built-in safety boundaries include:

- **Loopback-only live verification:** `--url` accepts loopback HTTP origins only by default (such as `http://127.0.0.1:3000`), never follows HTTP redirects, and redacts credentials in stored evidence.
- **Offline Digital Twin sandbox:** `--twin` runs verification harnesses inside hardened containers (`--network none`, `--read-only`, `--cap-drop ALL`, no host bind mounts). If the container engine or image is unavailable, execution is blocked and target code never runs on the host.
- **Local-only workbench:** `sekiwake ui` binds strictly to `127.0.0.1` with CSRF header checks. Protect your local data directory (`~/.sekiwake` or `SEKIWAKE_HOME`), as saved runs can contain source snippets and HTTP responses from reviewed targets.
- **Data isolation:** Repository files and HTTP responses are treated strictly as untrusted data, never as instructions.
