# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x (including release candidates) | Yes |
| Earlier snapshots | No |

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/abdullah2nova/phishing-detector/security/advisories/new)
(the **Security** tab, then **Report a vulnerability**). Include:

- the affected component (API route, console page, migration, container image),
- the version or commit,
- steps to reproduce or a proof of concept,
- the impact you expect.

You can expect an acknowledgement within 5 working days and an initial
assessment within 10. Fixes are released as a patch version and credited in
[CHANGELOG.md](CHANGELOG.md) unless you prefer to stay anonymous.

## Scope

In scope: the Flask API, the web console, the database migrations and
policies, the Docker images and the CI configuration in this repository.

Out of scope: detection misses or false positives on their own (the engine is
a heuristic screening aid; see the README's *Limitations*), findings that need
a compromised host or database superuser, and denial of service by volume
against a deployment without the documented rate limits.

## Security design

The threat model, controls, assumptions and known residual risks are
documented in [docs/SECURITY.md](docs/SECURITY.md), with details in
[docs/AUTHENTICATION.md](docs/AUTHENTICATION.md),
[docs/AUTHORIZATION.md](docs/AUTHORIZATION.md),
[docs/ROW_LEVEL_SECURITY.md](docs/ROW_LEVEL_SECURITY.md),
[docs/IDENTITY_TRUST.md](docs/IDENTITY_TRUST.md) and
[docs/ENCRYPTION.md](docs/ENCRYPTION.md).
