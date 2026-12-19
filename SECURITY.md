# Reporting a security issue

Please keep suspected vulnerabilities private. Avoid public issues, pull
requests, discussions and CI logs containing security details.

Use [GitHub's private reporting form](https://github.com/apogeekit/airlock/security/advisories/new)
when **Report a vulnerability** is available on the repository's Security
tab. If private reporting is unavailable, email the maintainer directly
using the public author contact on [this maintainer commit](https://github.com/apogeekit/airlock/commit/58f4b47c02e5ccf37653a5189b259517fe813118).
Run `git show -s --format='%an <%ae>' 58f4b47` in a full checkout to find the address.
Ask for a private channel before sending sensitive evidence. Do not send details to
a GitHub no-reply address.

Include the affected commit or version, deployment assumptions, impact,
minimal reproduction with synthetic credentials and any suggested fix.
Remove signing keys, client assertions, DPoP proofs, tokens, state, session
IDs and callback URLs. Avoid testing against other people's accounts or
production infrastructure.

The maintainers can coordinate validation, a fix and disclosure with the
reporter in the private channel. Until the first release, please identify
the exact commit you tested. See the [deployment security guide](docs/security.md)
for operational precautions.
