# Preparing v0.1.0

Use the [candidate release notes](../CHANGELOG.md) as the starting point.
This checklist describes publication work separately from local testing.

## Repository settings

Suggested GitHub description

> AT Protocol OAuth for Go web apps with verified sign-in, server-side sessions and authenticated XRPC.

Suggested topics

`go`, `golang`, `atproto`, `bluesky`, `oauth2`, `dpop`, `pkce`, `xrpc`

Confirm the license and copyright notice with the repository owner.
Enable [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository)
and check that the link in [SECURITY.md](../SECURITY.md) opens for a reporter.

## Publication checks

- Review the [migration guide](migration.md) against the exported API.
- Run [all local checks](../CONTRIBUTING.md) and confirm both CI jobs pass
  on the intended release commit.
- Record a [hosted browser sign-in](interop.md) using a designated test
  account, including refresh and logout. Keep provider limitations visible.
- Update the README installation instructions and date the changelog for
  the intended release. Verify the final commit and its review report.
- Once approved for publication, tag that reviewed commit `v0.1.0` and
  publish the GitHub release with the tested scope and known limitations.
- Verify `go get github.com/apogeekit/airlock@v0.1.0` from a fresh Go module
  with no local replacement. See [publishing a Go module](https://go.dev/doc/modules/publishing).
