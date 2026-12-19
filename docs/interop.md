# Interoperability checks

## Verified locally on 2026-12-18

| Surface | Result | Boundary |
| --- | --- | --- |
| Public discovery | `bsky.app`, `atproto.com` and `jay.bsky.team` resolved through their DID documents and hosted PDS metadata to `https://bsky.social`. | Public read-only discovery. No account credentials or hosted consent. |
| Confidential login | An isolated [reference PDS](https://github.com/bluesky-social/atproto/tree/main/packages/pds) 0.7.2 with OAuth provider 0.30.1 challenged PAR for a DPoP nonce, accepted the new proof, fetched client metadata and completed consent and code exchange. | Go 1.26.12, Node 24.22.3, a disposable account, synthetic `did:web` routing and private TLS. |
| Refresh and XRPC | A six-second provider token lifetime forced a refresh after an eight-second wait. The provider accepted the new token request. `/me` showed the fixture's expected handle and DID via `com.atproto.server.getSession`. | The baseline lifetime and short lifetime both passed. Scope was `atproto`. |
| Local logout | The session cookie was removed. An anonymous request and a replay of the old cookie both redirected away from `/me`. | Local session deletion only. |

The local run used the web example with a loopback bind and test-only DNS
and HTTPS routing in a separate checkout. The PDS served its actual OAuth
and XRPC routes. A command-line client handled cookies, forms and consent
instead of executing browser JavaScript. This did not exercise a hosted
authorization server's authenticated flow, public certificate provisioning
or another PDS implementation.

## Repeat live discovery

Use a public handle you are comfortable sending to DNS and the relevant
identity and metadata endpoints. Ordinary tests skip this network check.

```sh
AIRLOCK_TEST_HANDLE=bsky.app go test -count=1 -run TestLiveDiscovery -v ./discovery
```

## Browser and hosted-provider checklist

Use a dedicated test account and the [web example](getting-started.md).
Record the date, provider or implementation version, granted scope and
pass/fail result. Exclude credentials, callback URLs and request bodies.

1. Fetch the metadata on its public HTTPS URL without a cookie or redirect.
2. Sign in with a handle. Check the consent screen's client origin and
   requested scope. Verify the resulting account against the test DID.
3. Open `/me`. Confirm an authenticated request returns the expected account.
4. Leave the server running beyond token expiry and open `/me` again. Confirm
   the same account and a successful refresh using status-only diagnostics.
5. Sign out, then request `/me` again. It should redirect to the home page.
6. Start over, decline consent and verify no authenticated session appears.
   Repeat with another PDS implementation when available.

The [cross-instance test](../deployment_test.go) and [PostgreSQL
integration test](../internal/integration/postgres/transaction_test.go)
cover storage behavior separately from provider compatibility.
