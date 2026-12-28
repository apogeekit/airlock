# Interoperability checks

## Binary XRPC verified locally on 2026-12-28 UTC

Airlock uploaded two PNGs through the [reference PDS](https://github.com/bluesky-social/atproto/tree/main/packages/pds)
0.7.3 blob handlers with OAuth verifier 0.31.0. The first upload answered
a DPoP nonce challenge. The PDS returned JSON blob references and refused
reads before a record referenced each upload. After a fixture linked one
blob to a Space record and the other to a public record, the matching
queries returned the original bytes and `image/png`. Neither query could
read the other blob. Airlock rejected downloads over the caller's limit.
An `atproto`-only token received HTTP 403 for uploads and Space reads.

The test used Go 1.26.12, Node 24.22.3, private TLS, local routing, a
disposable SQLite actor store and disk blob storage. Synthetic account
lookup and locally issued DPoP-bound tokens replaced registration and
consent. It exercised the account's own Space repository. Hosted grants,
delegated reads and other PDS implementations remain unverified.

## Signup verified on 2026-12-27

| Surface | Result | Boundary |
| --- | --- | --- |
| Public entryway | Airlock found no protected resource document at `https://bsky.social` (HTTP 404), then verified [authorization server metadata](https://bsky.social/.well-known/oauth-authorization-server) advertising `create`. | Read-only discovery. No hosted signup or consent. |
| Registration | The [reference PDS](https://github.com/bluesky-social/atproto/tree/main/packages/pds) 0.7.2 with OAuth provider 0.30.1 accepted PAR after a nonce challenge, registered a dedicated account, and completed consent and code exchange. Airlock verified its `did:plc`, account PDS, issuer and handle. | Local provider, private TLS, test routing and a local PLC directory fixture serving the provider's creation operation. |
| Session and refresh | With `atproto` scope and an eight-second access token lifetime, `/me` returned the expected DID and handle both immediately and after refresh. Logout cleared the session. | The web example ran with in-memory stores and again with both PostgreSQL 17 stores. |
| Existing account | The same account authorized through a fresh signup request and through handle sign-in. Both returned the original DID. | A command-line client submitted forms and called the provider's signup, sign-in and consent routes. Browser JavaScript and public email delivery were outside this run. |

The local test used Go 1.26.12 and Node 24.22.3. A temporary Go build
overlay routed HTTPS to loopback and supplied the PostgreSQL stores for
the database run. The [offline flow tests](../flow_test.go) also exercise a
shared entryway where the account lives on a different PDS.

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

To check signup support without starting authorization or creating an account,
set the provider's HTTPS origin.

```sh
AIRLOCK_TEST_SIGNUP_PROVIDER=https://bsky.social go test -count=1 -run TestLiveSignupDiscovery -v ./internal/client
```

## Browser and hosted-provider checklist

Use a dedicated test account and the [web example](getting-started.md).
Record the date, provider or implementation version, granted scope and
pass/fail result. Exclude credentials, callback URLs and request bodies.

1. Fetch the metadata on its public HTTPS URL without a cookie or redirect.
2. Choose a supporting provider and select **Sign up**. Complete registration
   with a dedicated account. Check the client origin and requested scope on
   the consent screen. Verify the resulting DID, handle and account PDS.
3. Open `/me`. Confirm an authenticated request returns the expected account.
4. Leave the server running beyond token expiry and open `/me` again. Confirm
   the same account and a successful refresh using status-only diagnostics.
5. Sign out, then request `/me` again. It should redirect to the home page.
6. Sign in by handle. Verify that the DID matches the one returned at signup.
   Sign out, decline a fresh request and check that no session appears.
   Repeat with another PDS implementation when available.

The [cross-instance test](../deployment_test.go) and [PostgreSQL
integration test](../internal/integration/postgres/transaction_test.go)
cover storage behavior separately from provider compatibility.
