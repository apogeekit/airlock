# Error handling

Check error identity with `errors.Is` and retrieve structured details with
`errors.As`. A failure can match multiple categories. Use the most specific
recovery action first.

| Signal | Recommended response |
| --- | --- |
| `ErrSignupUnsupported` | The server does not advertise `prompt=create`. Offer a different provider or sign-in by handle. |
| `ErrLoginNotFound` | The pending login is missing, expired, mismatched or consumed. Start again. |
| `*AuthorizationError` | A validated callback reported a denial or another OAuth error. Offer a fresh sign-in. |
| `ErrRefreshUncertain` | The authorization server may have spent the refresh token. Block reuse and initiate a new login. |
| `ErrReauthenticationRequired` | Remove the stale OAuth reference and ask the user to authorize again when needed. |
| `ErrSessionExpired` or `ErrSigningKeyUnavailable` | Check lifetime or key rollout. The existing login cannot refresh with this configuration. |
| `ErrInvalidGrant` or `ErrTokenSubjectMismatch` | Reject the attempted credentials. A refresh must invalidate only the affected revision. |
| `*StorageError` | Handle as a backend failure. If a rotation may have succeeded, keep the previous token blocked. |
| `*TokenEndpointError` | Inspect `StatusCode` and `Code` to classify the authorization server response. |
| `*XRPCError` | Zero status means a local input error. Otherwise inspect the HTTP status and untrusted server code. |
| `context.Canceled` or `context.DeadlineExceeded` | Stop waiting. An in-flight coordinated rotation can still commit. |

All unqualified names in the table are from `airlock`. The optional
`identity` package also exposes `ErrHandleNotFound` and `ErrHandleConflict`.
Never decide whether to retry by parsing error strings.

```go
// A handler can use this after a failed GetSession call.
func sessionErrorStatus(err error) int {
    var backend *airlock.StorageError
    switch {
    case errors.Is(err, airlock.ErrRefreshUncertain):
        // Block the affected OAuth session before starting another login.
        return http.StatusUnauthorized
    case errors.Is(err, airlock.ErrReauthenticationRequired):
        return http.StatusUnauthorized
    case errors.As(err, &backend):
        return http.StatusServiceUnavailable
    default:
        return http.StatusBadGateway
    }
}
```

## When a retry is unsafe

- A callback can consume a login even on denial or a failed token exchange.
  A failed session save returns no login result. Restart authorization.
- A gateway timeout or lost response can follow a successful token rotation.
  A durable store must block reuse of that revision even after a worker crash.
- An XRPC write may have succeeded before a transport, decoding or local
  persistence error. Check its effect using the operation's own identifiers
  before resubmitting. Airlock handles explicit DPoP challenges internally.
- A missing session during local logout already meets the deletion goal.
  A backend failure still needs cleanup. Do not report a successful deletion
  until the store confirms it or reports that the session is absent.

Display generic messages. Provider-supplied fields, query strings, bearer
references and underlying backend causes can contain sensitive information.
