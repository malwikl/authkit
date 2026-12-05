# AuthKit

`github.com/malwikl/authkit` is a Go library for adding users and authentication to small self-hosted web apps. It provides three modes:

- `none`: no sign-in gate.
- `passkey`: integrated WebAuthn registration and sign-in.
- `openidconnect`: OpenID Connect sign-in against a configured issuer, such as Pocket ID.

It also provides first-user bootstrap, single-use invitation codes, sessions, admin/member account roles, an HTTP API, and a reference sign-in and account UI. The UI can be branded with `UIConfig` or replaced completely. The provider API and `Store` interface are the stable integration boundary; recipe permissions and domain-specific roles remain the consuming app's responsibility.

## Storage

`SQLiteStore` adds `auth_*` tables to a caller-provided `*sql.DB`; it does not open or own a database connection. This is the recommended default when an app already uses SQLite: application data and auth records share backup and transaction boundaries, and deployment needs only one persistent file. AuthKit never creates app tables.

Implement `Store` to use another persistence model. A consuming app can adapt its current user store without copying provider logic. Store methods must enforce atomic first-user creation, single-use invitation redemption, and protection for the last administrator.

## Quick integration

```go
store, err := authkit.NewSQLiteStore(db)
if err != nil { return err }

provider, err := authkit.New(authkit.Config{
    Mode:          authkit.ModePasskey,
    DisplayName:   "My App",
    RPID:          "app.example.org",
    Origins:       []string{"https://app.example.org"},
    BootstrapCode: os.Getenv("AUTH_BOOTSTRAP_CODE"),
    SecureCookies: true,
}, store)
if err != nil { return err }

appMux := http.NewServeMux() // register application routes here
rootMux := http.NewServeMux()
rootMux.Handle("/auth", authkit.UIHandler(authkit.UIConfig{
    ApplicationName: "My App",
    AccentColor:     "#345c45",
    CSS:             ".card{max-width:42rem}",
}))
rootMux.Handle("/auth/", provider.Handler())
rootMux.Handle("/", provider.Require(appMux)) // keep /auth/* outside the app gate
appHandler := rootMux
```

For OpenID Connect, use `ModeOpenIDConnect` and set `OIDCIssuer`, `OIDCClientID`, `OIDCSecret`, `OIDCRedirect`, `Origins`, and a bootstrap code. Register `https://app.example.org/auth/openidconnect/callback` with your issuer and use the same URL for `OIDCRedirect`. Passkey origins must be exact origins and the RP ID must match the public hostname.

`UserFromContext` reads the authenticated user added by `Provider.Require`. `RequireRole(provider, handler, "admin")` and `HasRole(user, ...)` are small generic helpers. The built-in management API restricts account administration to `admin`; apps should add their own permission checks around their own routes.

## API and UI customization

Set `OIDCAccess` to `invite` for administrator-controlled enrollment, `all` for automatic enrollment of users from the configured issuer, or `group` for automatic enrollment of users in one of the configured groups. An empty mode defaults to `invite`, or to `group` if `OIDCRequiredGroups` contains groups. Explicit `invite` mode can also require group membership. Automatic enrollment requires an `OIDCEnrollmentStore` such as `SQLiteStore`. The first administrator still uses the bootstrap code.

When groups are configured, AuthKit requests the `groups` scope and requires an exact, case-sensitive match with any allowed group in the verified ID token. Group membership is checked before creating an account or session and is rechecked at each sign-in. The built-in UI supports English and German and uses the request’s `Accept-Language` header.

To enable account linking, configure `RPID` and `Origins` to match the existing passkeys and use an `OIDCLinkStore` such as `SQLiteStore`. Users select **Link an existing account**, complete OpenID Connect sign-in under the configured group policy, and verify the existing passkey. The verified issuer identity is linked to the account that owns the passkey. Linking supports one identity per issuer and local account, and the same issuer identity cannot be linked to two accounts. Existing unrestricted OpenID Connect sessions require a fresh sign-in after updating to the version that enables account linking.

Mount `provider.Handler()` under `/auth/`. The built-in endpoints expose status, passkey or OpenID Connect flows, logout, current user, invitation creation, and user administration. `UIHandler` is a functional reference UI that calls this API; use it as-is, customize its branding and return link with `UIConfig.ReturnURL` and `ReturnLabel`, or write an app-specific frontend that calls the same endpoints. Set `Config.ReturnURL` to the same local path to control the OpenID Connect success redirect. Both URLs default to `/`. If your store implements `InvitationLister`, administrators can view the names and expiry dates of active invitations. The shareable link is shown when an invitation is created. It deliberately contains no application navigation or domain-specific permission assumptions.

The package's in-memory WebAuthn and OIDC ceremony state is short-lived and single-process. Run one application instance behind the reverse proxy unless a future shared ceremony store is implemented. Passkey sessions default to 30 days; OpenID Connect sessions default to 24 hours. These are local app sessions, so disabling an account at the issuer does not immediately revoke an existing application session. An administrator can revoke it by removing the local user. HTTPS is required for passkeys outside localhost. Keep secure cookies enabled on public deployments.

## Installation

Run `go get github.com/malwikl/authkit@v0.3.1` in your application and import `github.com/malwikl/authkit`.

During joint development, a local Go workspace can include both the application and AuthKit. CI can use `GOWORK=off` to verify that the application builds against the released module.
