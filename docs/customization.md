# Configure an instance

Set the canonical hostname and display name in `.env`. `AUTH_DISPLAY_NAME` appears on the service directory, sign-in screens, admin console, passkeys, authenticator app codes, phone prompts and operational mail. It accepts up to 64 letters, numbers, spaces, periods, underscores and hyphens. The issuer hostname determines the WebAuthn relying-party ID. Choose it before enrolling users.

Use **Applications** in Admin to register clients and set redirect URLs, group mappings and per-client access. Publish a service through the directory editor to show it on the landing page. A new installation starts with an empty catalog. For an optional static client, set both `OIDC_CLIENT_ID` and `OIDC_REDIRECT_URIS`. Set `OIDC_POST_LOGOUT_URIS` if the client needs a post-logout redirect. The generated static client secret is in `secrets/auth-keys.json`.

Use the sign-in appearance editor for logos, colors and per-client page content. Use the session controls in Admin to change sign-in frequency across applications or for a specific client. Namespace role mappings to the consuming application. The Kubernetes integration recognizes the `k3s` namespace.

## Optional runtime features

Set `AUTH_FEATURE_ENV_FILE=./config/features.env` in `.env` to supply a private Docker Compose env file. Configuration files inside `config/` are mounted read-only at `/etc/auth/config/`. Give the Auth container user read access only to the files each enabled integration needs. Keep the env file outside that mounted directory if it contains credentials, protect it with mode `0600` and use its absolute host path for `AUTH_FEATURE_ENV_FILE`. Recreate the Auth container to apply changes. Main Compose settings such as `AUTH_HOST`, `AUTH_DISPLAY_NAME`, `AUTH_MFA_ALLOW_TOTP` and `AUTH_TURNSTILE_ENABLED` belong in `.env`.

| Feature | Operator settings |
| --- | --- |
| Directory failover | Set `LDAP_FALLBACK_URLS` to up to three comma-separated, certificate-verified LDAPS replicas of the same directory. |
| Phone approval | Supply both `AUTH_WEB_PUSH_PUBLIC_KEY` and `AUTH_WEB_PUSH_PRIVATE_KEY` for the installation's VAPID key pair. Users enroll their phones after completing sign-in. |
| Duo | Supply `AUTH_DUO_HOST`, `AUTH_DUO_INTEGRATION_KEY` and `AUTH_DUO_SECRET_KEY` from your own integration. |
| Mail app passwords | Set `AUTH_MAIL_APP_PASSWORDS=true`, IMAP and SMTP hostnames in `AUTH_MAIL_IMAP_HOST` and `AUTH_MAIL_SMTP_HOST`, semicolon-separated required group DNs in `AUTH_MAIL_APP_PASSWORD_GROUPS`, and a comma-separated account allowlist in `AUTH_MAIL_APP_PASSWORD_USERS`. The mail verifier uses a separate `AUTH_MAIL_VERIFY_TOKEN` and a private connection from the mail service. |
| Operational email | `AUTH_ADMIN_ALERT_EMAIL_TO` selects the recipient. `AUTH_ADMIN_ALERT_MAIL` is a single-line JSON object containing `host`, matching `servername`, `user`, `password`, `from` and a PEM `ca`. The transport uses verified SMTP TLS. |
| Operations evidence | `AUTH_EVIDENCE_DIR` points to an optional read-only provider directory inside the container. Existing adapters consume version 1 `backup.json` and `external.json` documents with an `observedAt` timestamp. `AUTH_MONITORING_CLIENT_IDS` selects registered applications to link in operations by comma-separated client ID. |
| Administrator deployment check | Supply `AUTH_CHECK_ADMIN` when running `runtime/deployment-check.js` through the operator wrapper. The account must be active and explicitly listed in `AUTH_ADMIN_USERNAMES`. |

## Private directory and Windows sign-in

The stock Caddy configuration removes incoming audience and verification headers. Deployments with a separate trusted private ingress can present a directory selected by that ingress. Set `AUTH_PRIVATE_DIRECTORY_FILE` to the mounted JSON path. Each entry has a unique `slug`, display `name`, HTTPS `url` and an `audience` of `user` or `management`. Management sees both sets. With this feature enabled, public requests to the root go to account sign-in. Directory visibility controls discovery. Each destination must enforce its own authorization.

The private ingress must overwrite client-supplied headers, authenticate its private clients, and set `X-Auth-Directory-Audience` and `X-Auth-Local-Verification` itself. Set the corresponding high-entropy `AUTH_TURNSTILE_LOCAL_BYPASS_KEY` only on the trusted ingress and Auth. This credential also grants the private Turnstile exemption. Keep the application port private and preserve the end-client IP through trusted proxies.

An operator who already runs a compatible Windows authentication gateway can set `AUTH_WINDOWS_SETTINGS_FILE` to a restricted JSON file. It binds the gateway to the exact `issuer`, HTTPS `start` URL, HTTPS `exchange` URL, `audience` origin, expiry in Unix seconds (`expires`), one `client_ip`, a `routine_clients` allowlist and named `identities` with `username`, `principal`, `guid` and `accountId`. Provide a dedicated 32-byte lowercase hex `proof_key` through the private mount. Both ends must implement the challenge and signed exchange in `runtime/windows-auth.js`. The gateway is operator-supplied. This adapter is off by default. The stock Compose clean-install suite exercises AD and passkeys.
