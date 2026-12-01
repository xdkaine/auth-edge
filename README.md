# Auth Edge

Give your apps a shared sign-in page backed by Active Directory. People use their existing directory accounts and verify with a passkey. Apps connect over OpenID Connect (OIDC).

Auth Edge is a self-hosted, single-issuer identity provider for organizations with Active Directory. Operators can customize the sign-in brand, application catalog, session policy, directory access and optional integrations. [Customization guide](docs/customization.md)

## Before you start

- **Docker host.** Use Linux with Docker Engine 25 or newer and Docker Compose 2.20.2 or newer. The first build downloads images and dependencies.
- **HTTPS hostname.** Point a dedicated DNS name at the host and allow inbound TCP ports 80 and 443 for Caddy. Keep the hostname stable because passkeys are bound to it.
- **Existing Active Directory.** The host needs network access to AD over LDAPS and must trust the directory certificate. Create a dedicated read-only bind account and choose a separate AD user to administer Auth.

Docker Compose runs Auth, PostgreSQL, Redis, and Caddy together. Each installation serves one issuer, such as `https://auth.example.com`.

## Quick start

### 1. Download and unpack

Download `auth-edge-v0.1.0-rc.3.tar.gz` and `SHA256SUMS` from the [v0.1.0-rc.3 release](https://github.com/xdkaine/auth-edge/releases/tag/v0.1.0-rc.3) into the same directory. The checksum must pass before extraction.

```sh
sha256sum -c SHA256SUMS &&
  tar -xzf auth-edge-v0.1.0-rc.3.tar.gz &&
  cd auth-edge-v0.1.0-rc.3 &&
  cp .env.example .env
```

### 2. Configure your hostname and directory

Edit `.env`. Replace these examples with your own values. `AUTH_ADMIN_CIDRS` is the management network as Caddy sees it.

```dotenv
AUTH_HOST=auth.example.com
AUTH_ADMIN_CIDRS=192.168.50.0/24
LDAP_URL=ldaps://dc.example.com:636
LDAP_DOMAIN=example.com
LDAP_SEARCH_BASE=DC=example,DC=com
LDAP_BIND_DN='CN=auth-reader,OU=Service Accounts,DC=example,DC=com'
AUTH_ADMIN_USERNAMES=auth-admin@example.com
```

If AD uses a private CA, put its PEM certificate at `config/directory-ca.pem` with permissions `0644` and uncomment `LDAP_CA_FILE`. You can also grant admin access through an AD group. [Configuration examples](.env.example)

### 3. Generate secrets and start Auth

```sh
docker compose run --rm --no-deps setup
```

Save the bind account password as a single line in `secrets/ldap-password` using a trusted editor. The setup command creates a restricted directory. Use an elevated editor if needed and set the password file permissions to `0600`.

```sh
docker compose up -d --build --wait
docker compose ps -a
```

Look for `auth`, `db`, and `redis` to be healthy, `caddy` to be running, and `migrate` to have exited with code `0`. The first build can take several minutes. [Startup troubleshooting](docs/operations.md#troubleshooting)

### 4. Enroll your first administrator

On the Docker host, replace the operator name and AD username, then run this command. The operator name identifies who issued the code in the audit log.

```sh
docker compose exec -e AUTH_MFA_OPERATOR=your-name auth \
  node scripts/run.mjs runtime/mfa-manage.js grant auth-admin@example.com
```

From your management network, open `https://auth.example.com/admin` and sign in with the AD password. The enrollment code expires in 15 minutes.

1. On the verification page, wait for the recovery check to finish.
2. Choose **Register a verification method**, enter the code, and select **Register passkey**.
3. Select **Use passkey** to finish signing in. Enroll a second passkey for recovery.

### 5. Connect an application

In **Applications**, register a client with the exact redirect URI supplied by your app. Give the app the issuer URL, client ID, and client secret. Configure **authorization code with PKCE (S256)** and complete a test sign-in.

For this example, the issuer is `https://auth.example.com` and discovery is at `https://auth.example.com/.well-known/openid-configuration`.

## More guides

- [Operations, encrypted backup, restore, and upgrades](docs/operations.md)
- [Runtime source and development tests](docs/runtime.md)
- [Security reporting](SECURITY.md)

The source is public for inspection. The maintainer has deferred choosing a license.
