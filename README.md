# Auth Edge

Give your apps a shared sign-in page with passkeys. Each installation can manage local passkey accounts, use Active Directory, or delegate application sign-in to an upstream OIDC provider such as Microsoft Entra ID or Keycloak. Apps connect over OpenID Connect (OIDC).

Auth Edge is a self-hosted, single-issuer identity provider. For an installation without Active Directory, follow [Install with local accounts and connect BookStack](docs/local-accounts.md). For federation, follow [Sign in through Entra ID or Keycloak](docs/upstream-oidc.md). For an AD-backed installation, follow the steps below. [Customization guide](docs/customization.md)

For profile picture uploads, AD photo sync and relying-party settings, see [Profile pictures](docs/profile-pictures.md).

## Before you start

- **Docker host.** Use Linux with Docker Engine 25 or newer and Docker Compose 2.20.2 or newer. Release images are available for Linux amd64 and arm64.
- **HTTPS hostname.** Point a dedicated DNS name at the host and allow inbound TCP ports 80 and 443 for Caddy. Keep the hostname stable because passkeys are bound to it.
- **Existing Active Directory.** The host needs network access to AD over LDAPS and must trust the directory certificate. Create a dedicated read-only bind account and choose a separate AD user to administer Auth.

Docker Compose runs Auth, PostgreSQL, Redis, and Caddy together. Each installation serves one issuer, such as `https://auth.example.com`.

## Quick start

### 1. Download and unpack

Download `auth-edge-v0.1.0-rc.8.tar.gz` and `SHA256SUMS` from the [v0.1.0-rc.8 release](https://github.com/xdkaine/auth-edge/releases/tag/v0.1.0-rc.8) into the same directory. Verify the source bundle before extraction. The image loader checks the architecture-specific archive separately.

```sh
sha256sum --ignore-missing -c SHA256SUMS &&
  tar -xzf auth-edge-v0.1.0-rc.8.tar.gz &&
  cd auth-edge-v0.1.0-rc.8 &&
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

### 3. Load the release images, generate secrets and start Auth

```sh
sh scripts/load-images.sh
docker compose run --rm --no-deps setup
```

Save the bind account password as a single line in `secrets/ldap-password` using a trusted editor. The setup command creates a restricted directory. Use an elevated editor if needed and set the password file permissions to `0600`.

```sh
docker compose up -d --no-build --wait
docker compose ps -a
```

Look for `auth`, `db`, and `redis` to be healthy, `caddy` to be running, and `migrate` to have exited with code `0`. The first start downloads the pinned database, cache and proxy images. [Startup troubleshooting](docs/operations.md#troubleshooting)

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

## Receive updates

Choose **Watch → Custom → Releases** on the public repository. Each release supplies the same versioned application and migration images to every operator. Keep your issuer, credentials, keys and data private to your installation. [Upgrade an existing instance](docs/operations.md#upgrade-or-roll-back)

## More guides

- [Operations, encrypted backup, restore, and upgrades](docs/operations.md)
- [Runtime source and development tests](docs/runtime.md)
- [Security reporting](SECURITY.md)

The source is public for inspection. The maintainer has deferred choosing a license.
