# Install with local accounts and connect BookStack

Use this mode for a new issuer whose users sign in with passkeys. Local accounts are invited by the operator. A person needs a browser and a user-verifying passkey, such as a platform authenticator or a compatible security key. Keep a second passkey for the administrator. AD installations continue to use the default Compose file. Keep each installation on its chosen identity source and canonical HTTPS hostname throughout upgrades.

## Start the service

1. Prepare a Linux Docker host, a dedicated DNS hostname and HTTPS as described in the [installation guide](../README.md). Download the release source archive and `SHA256SUMS`, verify the archive, unpack it and change into its directory. Copy `.env.example` to `.env`.
2. Set `AUTH_HOST` to your hostname, `AUTH_ADMIN_CIDRS` to your management network, and `AUTH_ADMIN_USERNAMES` to the first administrator's email address. Use lowercase addresses for accounts. The operator verifies account ownership before issuing invitations. Leave LDAP settings empty. Add this line to `.env` on Linux so install, backup and upgrade commands consistently select the local profile.

   ```dotenv
   COMPOSE_FILE=compose.yaml:compose.local.yaml
   ```

3. Load the architecture-specific release images, generate the installation keys, and start the service.

   ```sh
   sh scripts/load-images.sh
   docker compose run --rm --no-deps setup
   docker compose up -d --no-build --wait
   ```

## Enroll an administrator and a user

From the Docker host, invite the email address you configured as administrator. Replace the sample email, operator identifier and display name.

```sh
docker compose exec -e AUTH_MFA_OPERATOR=operator auth \
  node scripts/run.mjs lib/local-manage.cjs invite owner@example.com 'Library Owner'
```

Open `/account/activate` on your issuer, enter the one-time code and choose **Register passkey**. Verify the new passkey to finish. Open `/admin` from your management network and use your passkey. To enroll an ordinary user, repeat the invite command with their email and display name and deliver their code privately. Administrative access requires an explicit entry in `AUTH_ADMIN_USERNAMES`.

Each invitation expires after 15 minutes, can enroll one credential and replaces any outstanding invitation for that user. Users can add a second passkey from **Account security → Manage passkeys**. If a credential is lost, verify the user's identity. Use the following command to revoke existing factors, invalidate outstanding enrollment codes and issue a replacement invitation in one transaction. Deliver the replacement code privately.

```sh
docker compose exec -e AUTH_MFA_OPERATOR=operator auth \
  node scripts/run.mjs lib/local-manage.cjs recover reader@example.com
```

To offboard an account, run:

```sh
docker compose exec -e AUTH_MFA_OPERATOR=operator auth \
  node scripts/run.mjs lib/local-manage.cjs disable reader@example.com
```

Disabling the account revokes its Auth factors and invitations. Applications control sessions they have already issued. Keep independent recovery access for critical applications.

## Connect BookStack

1. In the Auth administration console, register BookStack as an OIDC application. Set the redirect URI to the BookStack site's exact HTTPS URL followed by `/oidc/callback`. Use the scopes `openid email profile` and retain the generated client ID and secret.
2. Set BookStack's `AUTH_METHOD=oidc`, `OIDC_NAME=Auth Edge`, `OIDC_ISSUER` to the Auth issuer URL, `OIDC_ISSUER_DISCOVER=true`, and `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` to the registration values. BookStack must trust the issuer's TLS certificate. Keep the existing BookStack administrator's recovery access when converting an existing site. [BookStack OIDC guide](https://www.bookstackapp.com/docs/admin/oidc-auth/)
3. Start sign-in from BookStack in a fresh browser session. Choose **Sign in with passkey**. Confirm that BookStack returns to the signed-in user's profile. Use its default stable subject mapping so later sign-ins return to the same BookStack user.

## Upgrade

Follow the [backup and upgrade procedure](operations.md#upgrade-or-roll-back). Retain the Compose project name, both Compose files selected via `.env`, private instance files, database and Redis volumes. After upgrade, open a fresh browser session and sign into BookStack with an already enrolled passkey. Confirm the same BookStack account and issuer signing keys.
