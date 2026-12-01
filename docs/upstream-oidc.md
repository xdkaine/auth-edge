# Sign in through an upstream OIDC provider

Use this profile when application users authenticate at one Keycloak realm, one Microsoft Entra tenant, or another compatible OIDC issuer. Applications such as BookStack trust your Auth Edge issuer. Auth Edge validates the upstream ID token and issues a separate token for the application. The operator signs into the Auth Edge console with an independently enrolled local passkey.

## Register Auth Edge at your provider

Register a **confidential web client** for authorization code flow. Set its exact redirect URI to `https://<your-auth-host>/interaction/provider/oidc/callback`. The provider must support discovery, HTTPS, RS256 ID tokens, S256 PKCE, client-secret POST, and a fresh `auth_time` when requested. Auth Edge requests `openid profile email`.

- **Keycloak.** In the selected realm, create an OpenID Connect client. Enable client authentication and standard flow, set the redirect URI and copy the client secret. Use the full realm issuer, for example `https://sso.example.com/realms/staff`. Assign the profile and email scopes. Have the realm verify user email addresses. [Keycloak OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers)
- **Microsoft Entra ID.** Create a single-tenant app registration. Add the redirect URI under the **Web** platform, create a client secret, and use its **value** with the application (client) ID. Set the issuer to `https://login.microsoftonline.com/<directory-tenant-GUID>/v2.0`. Use the tenant GUID. Add the `email` and `auth_time` optional ID-token claims where needed, assign the intended users, and configure Conditional Access in the tenant. [Microsoft OIDC documentation](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)

## Start the installation

1. Follow the [download and image verification steps](../README.md). In `.env`, set `AUTH_HOST`, `AUTH_ADMIN_CIDRS` and the local operator's email in `AUTH_ADMIN_USERNAMES`. On Linux select `COMPOSE_FILE=compose.yaml:compose.upstream.yaml`. Leave LDAP settings empty.
2. Set `AUTH_UPSTREAM_ISSUER` and `AUTH_UPSTREAM_CLIENT_ID`. Set `AUTH_UPSTREAM_LABEL` to the name users should see, such as `Microsoft Entra ID`. Run `sh scripts/load-images.sh` and `docker compose run --rm --no-deps setup`. Place the upstream client secret in `secrets/upstream-client-secret` under the instance directory with owner-only access. For a private CA, mount its PEM file under the instance's `config/` directory and set `AUTH_UPSTREAM_CA_FILE=/etc/auth/config/<file>.pem`.
3. Run `docker compose up -d --no-build --wait`. Follow [local administrator enrollment](local-accounts.md#enroll-an-administrator-and-a-user) for the named operator. The local passkey opens the console. Application users receive access through assignments at the upstream provider.
4. Register BookStack from the Auth Edge console and [configure BookStack](local-accounts.md#connect-bookstack) with the **Auth Edge** issuer and its client registration. Start at BookStack's login page, choose the upstream button, and verify the user's profile after returning to BookStack. In a fresh browser, repeat sign-in and confirm it opens the same BookStack account.

## Identity, email and sign-in policy

The identity key is the exact upstream issuer and immutable subject. Display name and email are descriptive. Changing the upstream issuer or a pairwise client registration can give the same person a new identity. Plan account migration before changing either on an established installation. AD group restrictions continue to require AD membership. A federation session grants no local administrator privileges.

Auth Edge forwards the upstream email when its ID token includes boolean `email_verified: true`. Some directory providers, including Entra, can supply `email` without that flag. If BookStack requires email and the operator trusts how their directory assigns and maintains addresses, explicitly set `AUTH_UPSTREAM_TRUST_EMAIL=true`. Auth Edge then releases the address without asserting email verification. Keep downstream identity matching on `sub`. Review the relying party's handling of pre-existing users with matching email addresses before onboarding them.

A new Auth Edge login interaction requests fresh upstream authentication. Auth Edge enforces issuer, audience, signature, nonce, PKCE and token age. Apply MFA at the upstream provider. To require one specific signed `acr` value, set `AUTH_UPSTREAM_REQUIRED_ACR` to the context configured by that provider. A missing or different value denies sign-in. A federation alone does not assert native Auth Edge MFA. Its health endpoint reports `authenticationAuthority: oidc` and `mfaEnforced: false`. Existing Auth Edge and BookStack sessions follow their respective session lifetimes. For immediate offboarding, revoke active sessions at each service as appropriate.

For environment-managed deployments, set `AUTH_ENABLED_PROVIDERS=oidc`, `AUTH_MFA_REQUIRED=true` for local operator passkeys, and inject `AUTH_UPSTREAM_CLIENT_SECRET` with the other protected instance settings. To rotate the upstream secret, install the new value, recreate Auth Edge, verify a fresh application sign-in, then retire the old secret at the provider.
