# Operate Auth Service

For a fresh installation, follow the [quick start](../README.md#quick-start).

## Management access

Set `AUTH_ADMIN_CIDRS` to the source ranges of your management devices or VPN as seen by Caddy. The bundled Caddy service is the direct ingress. If another proxy or Docker masks the client address, enforce the admin restriction at the ingress that sees the real address. Test `/admin` from both an allowed and a denied network.

Only Caddy publishes host ports. PostgreSQL and Redis stay on internal Compose networks. The migration job applies the schema and grants the application its limited database role. Auth runs as an unprivileged user inside its container.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Stack startup fails | Run `docker compose ps -a` and `docker compose logs --tail=100 migrate auth caddy`. Check `db` or `redis` logs if either is unhealthy. |
| The hostname fails over HTTPS | Check DNS, TCP ports 80 and 443, and the Caddy logs. |
| `/admin` returns HTTP 403 | Check the client address Caddy sees against `AUTH_ADMIN_CIDRS`. |
| The enrollment command fails | Check LDAPS reachability, the trusted directory CA, bind DN and password, search base, and the administrator's AD username. |
| An early passkey click fails | Let the verification page finish its recovery check, then retry. Restart sign-in if the page reports that it expired. |

## Backups and upgrades

Keep the encrypted PostgreSQL backup separate from the encrypted instance files and keys. Record the release version and keep a copy of its bundle. Redis holds active sessions and pending sign-ins. Recovery starts with a fresh Redis volume and users sign in again.

### Back up the instance

Install age on the backup and recovery hosts. Run the commands below in a protected Bash shell from the install directory.

- Set `DATA_RECIPIENT` and `CONFIG_RECIPIENT` to distinct age public recipients. Keep their recovery identities in separate protected storage.
- Set `BACKUP_DIR` to a new, empty protected directory outside the install directory.
- Schedule the backup for a time when you can pause sign-ins. The first Compose command stops Auth and Caddy.

```bash
set -euo pipefail
umask 077
docker compose stop caddy auth
docker compose exec -T db pg_dump -U auth_owner -d auth -Fc |
  age -r "$DATA_RECIPIENT" > "$BACKUP_DIR/auth-db.dump.age"
tar -czf - .env config secrets |
  age -r "$CONFIG_RECIPIENT" > "$BACKUP_DIR/auth-settings.tar.gz.age"
docker compose run --rm --no-deps -T --entrypoint tar caddy -cf - -C /data . |
  age -r "$CONFIG_RECIPIENT" > "$BACKUP_DIR/caddy-data.tar.age"
(cd "$BACKUP_DIR" && sha256sum auth-db.dump.age auth-settings.tar.gz.age caddy-data.tar.age > SHA256SUMS)
```

For a routine backup, run `(cd "$BACKUP_DIR" && sha256sum -c SHA256SUMS)` and restart the source with `docker compose up -d --wait`. For an isolated recovery test with the same issuer hostname, keep the source Auth instance stopped until the test is complete.

### Restore on another host

Extract the matching verified bundle into a fresh directory. AD-backed instances need connectivity to the same directory service. Local accounts, passkeys and invitations are in the Auth database. Use an empty Compose project, preserve the issuer hostname, and keep the recovery instance isolated from user traffic until it passes verification.

- Set `BACKUP_DIR` to the absolute path of the copied backup directory.
- Set `DATA_IDENTITY` and `CONFIG_IDENTITY` to the paths to the matching age identities.
- Load the matching release images with `sh scripts/load-images.sh`, then run these commands in Bash from the new install directory.

```bash
set -euo pipefail
umask 077
(cd "$BACKUP_DIR" && sha256sum -c SHA256SUMS)
age -d -i "$CONFIG_IDENTITY" "$BACKUP_DIR/auth-settings.tar.gz.age" | tar -xzf -
docker compose up -d --wait db
age -d -i "$DATA_IDENTITY" "$BACKUP_DIR/auth-db.dump.age" |
  docker compose exec -T db pg_restore --exit-on-error --no-owner --no-acl -U auth_owner -d auth
age -d -i "$CONFIG_IDENTITY" "$BACKUP_DIR/caddy-data.tar.age" |
  docker compose run --rm --no-deps -T --entrypoint tar caddy -xf - -C /data
docker compose up -d --no-build --wait
docker compose ps -a
```

The migration job grants the runtime role access after restore. Verify HTTPS, issuer discovery, and signing keys. Then sign in with an existing passkey and complete an OIDC authorization-code flow in a registered app before reconnecting user traffic.

#### Reuse images on the same architecture

You can reuse the application and migration images from a trusted host running the same release on the same CPU architecture. On that host, run this in the install directory.

```bash
version=$(cat VERSION)
docker image save -o auth-images.tar "auth-edge:$version" "auth-edge-migrate:$version"
sha256sum auth-images.tar > auth-images.sha256
```

Copy both files to the recovery host. Run this in the directory containing them.

```bash
sha256sum -c auth-images.sha256 && docker image load -i auth-images.tar
```

Use `--no-build` in the final Compose startup command above.

### Upgrade or roll back

1. Record the running release and Compose project name (`docker compose ls`). Keep that release, its images, a verified database backup and the matching configuration and keys.
2. Unpack the new release beside the old one. In the new release directory, set `COMPOSE_PROJECT_NAME` to the original project name in your shell or .env, and use the same private .env, feature settings and `AUTH_INSTANCE_DIR`. Use absolute paths for instance storage outside the release directory. Keep the issuer, database, volumes and signing/MFA keys stable.
3. Load the exact new images with `sh scripts/load-images.sh`. Rehearse migrations and sign-in on an isolated copy before choosing a rollout window.
4. In the window, stop the old Auth service before schema changes. Run `docker compose run --rm migrate` from the new release and proceed only on success. Run `docker compose up -d --no-build --wait`. Verify issuer, signing keys, an existing passkey and a registered application's sign-in.
5. For a compatible schema, use the previous bundle, project name, configuration and images to start the prior version. For an incompatible migration, restore the matching backup into a fresh project first. Preserve the failed instance for investigation.

## Existing orchestrated installations

The same application image accepts operator-managed settings with `AUTH_CONFIG_SOURCE=environment`. Supply the existing HTTPS issuer, database and Redis URLs, directory settings, LDAP bind password, admin configuration, signing keys, cookie keys, MFA key and client encryption key using your platform's secret manager. Supply the matching OIDC secret if using a static client. Use the image's default entrypoint. It supports a non-root UID selected by the orchestrator and a read-only root filesystem.

Keep each installation's configuration, directory, stores and private keys separate. Copy the release image into your private registry or import its archive into each eligible container-runtime node. Record the exact release and image ID in your deployment. The bundled migration job provisions a new Compose database and role. For an existing externally managed database, review schema and grants using its own migration process before rollout.
