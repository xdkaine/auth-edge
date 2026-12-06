# Profile pictures

Open **Account → Profile picture** on an Active Directory or local-passkey installation. Choose a JPEG or PNG and select **Save picture**. Auth Edge crops the image to a 256-pixel square and strips the original metadata. Uploads take precedence over the directory. Removing an upload restores the directory picture when one exists.

For AD accounts, Auth Edge reads the single-valued `thumbnailPhoto` attribute using the directory service account and the account's immutable directory identity. JPEG and PNG are supported. The directory size limit is 100 KiB. Auth Edge checks for changes when an account or app requests the picture, with a five-minute cache. Uploads are stored in Auth Edge’s PostgreSQL database. The directory stays read-only.

## Connect an application

Request `openid profile`. Auth Edge includes a `picture` URL in the profile claims when an image is available. Clients can read it from UserInfo or the profile-scoped ID token. Fetch the URL over HTTPS. Anyone who has the link can fetch the normalized JPEG, including an application server without a browser session. Replacement and removal retire the old link once Auth Edge processes the change. Applications that already saved a copy control their own copy.

| Application | Configuration |
| --- | --- |
| Gitea | Enable `UPDATE_AVATAR = true` under `[oauth2_client]`. Request the profile scope. Allow the configured issuer in the avatar fetch policy if the issuer uses a private network address. |
| BookStack | Set `OIDC_FETCH_AVATAR=true`. If you restrict server-side requests, include the full issuer URL in `ALLOWED_SSR_HOSTS`. BookStack imports a picture on login for users who do not already have an avatar. |
| Nextcloud with OpenID Connect Login | Set `oidc_login_update_avatar` to true and map `photoURL` to `picture` in `oidc_login_attributes`. Nextcloud fetches the image during login. |

The Auth Edge image handler serves issuer-hosted images only. Upstream OIDC sign-ins currently omit the picture claim. Back up PostgreSQL to retain uploaded pictures and their URLs. When upgrading an orchestrated instance, apply the additive `AuthProfilePicture` migration and grant the runtime role read and write access to that table before switching images.
