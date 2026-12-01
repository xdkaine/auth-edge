# Runtime source

The initial release starts from a 104-module production baseline. The build copies the files under `runtime/` into the application image and verifies their SHA-256 hashes. The `lib/` directory also contains product code, including local account enrollment and lifecycle management.

`runtime-baseline.json` pins the source baseline. `runtime-portability.json` records the exact changes for independent installations. This keeps configuration changes reviewable without rebuilding from the older TypeScript tree or copying operational history. Future changes should be implemented in the maintained product source and reviewed with existing login, policy, and recovery behavior in mind.

Each instance serves one issuer with either local passkey accounts or the operator's AD directory. Private directory and Windows gateway integrations require explicit operator configuration. Application catalog entries come from the operator's registry. The public package keeps its own dependency lockfile.

## Build the product locally

From a configured checkout, `docker compose -f compose.yaml -f compose.build.yaml build auth migrate` builds the same two targets used for release. Application changes belong in this repository. Store instance settings separately and promote an explicit tested release when you are ready.

## Development tests

Use Docker, a current Node.js 22 release, and Chromium to run the clean-install suite.

```sh
npm ci
npm run build
npm test
npx playwright install chromium
node tests/acceptance.mjs
```

`npm run build` verifies the runtime inventory. `npm test` checks the version and runtime manifest. The acceptance suite uses a disposable Samba AD directory, fresh PostgreSQL and Redis volumes, a local HTTPS CA, and Chromium's virtual authenticator.

## Change a runtime module

Edit the module under `runtime/`. Keep `runtime-baseline.json` as the reference for the imported version. Add or update that module's entry in `runtime-portability.json` with the reason and the SHA-256 of the edited bytes. Use `sha256sum runtime/FILENAME` on Linux or `Get-FileHash` on Windows. Include the module and manifest in the same pull request. Shared instance configuration lives under `lib/`. Run the build, unit tests and clean-install test before tagging a new version.
