# Phantom Deploy

A small Go service for teams that release manually after App Store review. A signed App Store Connect event can queue one preconfigured Coolify release job. No polling, background scheduler or GitHub Actions workflow is required.

```text
App Store Connect
  └─ signed version update
       └─ appstoreconnect/approvalwebhook
            ├─ verify exact bytes, event type and version ID
            ├─ confirm the app, platform, version and build with Apple
            ├─ verify the release job's commit and reserve a receipt
            └─ recheck the pin and queue the job in Coolify
```

The relay never publishes an app or touches a game database. The downstream job owns any rollout, health checks and store release.

## Run

Deploy the repository Dockerfile with a TLS proxy to port 8080. Check `GET /healthz`. Mount a dedicated persistent local volume at `/var/lib/phantom-deploy` writable by UID 65532. Give the service at least 35 seconds to drain on shutdown. Keep pull request previews disabled on this service.

For local development, run `go test ./...`, then `mkdir -p state` and `PHANTOM_STATE_DIR=state go run ./cmd/phantom-deploy`. With no listeners the server answers health checks and rejects webhook requests.

## Connect an app

1. Choose manual release in App Store Connect. Create a unique, random webhook secret for each listener. Use at least 32 characters.
2. Set the runtime-only secret `PHANTOM_APPS_B64` to standard base64 of a JSON array of listeners. Base64 is transport encoding. Protect it like the raw keys. Keep it out of build arguments, source files and logs.
3. Start each listener with only `alias` and `webhook_secret`. Subscribe to `APP_STORE_VERSION_APP_VERSION_STATE_UPDATED` at `POST /webhooks/appstoreconnect/{alias}/approval` on your HTTPS host. An authenticated test ping returns 204. A listener without a release ignores approvals.
4. Configure a dedicated Git-backed Dockerfile job with auto-deploy off, pinned to an immutable commit. Freeze its settings until it completes. Keep the relay and the job separate. Only the relay may follow a branch.
5. To arm the listener, add its complete `release` object and redeploy the relay before submitting the pinned build. Use a least-privilege team API key for Apple and a narrowly scoped Coolify token with read and deploy access. Coolify must be reachable via HTTPS.

| Listener field | Value |
| --- | --- |
| `alias` | Unique URL segment beginning with a lowercase letter, followed by lowercase letters, digits or hyphens, up to 48 characters |
| `webhook_secret` | App Store Connect webhook signing secret |
| `release.candidate` | Object with strings `app_id`, `version_id`, `version`, `platform` and `build_id`. Use Apple's resource IDs and platform enum. The build number is a separate value. |
| `release.issuer_id`, `release.key_id` | Team API issuer and key IDs |
| `release.private_key_base64` | Standard base64 of the complete team API key PEM |
| `release.coolify` | Object with `base_url` (HTTPS origin), `token`, `uuid` (job ID) and `commit` (40 lowercase hex digits) |

## Private Coolify routing

To reach a private reverse proxy, put a regular file named `coolify-route.json` in the persistent state directory. Set permissions to `0644` or stricter and allow the service to read it. Supply exactly two strings.

| Field | Value |
| --- | --- |
| `origin` | The exact HTTPS origin in each armed listener's `release.coolify.base_url`, including any explicit port |
| `ipv4` | The proxy's private IPv4 address in an RFC 1918 range |

Restart after changing the file. Coolify keeps its HTTP Host, TLS hostname, CA checks and port. The private connection bypasses environment proxies and public DNS and never follows redirects. An invalid file or mismatched origin blocks startup with armed listeners. Without the file, the server uses normal networking. Apple requests and delivery-only listeners are unaffected.

To check the pin without deploying, run `/phantom-deploy verify-pin` with the same state directory. Pipe one JSON object containing only `base_url`, `token`, `uuid` and `commit` from a secret store to standard input. The command requires the route file and sends only an application GET. It prints `pin verified` on success or `pin verification failed` and exits nonzero on failure. It never starts the server or writes receipts.

## Recovery

Only `PENDING_DEVELOPER_RELEASE` can trigger the job. Coolify accepts a resource UUID and reads its configuration separately. Keep the pin frozen and have the job check its release manifest before changing anything.

- **202** means Coolify acknowledged the queue. Check the downstream job for the rollout result.
- **204** acknowledges a test, ignored event or duplicate. It carries no rollout guarantee.
- **503** before reservation permits redelivery once the dependency is healthy. Check the receipt volume first if storage failed.
- An empty, reserved or review receipt blocks further attempts, even after a crash. Check Coolify deployment history before manually reconciling a held release. Never blindly retry an ambiguous dispatch.

Receipts use one local file per app, version and build. Preserve the volume across upgrades and run a single instance. A missed webhook requires operator redelivery.

[Apple webhooks](https://developer.apple.com/documentation/appstoreconnectapi/configuring-webhook-notifications) · [Coolify deployments](https://coolify.io/docs/api/endpoints/deployments/deploy-by-tag-or-uuid)
