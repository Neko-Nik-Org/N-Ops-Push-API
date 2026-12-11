# N-Ops Push API

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![gRPC](https://img.shields.io/badge/API-gRPC-244c5a)
![Docker](https://img.shields.io/badge/Docker-distroless-2496ED?logo=docker&logoColor=white)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17482/badge)](https://www.bestpractices.dev/projects/17482)

Push gateway for [N-Ops](https://nops.app), the open-source infrastructure control plane by Neko Nik, in partnership with YSPL.

**Documentation: [docs.nops.app/self-hosting/push-gateway](https://docs.nops.app/self-hosting/push-gateway)** · [Self-hosting](https://docs.nops.app/self-hosting) · [Mobile app](https://docs.nops.app/mobile) · [Security](https://docs.nops.app/security) · [Project status](https://docs.nops.app/get-started/status)

> A self-hosted push gateway for N-Ops. The Main API registers devices and hands over notifications that are already encrypted for each device and signed. The gateway checks the signature against the key pinned at registration and forwards the ciphertext to Apple Push Notification service (APNs) or Firebase Cloud Messaging (FCM HTTP v1). It never sees the notification text.

The model follows Nextcloud's push proxy (push-v2): the server that creates a
notification encrypts it per device and signs it; the proxy only holds the
provider credentials and forwards. Here the protocol is gRPC, and the
encryption is RSA-OAEP plus AES-GCM so notifications can be longer than one
RSA block.

---

## Features

- **APNs delivery** – Alert pushes with `mutable-content` for a Notification Service Extension, `time-sensitive` and `critical` interruption levels, silent `content-available` pushes; development and production endpoints per device; HTTP/2 with a `.p8` key.
- **FCM HTTP v1 delivery** – Data-only messages, so Android never displays ciphertext; targets Firebase installation IDs (FIDs) or legacy registration tokens; web clients through FCM's web SDK.
- **Cannot read content** – Notifications are encrypted for a key that exists only on the device. No user names, org names or message metadata are stored.
- **Signatures and key pinning** – Every registration and every notification is verified with RSA; the first signer key registered for a device is pinned against takeover.
- **API keys and mTLS** – Calls need an `x-api-key`; optionally every caller must present a client certificate.
- **Abuse limits** – Replay guard, per-key rate limit, batch and size caps, and a cap on how many devices are reported as `unknown` per hour.
- **Small and boring** – One Go process, one Postgres database, no admin UI, standard library HTTP clients for Apple and Google. The container runs as a non-root user with a health check.

## How it fits N-Ops

```
 app (iOS / Android / web)          Main API                         nops-push                  Apple / Google
 -------------------------          --------                         ---------                  --------------
 1. creates a device key pair,
    gets its push token
 2. sends token + provider +  ───►  stores user ↔ device,
    device PUBLIC key               picks device_identifier,
                                    signs it with the signer key
                                 3. RegisterDevice  ───────────────►  verifies signature,
                                                                      pins signer key,
                                                                      stores token
                                 4. new event for a user:
                                    for each of the user's devices
                                    SealAndSign(device key)
                                 5. Deliver(up to 100)  ───────────►  checks hash, signature,
                                                                      replay; sends  ──────────►  APNs / FCM
                                                                                                     │
 6. app decrypts nops-subject with the device PRIVATE key  ◄──────────────────────────────────────────┘
```

The Main API keeps the user, org and device mapping: it has to, because it
encrypts for each device. The gateway only knows devices.

## Requirements

- Go 1.26 or newer, `protoc` (`apt install protobuf-compiler` or `brew install protobuf`), and a Postgres instance (the bundled `docker compose` setup includes one). Or just Docker.
- For iOS: an Apple Developer account, an APNs auth key (`.p8`) and the app's bundle id.
- For Android or web: a Firebase project and a service account key for it.

At least one provider must be configured; either can be left out.

## Getting started

### With Docker Compose

```bash
cp .env.example .env
$EDITOR .env                  # API_KEYS, POSTGRES_PASSWORD, provider ids, host paths of key files
docker compose up -d --build  # also starts the postgres service
docker compose ps             # STATUS shows (healthy) after a few seconds
docker compose logs -f
```

### Locally

```bash
make tools        # protoc-gen-go and protoc-gen-go-grpc
make deps         # generate gen/ and write go.sum (commit go.sum afterwards)
make test         # all tests (internal/store needs POSTGRES_TEST_DSN, else it's skipped)
cp .env.example .env && $EDITOR .env   # point DATABASE_URL at your own Postgres instance
make run
```

### Try the whole flow

`nops-pushctl` plays both the Main API and the app:

```bash
make keys                                   # keys/signer.* and keys/device.*
export NOPS_API_KEY=<one of API_KEYS>
./bin/nops-pushctl register -id test-1 -provider fcm_fid -token <FID from a test phone>
./bin/nops-pushctl send     -id test-1 -token <same FID> -text "Disk full on db-1" -priority high
#   sent=1 failed=0 unknown=[]
#   nops-subject: AQEA...
./bin/nops-pushctl decrypt  -b64 <the nops-subject>    # prints: Disk full on db-1
./bin/nops-pushctl delete   -id test-1
```

With a made-up token the provider rejects the push and `send` prints
`failed=1` (or lists the device under `unknown`), which still proves the
gateway accepted, checked and forwarded the request.

## Configuration

All settings are environment variables (`internal/config/config.go`);
`.env.example` is an annotated template.

| Variable | Default | Meaning |
| --- | --- | --- |
| `API_KEYS` | empty | Comma-separated keys accepted in `x-api-key`, each ≥ 32 characters. Empty refuses every call. |
| `RATE_LIMIT_PER_MINUTE` | `1200` | Calls per minute per API key. |
| `LISTEN_ADDR` | `:50051` | gRPC listen address. |
| `HEALTH_ADDR` | `127.0.0.1:8081` | `GET /health` address. |
| `DATABASE_URL` | empty (required) | Postgres connection string. The table is created automatically on first connect. |
| `TLS_CERT`, `TLS_KEY` | empty | Server certificate and key. Empty means plaintext. |
| `TLS_CLIENT_CA` | empty | If set, every caller must present a certificate signed by this CA (mTLS). |
| `GRPC_REFLECTION` | `false` | Lets `grpcurl` discover the API. Development only. |
| `APNS_KEY_PATH` | empty | Path to the `.p8` key as the process sees it. |
| `APNS_KEY_ID`, `APNS_TEAM_ID` | empty | Key ID and Apple Developer Team ID. |
| `APNS_TOPIC` | empty | Bundle id of the iOS app. |
| `APNS_ALERT_TITLE` | `New notification` | Generic title shown if the app cannot decrypt in time. |
| `FCM_PROJECT_ID` | empty | Firebase project id. |
| `FCM_SERVICE_ACCOUNT_PATH` | empty | Path to the service account JSON. |

APNs is enabled when all four `APNS_*` key settings are set, FCM when both
`FCM_*` are set; a half-configured provider is a startup error, and so is no
provider at all. `docker-compose.yml` also reads `APNS_KEY_HOST_PATH`,
`FCM_SERVICE_ACCOUNT_HOST_PATH`, `TLS_DIR_HOST_PATH`, `BIND_ADDR`,
`PUBLISH_PORT`, and `POSTGRES_USER`/`POSTGRES_PASSWORD`/`POSTGRES_DB` for the
bundled `postgres` service (keep `POSTGRES_PASSWORD` in sync with the
password embedded in `DATABASE_URL`).

## Apple setup

1. In the Apple Developer portal, create a key with the Apple Push Notifications service capability and download the `.p8` (only once). Note its Key ID and your Team ID. One key covers development and production and all your apps.
2. Set `APNS_TOPIC` to the app's bundle id.
3. The app needs the Push Notifications capability and a Notification Service Extension that decrypts `nops-subject` (code below). For `CRITICAL` priority it also needs the `com.apple.developer.usernotifications.critical-alerts` entitlement, which Apple grants on request, and the user's separate permission; without it, send `HIGH`.

Each APNs device is registered with `DEVELOPMENT` (debug builds from Xcode)
or `PRODUCTION` (TestFlight and App Store) and is sent to the matching
endpoint. A token sent to the wrong endpoint comes back as `BadDeviceToken`,
the same answer as a dead token.

## Firebase setup

1. Use the Firebase project the Android app is built against; `FCM_PROJECT_ID` must match its `google-services.json`.
2. Make sure the Firebase Cloud Messaging API (V1) is enabled.
3. Project settings → Service accounts → Generate new private key. Mount the JSON read-only and point `FCM_SERVICE_ACCOUNT_PATH` at it.

Since 2026 Firebase recommends Firebase installation IDs (FIDs) over
registration tokens (Admin SDK v4.21.0 deprecated the token fields; there is
no removal date yet). Register new Android builds with `FCM_FID` and keep
`FCM_TOKEN` for older builds and for web.

The gateway signs a JWT with the service account key, exchanges it at the
key's `token_uri` for an access token with the `firebase.messaging` scope,
caches it, and calls `https://fcm.googleapis.com/v1/projects/<project>/messages:send`.

## gRPC API

Defined in [`proto/nops/push/v1/push.proto`](proto/nops/push/v1/push.proto).
Every call needs `x-api-key` metadata.

| RPC | What it does |
| --- | --- |
| `RegisterDevice` | Verifies `device_identifier_signature` with `signer_public_key`, pins that key, stores the push token. Call again whenever the token changes. |
| `DeleteDevice` | Verifies the signature against the pinned key and deletes. Succeeds if the device is unknown. |
| `Deliver` | Up to 100 notifications. Answers `sent`, `failed`, and `unknown`: devices the gateway does not know, or whose token the provider reports as permanently gone. Delete your own registration for every `unknown` id. |

| Status | Message | Meaning |
| --- | --- | --- |
| `UNAUTHENTICATED` | `MISSING_API_KEY`, `INVALID_API_KEY` | Header absent or wrong. |
| `RESOURCE_EXHAUSTED` | `RATE_LIMITED` | Over `RATE_LIMIT_PER_MINUTE`. |
| `INVALID_ARGUMENT` | `INVALID_DEVICE_IDENTIFIER`, `INVALID_SIGNER_PUBLIC_KEY`, `INVALID_SIGNATURE`, `INVALID_PROVIDER`, `INVALID_PUSH_TOKEN`, `INVALID_APNS_ENVIRONMENT`, `INVALID_BATCH_SIZE` | Fix the request. |
| `PERMISSION_DENIED` | `DEVICE_KEY_MISMATCH` | The device is pinned to another signer key. |
| `INTERNAL` | `INTERNAL` | Logged on the gateway; nothing more is returned. |

Problems with one notification inside `Deliver` never fail the call; they
count as `failed` and are logged.

Field rules: `device_identifier` is 1–256 characters of `[A-Za-z0-9+/=_-]`.
APNs tokens are 64–200 lowercase hex characters. FCM tokens are
32–4096 characters of `[A-Za-z0-9_:-]`, FIDs 16–64 of `[A-Za-z0-9_-]`.
`ciphertext` is 1–2048 bytes, `collapse_id` at most 64 bytes, `ttl_seconds`
0–2419200.

## The encryption format

`pkg/e2e` is the reference implementation; the Main API can import it
directly if it is written in Go.

**Ciphertext** (what travels as `nops-subject`, base64):

```
version     1 byte   = 1
keyLen      2 bytes  big endian
wrappedKey  keyLen   RSA-OAEP, SHA-256 and MGF1-SHA-256, of a fresh 32-byte AES key
nonce       12 bytes
sealed      rest     AES-256-GCM ciphertext followed by the 16-byte tag
```

**Signature**: RSA PKCS#1 v1.5 with SHA-512 over `e2e.SigningInput`, which is
`"nops-push/v1\0"` followed by each of these fields as a 4-byte big-endian
length and its bytes: `device_identifier`, `push_token_hash`, type
(`alert`/`background`), priority (`normal`/`high`/`critical`), `collapse_id`,
`ttl_seconds` in decimal, `ciphertext`. Changing any field breaks the
signature.

**Device registration signature**: the same RSA PKCS#1 v1.5 SHA-512 over the
UTF-8 bytes of `device_identifier`.

**Push token hash**: lowercase hex SHA-512 of the token string.

### Main API side (Go)

```go
// once per device and event
env, err := e2e.SealAndSign(signerKey, devicePublicKey, dev.Identifier, dev.PushToken,
	e2e.Options{Priority: "high", CollapseID: "incident-42"}, payloadJSON)

resp, err := client.Deliver(ctx, &pushv1.DeliverRequest{Notifications: []*pushv1.Notification{{
	DeviceIdentifier: env.DeviceIdentifier, PushTokenHash: env.PushTokenHash,
	Ciphertext: env.Ciphertext, Signature: env.Signature,
	Type: pushv1.NotificationType_ALERT, Priority: pushv1.Priority_HIGH,
	CollapseId: env.CollapseID, TtlSeconds: env.TTLSeconds,
}}})
for _, id := range resp.GetUnknown() {
	// delete your registration for id; the app registers again on next start
}
```

To push to a user or a whole org, the Main API looks up their devices and
sends one notification per device, in batches of up to 100. Keep the
plaintext small (well under 1.5 KB); put large content behind an id the app
fetches after opening.

### App side

Each app creates an RSA-2048 key pair once, keeps the private key on the
device, and sends the public key (PEM, `PUBLIC KEY`) to the Main API with its
push token. The push arrives with `nops-subject`; decrypt it like this.

Swift (Notification Service Extension):

```swift
import CryptoKit
import Security

enum NopsError: Error { case badFormat }

func openNopsSubject(_ b64: String, privateKey: SecKey) throws -> Data {
    guard let data = Data(base64Encoded: b64), data.count > 3, data[0] == 1 else { throw NopsError.badFormat }
    let keyLen = Int(data[1]) << 8 | Int(data[2])
    guard data.count >= 3 + keyLen + 12 + 16 else { throw NopsError.badFormat }
    let wrapped = data.subdata(in: 3..<(3 + keyLen))
    let nonce = data.subdata(in: (3 + keyLen)..<(3 + keyLen + 12))
    let sealed = data.subdata(in: (3 + keyLen + 12)..<data.count)

    var error: Unmanaged<CFError>?
    guard let rawKey = SecKeyCreateDecryptedData(privateKey, .rsaEncryptionOAEPSHA256,
                                                 wrapped as CFData, &error) as Data? else {
        throw error!.takeRetainedValue() as Error
    }
    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                    ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
    return try AES.GCM.open(box, using: SymmetricKey(data: rawKey))
}
```

Kotlin (in `FirebaseMessagingService.onMessageReceived`, then build the
notification yourself):

```kotlin
fun openNopsSubject(b64: String, devicePrivateKey: PrivateKey): ByteArray {
    val data = Base64.decode(b64, Base64.DEFAULT)
    require(data[0].toInt() == 1) { "unknown version" }
    val keyLen = ((data[1].toInt() and 0xff) shl 8) or (data[2].toInt() and 0xff)
    val wrapped = data.copyOfRange(3, 3 + keyLen)
    val nonce = data.copyOfRange(3 + keyLen, 3 + keyLen + 12)
    val sealed = data.copyOfRange(3 + keyLen + 12, data.size)

    val rsa = Cipher.getInstance("RSA/ECB/OAEPPadding")
    rsa.init(Cipher.DECRYPT_MODE, devicePrivateKey,
        OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))
    val aesKey = SecretKeySpec(rsa.doFinal(wrapped), "AES")

    val aes = Cipher.getInstance("AES/GCM/NoPadding")
    aes.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, nonce))
    return aes.doFinal(sealed)
}
```

Pass the OAEP parameters explicitly as above: both the digest and MGF1 must be
SHA-256. If the private key lives in Android Keystore, test decryption on the
oldest Android version you support, because Keystore's OAEP support varies
between versions. `nops-pushctl decrypt` is a quick way to check app output
against the reference.

## What the gateway sees and stores

It cannot read notifications. Per device it stores, in Postgres: the
`device_identifier` (chosen by the Main API), the pinned signer public key,
the provider, the push token and its hash, the APNs environment, and
created/updated timestamps. No user, org, IP address or message metadata.

In transit it sees which device gets a notification and when, its priority,
and the ciphertext size. Apple and Google see the same timing and targets.

Logs contain the method, result code, duration and an 8-character
fingerprint of the API key; device identifiers appear shortened to 8
characters; tokens and URLs that contain tokens are never logged. The
database holds push tokens in clear text: treat it and its backups as
sensitive.

## Security notes

- **Pinning.** The registration signature proves the caller holds the private key for `signer_public_key`. The first key registered for a `device_identifier` is pinned in one atomic SQL statement; a later registration under another key gets `DEVICE_KEY_MISMATCH`. A token refresh under the same key is accepted.
- **Two layers on Deliver.** The API key (and mTLS, if enabled) proves the caller may use the gateway; the per-notification signature proves the pinned signer created it.
- **Replays.** The gateway remembers `(device_identifier, signature)` for five minutes after a send and drops repeats, including duplicates inside one batch; it holds at most 16,384 entries. A failed send does not block a retry. The memory is per process: it is lost on restart and not shared between replicas, so run a single instance or accept replays inside the window.
- **Token hash.** A notification whose `push_token_hash` does not match the stored token fails; this catches a Main API that holds an outdated token.
- **Unknown cap.** At most 10 devices per hour are reported as `unknown` (never registered, or declared dead by Apple/Google); beyond that they count as `failed`. Apple answers a wrong-environment token like a dead one, and a misconfiguration should not make the Main API delete every registration at once.
- **Limits.** 1 MiB per gRPC message, 100 notifications per `Deliver`, 2048-byte ciphertext, 64-byte collapse id, 28-day TTL, `RATE_LIMIT_PER_MINUTE` per API key, 16 provider calls in parallel per request.
- **Transport.** Without `TLS_CERT` the gateway speaks plaintext gRPC and logs a warning. Use TLS, ideally mTLS, whenever the Main API is on another host.

## Operations

Logs are JSON on stdout. Provider failures log Apple's reason
(`status=400 reason=BadDeviceToken`) or FCM's error code
(`status=404 code=UNREGISTERED`):

| Message | Likely cause |
| --- | --- |
| `BadDeviceToken` | Dead token, or development/production mismatch. |
| `BadTopic`, `DeviceTokenNotForTopic` | `APNS_TOPIC` is not the app's bundle id. |
| `InvalidProviderToken`, `ExpiredProviderToken` | Wrong Key ID or Team ID, revoked key, or a wrong system clock. |
| `fcm: oauth exchange failed` | Wrong or revoked service account key, or a wrong clock. |
| `SENDER_ID_MISMATCH` | The token belongs to another Firebase project. |
| `push token hash does not match` | The Main API has an old token; it should re-register the device. |

When nothing arrives, check in this order: `docker compose ps` shows
`healthy`; the gateway log has `"msg":"rpc"` lines with
`"method":"/nops.push.v1.PushGateway/Deliver"` and `"code":"OK"`; then the
per-notification lines for that device; then the provider errors above.

**Rotating provider keys.** Create the new APNs key or service account key,
mount it, update the settings, restart, send a real notification, then revoke
the old key. Devices need no change.

**Rotating the signer key.** Devices are pinned to the old key. For each
device: `DeleteDevice` signed with the old key, then `RegisterDevice` with the
new key. Do it in the Main API as a one-off job.

**Backups.** The only state is the Postgres database at `DATABASE_URL`. If
it is lost, every `Deliver` reports devices as `unknown` (10 per hour, then
`failed`) until the Main API registers them again; re-registering all
devices from the Main API restores service at once. Back up the database
the same way you would any other Postgres instance (`pg_dump`, managed
snapshots, etc.).

## Limitations

- One gateway process talking to one Postgres database. The gateway itself keeps per-process in-memory state (replay guard, rate limiter), so running more than one gateway instance weakens those guarantees even though Postgres can take concurrent writers; treat it as one instance with a restart policy until that state is centralized too.
- No retry queue. A push that fails at the provider is reported as `failed`; the Main API decides whether to resend (with a new signature, since replays are blocked).
- No VoIP/PushKit calls yet, and no Web Push (VAPID) path: web clients go through FCM.
- The user/org-to-device mapping lives in the Main API.

## Testing

```bash
make test
```

Tests use generated keys and fake Apple and Google servers (HTTP/2 for APNs);
they never contact Apple or Google. Coverage by package:

| Package | What the tests prove |
| --- | --- |
| `pkg/e2e` | Seal/Open round trip, tamper and wrong-key rejection, every signed field matters, key parsing. |
| `internal/gateway` | Registration rules, key pinning, routing, forged/tampered/replayed entries rejected, unknown cap, and a full pipeline with the real APNs and FCM clients where each phone decrypts only its own push. |
| `internal/apns` | HTTP/2, headers, payload per priority and type, ES256 provider token, error classification, no token in errors. |
| `internal/fcm` | OAuth JWT exchange and caching, data-only payload, FID vs token, error classification. |
| `internal/store` | Postgres upsert, pinning. Needs `POSTGRES_TEST_DSN`, otherwise skipped. |
| `internal/grpcapi` | API key and rate limit, status codes, register and deliver over a real gRPC connection. |
| `internal/config`, `internal/auth`, `internal/health` | Settings validation, constant-time key match, health endpoint. |

### Verification status of this first version

The packages that use only the Go standard library (`pkg/e2e`,
`internal/gateway`, `internal/apns`, `internal/fcm`, `internal/config`,
`internal/auth`, `internal/health`) were built and their tests passed with
`-race`. The encryption and signature format was also checked independently:
a separate Python program decrypted and verified Go output using only the
description above. `internal/grpcapi`, `internal/store`, both `cmd/`
programs and their tests could not be compiled against the real gRPC and
Postgres libraries where this was written. They were type-checked against
stand-ins for those APIs, so the first `make deps && make test` on your
machine is their first real build: fix anything it reports before deploying.

## Project layout

```
cmd/nops-push/       the gateway (also: nops-push healthcheck)
cmd/nops-pushctl/    test client: keygen, register, send, delete, decrypt
proto/               the gRPC contract
gen/                 generated by `make gen` (not committed)
pkg/e2e/             encryption and signature format, for the Main API too
internal/gateway/    the rules; no gRPC or SQL in here
internal/apns/       APNs HTTP/2 client (standard library)
internal/fcm/        FCM v1 client with service-account OAuth (standard library)
internal/store/      Postgres
internal/grpcapi/    gRPC adapter and interceptor
internal/config/     environment variables
internal/auth/       API keys
internal/health/     GET /health
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md). Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Links

| | |
| --- | --- |
| **Documentation** | [Home](https://docs.nops.app) · [Get started](https://docs.nops.app/get-started) · [Quickstart](https://docs.nops.app/get-started/quickstart) · [Project status](https://docs.nops.app/get-started/status) · [Architecture](https://docs.nops.app/get-started/concepts/architecture) · [Guides](https://docs.nops.app/guides) · [Self-hosting](https://docs.nops.app/self-hosting) · [Push gateway](https://docs.nops.app/self-hosting/push-gateway) · [Agent](https://docs.nops.app/agent) · [API](https://docs.nops.app/api) · [Mobile](https://docs.nops.app/mobile) · [Security](https://docs.nops.app/security) · [Contributing](https://docs.nops.app/contributing) · [Changelog](https://docs.nops.app/changelog) |
| **Repositories** | [Main API](https://github.com/Neko-Nik-Org/N-Ops-Main-API) · [Admin UI](https://github.com/Neko-Nik-Org/N-Ops-Admin-UI) · [Mobile App](https://github.com/Neko-Nik-Org/N-Ops-Mobile-App) · [Push API](https://github.com/Neko-Nik-Org/N-Ops-Push-API) · [Agent](https://github.com/Neko-Nik-Org/N-Ops-Agent) · [Docs](https://github.com/Neko-Nik-Org/N-Ops-Docs) · [Website](https://github.com/Neko-Nik-Org/N-Ops-WebSite) · [PLD Cron](https://github.com/Neko-Nik-Org/N-Ops-PLD-Cron) · [Organization](https://github.com/Neko-Nik-Org) |
| **Docker images** | [Main API](https://hub.docker.com/r/neko7nik/n-ops-main-api) · [Admin UI](https://hub.docker.com/r/neko7nik/n-ops-admin-ui) · [PLD Cron](https://hub.docker.com/r/neko7nik/n-ops-pld-cron) |
| **Website** | [nops.app](https://nops.app) · [Pricing](https://nops.app/pricing) · [Roadmap](https://nops.app/roadmap) · [FAQ](https://nops.app/faq) · [Waitlist](https://nops.app/waitlist) · [Press](https://nops.app/press) · [YouTube](https://www.youtube.com/watch?v=ljCA4-unSYY) |
| **Help** | [Contact](https://nops.app/contact) · [Feedback](https://nops.app/feedback) · [Issues](https://github.com/Neko-Nik-Org/N-Ops-Main-API/issues) · [Releases](https://github.com/Neko-Nik-Org/N-Ops-Main-API/releases) · [Report a vulnerability](https://nops.app/security) |
| **Support the project** | [GitHub Sponsors](https://github.com/sponsors/Neko-Nik) · [Buy Me a Coffee](https://buymeacoffee.com/nekonik) · [PayPal](https://paypal.me/tnr777) |
| **Legal** | [Privacy](https://nops.app/privacy) · [Terms](https://nops.app/terms) · [GPL v3.0](https://nops.app/gpl) |
| **Company** | [Neko Nik](https://nekonik.org) · [YSPL](https://www.yukthi.com) |

## License

[GNU GPL v3.0](LICENSE).
