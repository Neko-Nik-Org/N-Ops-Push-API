> **Out of date.** This document describes the earlier design with a Postgres
> device table, `RegisterDevice`/`DeleteDevice` and per-device key pinning. The
> gateway is now stateless: each `Deliver` entry carries `provider`,
> `push_token` and `apns_environment`, and trust comes from the signer public
> keys in `SIGNER_PUBLIC_KEYS_PATH`. See the README and `push.proto` for the
> current design; this file has not been rewritten yet.

# nops-push — Technical Reference

Audience: engineers integrating a Main API with this gateway, or operating
or extending the gateway itself. For a plain-language overview, see
[EXPLAINED-SIMPLY.md](EXPLAINED-SIMPLY.md). For setup/config, see the
[README](../README.md).

## 1. System role and trust boundary

nops-push is a single-purpose push delivery gateway. It holds provider
credentials (APNs `.p8` key, FCM service-account JSON) and forwards
pre-encrypted, pre-signed payloads to APNs and FCM HTTP v1. It is
**content-blind by design**: the only cryptographic material it ever holds
is each device's *public* key, never a private key, and never plaintext.

```
┌────────────┐   gRPC, x-api-key    ┌────────────┐   HTTPS/HTTP2    ┌─────────────┐
│  Main API  │ ───────────────────► │  nops-push │ ───────────────► │ APNs / FCM  │
│ (identity, │                      │ (routing,  │                  │ (transport  │
│  org/user, │ ◄─────────────────── │  signing   │ ◄─────────────── │  only)      │
│  signer    │   sent/failed/       │  checks,   │   per-provider   │             │
│  key)      │   unknown            │  replay)   │   status         │             │
└────────────┘                      └────────────┘                  └─────────────┘
                                           │
                                           ▼
                                     Postgres (devices table)
                               device_identifier → pinned
                               signer public key, provider,
                               push token, APNs environment
```

The gateway has no concept of a user, organization, or group — only
`device_identifier`. All identity and fan-out logic lives in the Main API
(see §6).

## 2. Transport contract

Protocol: gRPC over HTTP/2, defined in
[`proto/nops/push/v1/push.proto`](../proto/nops/push/v1/push.proto).

| Property | Value |
| --- | --- |
| Default listen address | `:50051` (`LISTEN_ADDR`) |
| Max message size | 1 MiB (`grpc.MaxRecvMsgSize`, [cmd/nops-push/main.go:111](../cmd/nops-push/main.go#L111)) |
| Auth | `x-api-key` gRPC metadata, constant-time compare, required on every call except `grpc.health.v1.Health` |
| TLS | Off by default (plaintext, logs a warning); `TLS_CERT`/`TLS_KEY` enable server TLS; `TLS_CLIENT_CA` additionally enforces mTLS |
| Reflection | Off by default; `GRPC_REFLECTION=true` for `grpcurl` in development only |

Every unary call passes through `grpcapi.UnaryGuard` ([internal/grpcapi/interceptors.go](../internal/grpcapi/interceptors.go)), which performs, in order: API key lookup → rate-limit check → handler dispatch → one structured JSON log line (`method`, `code`, `ms`, 8-char key fingerprint). Health checks bypass the guard entirely and are unlogged.

## 3. RPC reference

### `RegisterDevice(RegisterDeviceRequest) → RegisterDeviceResponse`

Idempotent upsert, with key pinning enforced atomically in SQL
([internal/store/store.go:65-78](../internal/store/store.go#L65-L78)):

```sql
INSERT ... ON CONFLICT(device_identifier) DO UPDATE SET ...
WHERE devices.signer_public_key = excluded.signer_public_key
```

If the row exists under a different `signer_public_key`, the `WHERE`
clause suppresses the update, 0 rows are affected, and the handler returns
`PERMISSION_DENIED` / `DEVICE_KEY_MISMATCH`. This makes "first writer wins"
a single-statement guarantee with no read-then-write race.

| Field | Constraint |
| --- | --- |
| `device_identifier` | `^[A-Za-z0-9+/=_-]{1,256}$` |
| `device_identifier_signature` | RSA PKCS#1v1.5/SHA-512 over the raw UTF-8 bytes of `device_identifier`, verified against `signer_public_key` |
| `signer_public_key` | PEM `PUBLIC KEY`, RSA 2048–8192 bits |
| `provider` | `APNS` \| `FCM_TOKEN` \| `FCM_FID` |
| `push_token` | APNs: `^[0-9a-f]{64,200}$`; FCM token: 32–4096 chars `[A-Za-z0-9_:-]`; FID: 16–64 chars `[A-Za-z0-9_-]` |
| `apns_environment` | Required iff `provider == APNS`; `DEVELOPMENT` \| `PRODUCTION` |

### `DeleteDevice(DeleteDeviceRequest) → DeleteDeviceResponse`

Verifies `device_identifier_signature` against the **currently pinned**
key (not a caller-supplied one — there is nothing else to check it
against), then deletes. Unconditionally succeeds if the row doesn't exist
(idempotent delete, no information leak about whether a device was ever
registered).

### `Deliver(DeliverRequest) → DeliverResponse`

Batched send, ≤100 `Notification` entries per call (`gateway.MaxBatch`).
Each entry is processed independently:

1. Structural validation (lengths/charsets per §3 table above).
2. Lookup by `device_identifier`; absent → counted in `unknown`.
3. `push_token_hash` compared against the stored token's SHA-512 — a
   mismatch fails the entry (catches a stale Main API cache) without
   touching the stored registration.
4. Signature verified over `e2e.SigningInput(...)` (§4) against the
   pinned `signer_public_key`.
5. Replay check: `(device_identifier, signature)` seen in the last 5
   minutes → dropped silently, not counted as failed or sent.
6. Dispatched to the matching provider client (`internal/apns` or
   `internal/fcm`), up to 16 in flight concurrently (`sendParallel`).
7. Provider-reported permanent failure (`BadDeviceToken`, FCM
   `UNREGISTERED`, etc.) → counted in `unknown`, capped at 10/hour
   (`unknownPerHour`) across the whole process; beyond the cap, further
   permanent failures count as `failed` instead, so a single
   misconfiguration (wrong FCM project, expired `.p8`) cannot cause the
   Main API to mass-delete every device registration in one response.

One malformed or rejected notification never aborts the batch or the
`Deliver` RPC itself — it is reflected only in the response's
`failed`/`unknown` counts.

### Status code mapping

| gRPC code | Message | Trigger |
| --- | --- | --- |
| `UNAUTHENTICATED` | `MISSING_API_KEY` / `INVALID_API_KEY` | header absent / no match |
| `RESOURCE_EXHAUSTED` | `RATE_LIMITED` | over `RATE_LIMIT_PER_MINUTE` for that key |
| `INVALID_ARGUMENT` | `INVALID_*` | field fails validation (see `internal/gateway/limits.go`) |
| `PERMISSION_DENIED` | `DEVICE_KEY_MISMATCH` | signer key ≠ pinned key |
| `INTERNAL` | `INTERNAL` | unexpected error; full detail goes to the server log only, never to the caller |

## 4. Wire format: `pkg/e2e`

Reference implementation: [`pkg/e2e/e2e.go`](../pkg/e2e/e2e.go). This is
the one artifact that must be reproduced byte-for-byte on both the Main
API (sealing) and the client app (opening) — treat it as a frozen
protocol, not an implementation detail.

### Envelope (`nops-subject`, base64 over the wire)

```
offset  size      field
0       1         version = 0x01
1       2         keyLen (big-endian uint16)
3       keyLen    wrappedKey = RSA-OAEP(SHA-256, MGF1-SHA256) of a fresh 32-byte AES-256 key
3+keyLen 12        nonce (AES-GCM IV)
+12     remainder  sealed = AES-256-GCM ciphertext || 16-byte authentication tag
```

A fresh AES key is generated per message (hybrid encryption — RSA can't
bulk-encrypt arbitrarily long plaintext, AES-GCM can and gives you AEAD).
`keyLen` varies with the signer's RSA key size (2048–8192 bits), which is
why it's an explicit length-prefixed field rather than a fixed offset.

### Signature

RSA PKCS#1v1.5 / SHA-512 over `SigningInput`, defined as the ASCII domain
separator `"nops-push/v1\0"` followed by each of these fields, each
encoded as a 4-byte big-endian length prefix + raw bytes:

```
device_identifier, push_token_hash, type ("alert"|"background"),
priority ("normal"|"high"|"critical"), collapse_id,
ttl_seconds (decimal ASCII), ciphertext
```

Every field that affects delivery is covered by the signature — an
attacker who can observe traffic cannot replay a notification with its
priority or TTL silently altered, because that would invalidate the
signature.

### Registration signature

Same algorithm (RSA PKCS#1v1.5/SHA-512), over the raw UTF-8 bytes of
`device_identifier` alone — simpler because there's no per-field
flexibility to protect at registration time.

### Push token hash

Lowercase hex SHA-512 of the raw token string. Stored alongside the
plaintext token so `Deliver` can cheaply detect a stale Main API cache
without re-hashing the stored token on every call comparison (it's
precomputed at `Upsert` time).

## 5. Provider adapters

### APNs (`internal/apns`)

- HTTP/2 to `api.push.apple.com` (production) or `api.sandbox.push.apple.com`
  (development), selected per device by `apns_environment`.
- Auth: ES256 provider token (JWT) signed with the `.p8` key, cached and
  refreshed per Apple's token-reuse guidance.
- Headers set per push: `apns-topic` (bundle id), `apns-push-type`
  (`alert`/`background`), `apns-priority`.
- Payload shape driven by `NotificationType`/`Priority`:
  `content-available: 1` for `BACKGROUND`, `mutable-content: 1` to enable
  a Notification Service Extension (required for the app to decrypt
  before display), `interruption-level: time-sensitive`/`critical` for
  `HIGH`/`CRITICAL` (the latter needs Apple's critical-alerts
  entitlement — without it, APNs accepts the push but the OS treats it as
  a normal alert).
- A `BadDeviceToken` response is indistinguishable from "wrong
  environment" vs. "truly dead token" — both land in `unknown`.

### FCM (`internal/fcm`)

- FCM HTTP v1: `POST https://fcm.googleapis.com/v1/projects/{project}/messages:send`.
- Auth: service-account JWT exchanged for an OAuth access token at the
  key's `token_uri`, scope `firebase.messaging`, cached until near
  expiry.
- Messages are **data-only** — no `notification` block — specifically so
  Android never renders raw ciphertext as a system notification; the
  receiving app's `FirebaseMessagingService`/JS handler must decrypt and
  construct its own notification.
- Supports both FCM registration tokens (`FCM_TOKEN`, legacy) and
  Firebase installation IDs (`FCM_FID`, current recommendation since the
  Admin SDK deprecated token-centric APIs; no removal date set as of
  writing). New Android builds should register with `FCM_FID`; keep
  `FCM_TOKEN` support for older builds and web clients, which still use
  registration tokens via the FCM web SDK.
- `SENDER_ID_MISMATCH` means the token belongs to a different Firebase
  project than `FCM_PROJECT_ID` — a configuration error, not a dead
  device.

## 6. Identity, fan-out, and multi-device model

The gateway is intentionally ignorant of all of this — it's documented
here because it's the shape every Main API integration has to build on
top.

**One device = one `device_identifier` = one key pair.** A user with an
iPhone, an Android phone, and a browser session has three independent
registrations, three independent RSA key pairs (private keys never leave
their device), and three different `provider` values. There is no shared
"user" concept at the protocol level — the Main API's own tables are what
tie three `device_identifier`s back to one `user_id`.

**Fan-out (to one user's devices, or to a group) is the same operation at
every scale**: resolve a set of `(device_identifier, device_public_key)`
pairs, call `e2e.SealAndSign` once per device (this is the expensive,
O(devices) step — it cannot be batched, because each device has a
different public key and therefore a different wrapped AES key), then
submit the resulting `Notification` messages in `Deliver` batches of ≤100.
A 500-device fan-out is 5 `Deliver` calls, not a special mode.

**`collapse_id` dedupes per device, not across a user's devices.** Sending
the same alert to three of a user's devices with the same `collapse_id`
replaces a previous banner independently on each device; it does not
collapse the three devices' banners into one.

## 7. Data at rest

A single Postgres database (`DATABASE_URL`), accessed through
`database/sql` with the pure-Go `pgx/v5/stdlib` driver — no cgo, no libc
dependency, which is why the production image is built on
`distroless/static` rather than `distroless/base`. The connection pool is
capped at 10 open connections (`db.SetMaxOpenConns(10)`); unlike the prior
SQLite-backed store, there is no single-writer restriction — Postgres's
own MVCC handles concurrent `Deliver`/`RegisterDevice` calls natively.

```sql
CREATE TABLE devices (
  device_identifier TEXT PRIMARY KEY,
  signer_public_key TEXT   NOT NULL,
  provider          TEXT   NOT NULL,
  push_token        TEXT   NOT NULL,   -- stored in clear text
  push_token_hash   TEXT   NOT NULL,
  apns_environment  TEXT   NOT NULL DEFAULT '',
  created_at        BIGINT NOT NULL,
  updated_at        BIGINT NOT NULL
);
```

(`created_at`/`updated_at` are `BIGINT`, not `INTEGER` — Postgres's
`INTEGER` is a fixed 4 bytes and would overflow a Unix timestamp in 2038;
SQLite's old `INTEGER` column was dynamically sized up to 8 bytes
regardless of the declared type, so this needed to change explicitly
during the migration, not just a syntax find-and-replace.)

No user id, organization id, IP address, or message content is ever
stored. Push tokens are plaintext at rest — the database and its backups
must be treated as sensitive, equivalent in sensitivity to a session-token
store.

The atomic key-pinning upsert (§3, `RegisterDevice`) is unchanged by the
migration: `INSERT ... ON CONFLICT (...) DO UPDATE SET ... WHERE ...` is
genuinely the same statement in both engines — Postgres is in fact where
SQLite's `ON CONFLICT` upsert syntax originally came from.

## 8. Operational characteristics

| Concern | Behavior |
| --- | --- |
| Horizontal scale | Not supported today despite Postgres itself handling concurrent writers fine — the replay guard and rate limiter are per-process in-memory state (row below), so N gateway replicas would each enforce replay protection and rate limits independently rather than jointly. Run one instance with a restart policy until that state is centralized (e.g. moved to Postgres or Redis). |
| Rate limiting | Per API-key, in-memory, `RATE_LIMIT_PER_MINUTE` (default 1200), reset per rolling minute. Counts RPC calls, not notifications inside a `Deliver` batch — larger batches reduce call count without affecting this limit. |
| Replay window | 5 minutes, LRU-bounded at 16,384 entries (`replayCapacity`), in-memory — resets on restart, which is acceptable since a restart also means the process can't have "already sent" anything new in the gap. |
| Retry | None. A `failed` result is terminal for that attempt; the Main API decides whether to resend, which requires a new signature (the old one would be caught by replay protection). |
| Health | `GET {HEALTH_ADDR}/health` plus the standard gRPC health service; `docker compose ps` reports `(healthy)` once both pass. |
| Logging | Structured JSON on stdout. Per call: method, gRPC status code, duration, 8-char key fingerprint. Device identifiers are truncated to 8 characters in logs; tokens and any URL containing a token are never logged. |
| Backup/recovery | The only state is the Postgres database at `DATABASE_URL` — back it up the way you'd back up any Postgres instance (`pg_dump`, managed snapshots). Total loss still degrades gracefully: every `Deliver` reports affected devices as `unknown` (10/hour, then `failed`) until the Main API re-registers them — a bulk re-registration job restores full service immediately, with no gateway-side recovery step needed. |

## 9. Key rotation

**Provider credentials** (APNs `.p8`, FCM service account): mount the new
file, update config, restart, verify with a real send, then revoke the
old credential at Apple/Google. No device-side changes required.

**Signer key** (Main API's own RSA key pair used to sign registrations
and notifications): devices remain pinned to whichever key registered
them. Rotation is a per-device operation —
`DeleteDevice` signed with the old key, then `RegisterDevice` signed with
the new key — run as a batch job from the Main API. There is no
bulk-rekey RPC; this is by design, since it's the same pinning mechanism
that prevents unauthorized takeover.

## 10. Known limitations (architectural, not bugs)

- **No VoIP/CallKit-style ringing.** The current `NotificationType`
  enum (`ALERT`, `BACKGROUND`) has no equivalent to an APNs PushKit `voip`
  push type. Implementing it requires: a distinct provider/token type
  (PushKit tokens are registered separately from regular APNs tokens on
  iOS), forcing `apns-push-type: voip` in `internal/apns`, and app-side
  `PKPushRegistry`/`CXProvider` integration — none of which exists today.
  Android's equivalent (high-priority data message + app-built full-screen
  ringing UI) is already transport-compatible with `BACKGROUND`/`CRITICAL`
  today; the gap there is entirely client-side.
- **No Web Push (VAPID).** Web clients are routed through FCM's web SDK
  using `FCM_TOKEN`, not a native Web Push/VAPID path. A fully closed
  browser tab cannot be woken the way a native app can regardless.
- **No retry queue.** Transient provider failures are surfaced, not
  retried internally.
- **Single point of failure by design.** There is no clustering story;
  "small and boring" is a stated goal, not an oversight to be fixed later.

## 11. Testing strategy

| Package | Coverage |
| --- | --- |
| `pkg/e2e` | Seal/open round trip, tamper detection on every signed field, wrong-key rejection, key parsing edge cases |
| `internal/gateway` | Registration rules, key pinning (including the atomic-SQL race case), routing, forged/tampered/replayed entries, the `unknown` budget cap, full pipeline against real APNs/FCM client code with per-device decrypt verification |
| `internal/apns` | HTTP/2 transport, header construction per priority/type, ES256 token generation, error classification, confirms tokens never appear in error paths |
| `internal/fcm` | OAuth JWT exchange and caching, data-only payload shape, FID vs. token handling, error classification |
| `internal/store` | Upsert semantics, pinning via `WHERE` (needs `POSTGRES_TEST_DSN`, else skipped) |
| `internal/grpcapi` | API key + rate limit enforcement, status code mapping, register/deliver over a real gRPC loopback connection |

Run with `make test`. Fakes stand in for Apple/Google (including an
HTTP/2 fake server for APNs) — no package contacts real provider
infrastructure during tests. Protocol conformance was additionally
cross-checked with an independent Python implementation that decrypted
and verified Go-produced output purely from this document's wire-format
description, without reading the Go source.

## 12. Manual verification (operator / integrator checklist)

```bash
# 1. Bring the gateway up
docker compose up -d && docker compose ps     # expect STATUS: healthy

# 2. Build the test client (reuses the Dockerfile's build stage; no local
#    protoc/Go toolchain required)
docker build --target build -t nops-push-build:latest .

# 3. Generate a signer + device key pair
docker run --rm -v "$(pwd)/keys:/app/keys" nops-push-build:latest \
  ./bin/nops-pushctl keygen

# 4. Exercise all three RPCs against a real or synthetic token
KEY=$(grep '^API_KEYS=' .env | cut -d= -f2)
docker run --rm --network <compose-project>_default -e NOPS_API_KEY="$KEY" \
  -v "$(pwd)/keys:/app/keys" nops-push-build:latest \
  ./bin/nops-pushctl register -addr nops-push:50051 -id test-1 -provider fcm_fid -token <token>
docker run --rm --network <compose-project>_default -e NOPS_API_KEY="$KEY" \
  -v "$(pwd)/keys:/app/keys" nops-push-build:latest \
  ./bin/nops-pushctl send -addr nops-push:50051 -id test-1 -token <token> -text "test" -priority high
#   sent=1 failed=0 unknown=[]  → signature + provider round trip verified
docker run --rm -v "$(pwd)/keys:/app/keys" nops-push-build:latest \
  ./bin/nops-pushctl decrypt -device-key keys/device.key -b64 <nops-subject>
#   prints back "test"          → e2e format verified independent of delivery
```

`sent=1` proves signature verification, key pinning, and provider
acceptance all succeeded; it does not prove the device actually displayed
anything — that requires either a real device/emulator with the matching
private key, or the `decrypt` step above as a provider-independent check
of the cryptography alone.
