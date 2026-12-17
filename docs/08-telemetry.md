# 08 · Telemetry

## Record format

Little-endian TLV, one record per check result:

| Field | Size | Notes |
|---|---|---|
| `checkId` | u16 | [check-ids.md](check-ids.md) |
| `isSuccess` | u8 | 1 = clean |
| `len` | u32 | payload length (0 for many native checks) |
| payload | `len` | free text or binary (e.g. matched maps lines, ports, attestation verdict) |

Metadata records sent with each report:

| ID | Content |
|---|---|
| 32 | SDK version as a short (`12.1.0` in T-Bank 8.9.1) |
| 33 | `u32 len` + JSON: `osVersion`, `model` (`MANUFACTURER_MODEL`), `deviceId`, `oldDeviceId`, `osType`, `consumerProjectName`, `consumerProjectVersion`, `origin`, `userAgent`, and `latitude`/`longitude` when a location is available |

## Encryption and transport

```mermaid
flowchart LR
    A["TLV records"] --> B["ephemeral EC P-256 key"]
    S["server public key<br/>(embedded, SPKI MFkw…BfXF8d1S…)"] --> C
    B --> C["ECDH"] --> D["HKDF-HmacSha256"] --> E["AES/CFB8/NoPadding<br/>random IV, SHA-256 over plaintext"]
    E --> F["POST multipart field 'data'<br/>https://tmiaf.ru/miaf/api/v1/miaf-metrics"]
    F -- failure --> G["noBackupFilesDir/<br/>reliability_firebase_metrics/{0,1,2}.log<br/>(resent later)"]
```

- **Endpoints.** Production `tmiaf.ru`. Staging hosts: `miaf-stage.tcsbank.ru` and
  `rasp-qa.dev.t-tech.team` (`rasp/api/public/v1/miaf-metrics`).
- **Confidentiality.** Reports can only be read with the server's private key. A report captured on the
  device is opaque.
- **Dedup.** Repeated identical results are not resent. The dedup maps and their hash salt are reset every
  24 h.
