# 07 · Key Attestation (T-Bank, check 44)

Only T-Bank has it. It runs once per process from `rs0.g.g()` and only with the `mband_155413` toggle.

## Key generation (`shp.n.t` / `shp.n.u`)

```
challenge  = String.valueOf(System.currentTimeMillis()).getBytes(UTF_8)
persistent = SDK >= 31 && hasSystemFeature("android.hardware.keystore.app_attest_key")
devProps   = SDK >= 31 && hasSystemFeature("android.software.device_id_attestation")
```

- If `persistent`: key `Attestation_persistent` with `PURPOSE_ATTEST_KEY`, subject `CN=App Attest Key`.
- Key `Attestation`: EC secp256r1, SHA-256, `setAttestationChallenge(challenge)`.
  - `setAttestKeyAlias("Attestation_persistent")` when `persistent` is set;
  - `setDevicePropertiesAttestationIncluded(true)` when `devProps` is set;
  - a StrongBox variant.
- `StrongBoxUnavailableException` and `ATTESTATION_KEYS_NOT_PROVISIONED` are handled separately.

## Chain evaluation (`scn.e.m`, parsers in `xs0.*`)

- **Per-certificate status:** 1 = started, 2 = signature verified, 3 = not revoked, 4 = validity OK.
- **Revocation.** The revocation list is the bundled `res/raw/cert_revocation_status.json` (519 serial
  numbers). `https://android.googleapis.com/attestation/status` appears only as a string for comparison and
  is not fetched.
- **Root classification** by public key: `GOOGLE`, `GOOGLE_2…6`, `GOOGLE_RKP` (non-Google intermediate with
  ProvisioningInfo), `AOSP`, `KNOX`, `OEM`, `UNKNOWN`, `FAILED`. Vendor roots come from
  `android:array/vendor_required_attestation_certificates`.
- **Extensions parsed:**
  - KeyDescription `1.3.6.1.4.1.11129.2.1.17` (version, security level, challenge, RootOfTrust);
  - EAT `.25`;
  - ProvisioningInfo `.30`;
  - Samsung KNOX `1.3.6.1.4.1.236.11.3.23.7` (integrity status, caller auth).
- **`isValidChallenge`** = `Arrays.equals(challenge, KeyDescription.attestationChallenge)`.

The verdict is successful only if all of the following hold:
- `verifiedBootState == Verified`;
- the version is below 300 or a boot hash is present;
- the boot key is present and not all zeros;
- the device is locked;
- the root is trusted;
- every certificate has status 3 or 4;
- the security level is not Software;
- `isValidChallenge` holds.

## What is sent

One TLV record with id 44 and a text payload:

```
isDeviceLocked = …, isVerifiedBootState = …, hasBootHash = …, attestation version = N,
hasBootKey = …, rootPublicKeyStatus = <enum>, isValidChallenge = …, chainIsTrusted = …
[, nonTrustedCerts …][, root fingerprint = <sha256>, root subject = <DN>]
```

It can also be `attestation error: <exception>` or `no attestation data`. Nothing is sent on success.

## Assessment

- The challenge is the local clock, not a server nonce.
- Neither the certificate chain nor the challenge leaves the device, so the backend cannot re-verify the
  signature or check freshness.
- All decisions are made on the device, where they can be influenced.
- A failure triggers `tPayCleanUpAction` (wipes T-Pay/NFC payment data) and a report, but **not** a kill.
