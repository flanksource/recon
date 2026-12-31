> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# tlsx

TLS certificate and configuration prober. tlsx reads what each endpoint's handshake says about its certificate and protocol.

|                 |                                                                   |
| --------------- | ----------------------------------------------------------------- |
| Kind            | Discovery                                                         |
| Accepts         | Endpoints                                                         |
| Emits           | Observations on the target                                        |
| Install         | `reconctl engine install tlsx`                                    |
| Version         | `>=1.3.0`                                                         |
| Default profile | `default`                                                         |
| Upstream        | [projectdiscovery/tlsx](https://github.com/projectdiscovery/tlsx) |

## Default profile

Certificate posture: identity, validity and the negotiated parameters, flagging expired, self-signed, mismatched and untrusted certificates.

```json
{ "expired": true, "self-signed": true, "mismatched": true, "untrusted": true, "timeout": 10, "concurrency": 50 }
```

The display probes (`san`, `cn`, …) are deliberately unset. They select columns for tlsx's text output, recon reads its JSON (which carries every one of those fields anyway), and combining them with other probes makes tlsx refuse to start.

## Options

| Section          | Key           | Meaning                                                         |
| ---------------- | ------------- | --------------------------------------------------------------- |
| Certificate data | `san`         | Collect the certificate's SAN entries                           |
|                  | `cn`          | Collect the certificate's common name                           |
|                  | `so`          | Collect the subject organisation                                |
|                  | `tls-version` | Report the negotiated protocol version                          |
|                  | `cipher`      | Report the negotiated cipher suite                              |
|                  | `hash`        | Report the certificate fingerprint                              |
|                  | `jarm`        | Compute the JARM fingerprint; costs an extra handshake per host |
|                  | `expired`     | Flag expired certificates                                       |
|                  | `self-signed` | Flag self-signed certificates                                   |
|                  | `mismatched`  | Flag certificates whose name does not match the host            |
|                  | `revoked`     | Check revocation status                                         |
|                  | `untrusted`   | Flag certificates that do not chain to a trusted root           |
| Connection       | `port`        | Ports to probe when the input carries none                      |
|                  | `min-version` | Lowest protocol version to offer                                |
|                  | `max-version` | Highest protocol version to offer                               |
| Performance      | `timeout`     | Seconds to wait for a handshake                                 |
|                  | `retries`     | Retries per host                                                |
|                  | `concurrency` | Hosts probed in parallel                                        |
|                  | `rate-limit`  | Handshakes per second                                           |

## What it contributes

The certificate and handshake details for each TLS endpoint as observations on the target, including whether the certificate is expired, self-signed, mismatched or untrusted.

```bash
reconctl discover --host app.example.com --engine naabu --engine tlsx
```
