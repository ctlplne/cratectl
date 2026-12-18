# Data at rest

cratectl encrypts the copies it writes to an S3-compatible bucket under your
keys (ADR 0133; see [object stores](object-store.md)). It does not encrypt
files on its own host. Everything below is plaintext on disk, so each
location must sit on an encrypted volume that you manage.

## Plaintext locations

| Location | Holds |
| --- | --- |
| `--objects` directory (default `.private/objects`) | Every artifact's bytes, staged uploads and the verified local cache of bucket copies. |
| PostgreSQL data directory | Repository metadata, the mutation journal, audit events, credential hashes, decisions and job state. |
| `--tls-key` | The server's TLS private key. |
| Token files (`cratectld token --token-file`) and `--metrics-token-file` | Bearer credentials. |
| `--pagination-key-file` | The shared cursor key. |
| `--upstream-credentials` | Upstream tokens. |
| `--object-store-config` and the `encryption` key files it names | Bucket and key management service credentials, and the 256-bit keys that open bucket copies. Wrapped key files hold only ciphertext that the key management service must unwrap (ADR 0185). |
| `--otlp-metrics-file` | Exported process metrics. |
| Exports and backups you write (journal exports, evidence bundles, offline media, database dumps) | Copies of the above. |

## Requirements

- Put each location on full-disk or volume encryption: LUKS2 (dm-crypt) on
  Linux, your cloud provider's disk encryption with a key you control, or
  FileVault on a macOS development host. Encrypt swap as well.
- Keep the key that unlocks the volume off the volume, as you would the
  bucket keys.
- Keep the private files readable only by the cratectld account (mode
  0600, directories 0700). cratectld creates its own files that way.
- Encrypt exports and backups before they leave the host, or write them to
  an encrypted destination.

cratectld does not check that a volume is encrypted. Verify it when you
provision the host, for example with `cryptsetup status` for the mapped
device behind the `--objects` directory and the PostgreSQL data directory.
