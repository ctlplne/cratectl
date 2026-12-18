# 0174: Quarantine notifications

Status: accepted. Local macOS ARM64 evidence with the scan agent running
stock gitleaks, syft and osv-scanner, a loopback webhook receiver, the
worker's notification delivery and real PostgreSQL. No Linux replay yet.
No schema change.

## Problem

GOAL section 7 asks cratectl to quarantine content and notify, including
owner notification, when an intake policy denies it. Secrets found in
artifacts must be quarantined and notified (GOAL's secrets row). Scans
denied content, but the denial was visible only to someone reading a
scan. Notification endpoints (ADR 0159) carried only emergency access
grants.

## Decision

1. **A quarantine event.** When an evaluation turns a scan's decision to
   `denied` under the repository's policy feed, cratectl journals
   `artifact.quarantined` in the same transaction. The evaluation may follow
   a scan report or a re-evaluation after a policy or intelligence change.
   The event names the repository, path, digest, feed, decision, up to 16
   reasons, the finding count, the finding kinds, and the repository's
   owners and owner teams (REPO.OWNERSHIP). A receiver can route it to
   them.
2. **Routable.** `artifact.quarantined` joins the events a tenant's
   notification endpoints may receive. The delivery job is recorded with the
   denial (the outbox), and a worker run with `--notifications` posts it
   with the delivery key as `Idempotency-Key`. A full events queue refuses
   the denial rather than drop its notification.
3. **No secret values.** The scan agent redacts secret findings before
   reporting, so reasons name the rule and file, never the value. The
   journey checks that the delivered body lacks the secret.
4. **Once per denial.** A scan that was already denied does not notify
   again when re-evaluated as denied.

## Consequences

- Endpoints are tenant-wide. cratectl names the owners, and the receiving
  system delivers to them: cratectl sends no email or chat itself.
- Holds for review or maturity (`unassessed`) are not quarantine events.
  A release from a hold is journaled as `artifact.scan.matured`.
