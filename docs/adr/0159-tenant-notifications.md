# 0159: Tenant notifications through a transactional outbox

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL and the
candidate cratectld; no Linux replay yet. Migration 22 remains unaccepted.

## Problem

GOAL requires that exceptional access leave a separate audit trail, and
that notifications, like other external effects, use a transactional outbox
with delivery keys rather than a retry loop that claims exactly-once
delivery. Emergency access was recorded and journaled inside the tenant, but
the tenant's administrators learned of it only if they looked
(AUTH.EMERGENCY-ACCESS, AUTH.PROVIDER-EXCEPTION).

## Decision

1. **Endpoints.** A tenant administrator configures up to 16 webhook
   endpoints with `PUT /api/v1/notifications/endpoints/NAME`, using an
   Idempotency-Key. Each endpoint has:
   - an `upstream` (`url`, `networks`, optional `credential_ref`);
   - the `events` it receives. For now that is only
     `identity.emergency_access`.

   The URL must be HTTPS, or loopback HTTP. Like proxy upstreams, an
   endpoint is reached through the upstream client:
   - public networks only, unless the operator allows private ones;
   - no redirects and bounded requests;
   - a credential by reference, held by the operator, never stored with
     the endpoint.

   Endpoints are tenant data under forced row-level security
   (`cratectl.notification_endpoints`, migration 22).
2. **Outbox.** The transaction that issues emergency access also does two
   more things:
   - it appends the journal event;
   - it records a `notification.deliver` job on the events queue for each
     endpoint that receives the event. Each job records the endpoint as
     configured at that moment, the delivery key
     `TENANT:SEQUENCE:ENDPOINT` and the exact body.

   If the tenant's events queue cannot take the jobs, the grant fails, so
   access is never granted silently. These queries name the tenant
   explicitly, because the installation owner's connection is not
   row-level scoped.
3. **Delivery.** `cratectld worker --notifications` makes the attempts. It
   POSTs the recorded JSON body with the delivery key as the
   Idempotency-Key. The body holds `id`, `tenant`, `event`, `sequence`,
   `time` and the event's data, never the credential.
   - A 2xx response succeeds.
   - Transport failures, 408, 425, 429 and 5xx retry under the queue's
     policy (attempts and backoff).
   - Any other refusal fails the job for good.

   Receivers deduplicate by the key. Administrators see each delivery's
   state, attempts and last error at `GET /api/v1/notifications/deliveries`.

## Consequences

Tenant administrators are told of every emergency grant, and a failed or
disabled delivery stays visible instead of being lost. Delivery is at least
once, and receivers deduplicate it. Other journal events can be routed to
endpoints by adding them to `NotificationEvents`. Email and chat delivery
are left to receivers.
