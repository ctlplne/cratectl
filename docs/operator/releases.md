# Releases, stages and promotion

A release is an immutable manifest of exact artifacts. Stages are ordered;
each needs a number of approvals and maps source repositories to the hosted
repositories that receive promoted bytes. Promotion supports generic and Maven
artifact files.

1. An administrator defines stages:
   `PUT /api/v1/release-stages/staging {"position": 1, "required_approvals": 1, "targets": {"builds": "staging-repo"}}`.
2. A writer records a release:
   `POST /api/v1/releases {"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar"}]}`.
   The exact digests are recorded and the version can never be redefined.
3. Other writers decide it per stage:
   `POST /api/v1/releases/app/1.0/approvals {"stage": "staging", "decision": "approve", "reason": "..."}`.
   The release's creator cannot approve it, and one rejection denies promotion.
4. A writer with write access to the targets promotes it:
   `POST /api/v1/releases/app/1.0/promote {"stage": "staging"}`.
   cratectl verifies the stored bytes, re-checks approvals, stage order and
   current policy, and records the same bytes at the target repositories.
   Responses distinguish `release_pending`, `release_denied` and
   `release_failed`; denied and failed outcomes are kept on the release.
5. `GET /api/v1/releases/app/stages/prod` reports the stage's current release
   and re-checks it: `verified`, or `at_risk` with findings after a denial,
   deletion or changed bytes.
6. `POST /api/v1/releases/app/stages/prod/rollback {"version": "1.0"}` makes an
   earlier promoted version current again after re-checking it.

Promotion records bytes; it does not delete what an earlier promotion wrote,
and rollback changes which version the stage reports as current.
