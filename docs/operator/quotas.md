# Repository quotas

Quotas are safety controls an operator sets for their infrastructure. They
are never edition limits: cratectl imposes no default caps.

Set a quota on stored references and bytes (zero removes a limit):

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"max_bytes": 107374182400, "max_artifacts": 100000}' \
  https://cratectl.example.test/api/v1/repositories/releases/quota
```

Writes to the repository that would exceed either limit answer
`507 repository_quota_exceeded` and store nothing (`403` for Conan, which would
repeat a 507 and hide the reason); concurrent writes are
serialized on the repository, so they cannot overshoot together. Retained
lifecycle-deleted references still occupy storage and count until they are
purged. Lowering a quota below current usage refuses further growth and
removes nothing.

A proxy repository's cache takes a quota the same way. A cache fill that
would exceed it answers `507 repository_quota_exceeded`, caches nothing and
is retried after its two-second failure window; cached content keeps being
served. Raise the quota, or retire cached versions with retention, to let
the cache grow. A group holds no content of its own and takes no quota.

Read usage with `GET /api/v1/repositories/{repo}/usage`. Quota changes are
journaled as `repository.quota.changed`.
