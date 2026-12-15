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
`507 repository_quota_exceeded` and store nothing; concurrent writes are
serialized on the repository, so they cannot overshoot together. Retained
lifecycle-deleted references still occupy storage and count until they are
purged. Lowering a quota below current usage refuses further growth and
removes nothing.

Read usage with `GET /api/v1/repositories/{repo}/usage`. Quota changes are
journaled as `repository.quota.changed`.
