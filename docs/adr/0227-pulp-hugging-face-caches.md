# 0227: Replace Pulp Hugging Face caches with proxies

Status: accepted. Local macOS ARM64 evidence with a real Pulp 3 server
(pulpcore 3.126.0, pulp_hugging_face 0.3.2); no Linux replay needed for a
planner message.

## Problem

MIGRATE.PULP names Pulp's content types. A Pulp Hugging Face repository
holds only what its remote, the Hugging Face Hub, served through Pulp's
distribution. pulp_hugging_face 0.3.2 answers `501 Not Implemented` to
creating its content directly, so the repository holds cached copies of
Hub files, never content published to it. cratectl's importer listed the
type as not yet supported.

## Decision

A Pulp Hugging Face repository is not copied. Its counterpart in cratectl
is a Hugging Face proxy of the same Hub, which caches what clients
download, as Pulp did (FMT.HUGGINGFACE.PROXY). The plan names this instead
of "not yet supported", and verify still refuses a mapping of one.

## Consequences

- Every Pulp content type in the evaluated image is either migrated (file,
  RPM, Python, container, Debian, Maven, gem, npm and Ansible) or, for
  Hugging Face's cache, replaced by a proxy. certguard holds no content.
- Models a team needs to keep, rather than cache, are published to a
  cratectl Hugging Face repository with the stock Hub client.
