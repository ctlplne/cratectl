# 0109: Replicate hosted repositories by verified reconciliation

Status: accepted in stages. Migration 22, the source feed, read-only replicas,
administrator-run and scheduled pull passes and push replication are
implemented with local macOS ARM64 stock-client evidence for generic, Maven,
Git LFS, LuaRocks, Helm, RubyGems, Ansible, Pub, Terraform module, Conan,
Swift, Hugging Face, Cargo, Conda, Composer, CRAN, Go module, NuGet (listing),
npm (dist-tags), PyPI (yanks) and OCI (tags) repositories. Replicas derive
Composer, CRAN and OCI metadata again from verified bytes and repeat Go module
archive and info checks. Go representations are lifecycle references, so a
withdrawn representation withdraws its whole bundle. NuGet replicas rebuild
each package's manifest binding and catalog and take only listing state from
the source.

## Problem

GOAL section 13 requires push and pull replication with topology and loop
protection, per-tenant and per-repository selection, rate limits, integrity
checks, resumable state, a deletion and tombstone policy and conflict
handling, without silent last-writer-wins. Every format family also has a
REPLICATION capability: content published at one cratectl must be consumable
by stock clients from another.

cratectl stores every hosted publication as an artifact row (repository,
path, digest, size, media type, metadata) over content-addressed bytes, and
most native views are derived from those rows. Replicating rows and bytes
therefore replicates a repository, provided format-specific side state is
carried too.

## Decision

1. **Feed.** A source repository exposes a replication feed to a credential
   with read access on it:
   - `GET /api/v1/repositories/NAME/replication/entries?after=&limit=`
     returns a page of entries ordered by path: path, digest, size, media
     type, metadata, `state` (`present` or `withdrawn`) and `origin`, the
     chain of repositories the entry was replicated through. An entry the
     caller may not consume under current policy (denied, unreviewed or
     lifecycle-deleted) is `withdrawn` and carries no digest.
   - `GET /api/v1/repositories/NAME/replication/content?path=` returns the
     exact bytes of a present entry under the same checks.

   Pages hold at most 500 entries, each with at most 1 MiB of metadata, and
   resume after the last path of the previous page. The feed shows withdrawn
   paths to anyone who can read the repository. That reveals no more than a
   native read already does, since a denied path answers 403 rather than
   404.
2. **Replica.** A replica is a hosted repository with a `replication`
   setting: the approved source feed URL (an upstream configuration with its
   own credential reference and networks), a pull interval, a byte rate
   limit and a deletion policy. A replica refuses local publication (`405`),
   so each replica has exactly one writer and conflicts cannot arise from
   local writes.
3. **Pull.** A worker reconciles each replica on its interval:
   - it pages through the source feed; each page commits its effects and
     the next cursor in one transaction, so a crash or lost response resumes
     from the last committed page;
   - a present entry absent locally is fetched, staged under the feed's
     digest and size, and committed only if the bytes verify, through the
     mutation journal with the entry's metadata and origin;
   - an entry already held with the same digest is unchanged;
   - an entry held with a different digest is a **conflict**: the local copy
     is kept, the conflict is recorded and shown, and the path is not
     changed until an administrator resolves it. A resolution names the
     recorded local and source digests: `keep` keeps the copy and stops
     counting the conflict; `adopt` lets the next pass fetch, verify and
     adopt the source's bytes in one journaled transaction, never for a held
     or deleted copy. A conflict over other digests reopens. There is no
     last-writer-wins;
   - a withdrawn entry, and after a complete pass any held entry the source
     no longer lists, is withdrawn locally through lifecycle deletion when
     the policy is `mirror`. With `retain`, copies of entries the source
     deleted are kept, but entries withdrawn by source policy are always
     withdrawn, so a denial reaches every replica.
4. **Loops.** Each entry's origin lists the installations and repositories
   it passed through. A replica refuses an entry whose origin already names
   the replica itself, and refuses a feed whose source is the replica. It
   checks the whole page before applying any of it, so a looping page
   changes nothing; origins hold fewer than 16 hops.
5. **Status.** Each replica records its last complete pass, the source
   position, lag, bytes transferred, conflicts and the last failure. A
   failing source leaves the replica serving what it holds, marked stale.
6. **Push.** A source pushes by running the same reconciliation from the
   target's side through an ingest API that accepts the feed's entries and
   bytes. Push and pull share verification, conflict and tombstone rules.
7. **Formats.** Generic and Maven replicate artifact rows alone. Formats with
   side state are refused as replicas until their side state is carried and
   proven with a stock client. npm dist-tags and OCI tags travel by pull
   through `replication/state` and by push as ordered tag pages after a
   complete entry pass; each pushed page prunes only its own key range, so
   the replica needs no state between calls. PyPI yanks and NuGet listing
   state travel with their entries.
8. **Schedules.** An administrator enables or disables a replica's schedule
   (`PUT .../replication/schedule`). Enabling records that administrator and
   the hash of their credential, as integrity schedules do. The worker finds
   due replicas with its per-tenant identity and runs each pass, as the
   recorded administrator, with the upstream credentials and public URL the
   serving process uses. Each attempt moves the next due time one interval
   ahead. A revoked or expired authorizing credential disables the schedule
   and is shown as the last error until an administrator enables it again.
   Run leases keep several workers from running one replica at once.

9. **Order.** The feed is ordered by path, and OCI manifest paths sort by
   digest, so an image index can come before the manifests it names, or a
   child's withdrawal before its parent's:
   - A replica holds back a manifest whose referenced manifests are not yet
     present, with its verified bytes staged. A pull pass applies held-back
     manifests after each page. A push source uploads a page's content in
     dependency order. The replica also applies staged held-back manifests
     when a page advances, before checking that the page's content is
     present.
   - A manifest still waiting when the pass ends, because its references
     are absent at the source or lie on a later push page, is counted as
     `deferred`. The next pass delivers it. It is never a failure.
   - A replicated withdrawal retires a manifest even if a live index still
     references it, which lifecycle deletion otherwise refuses. The replica
     mirrors a state its source already reached: a denied child under a
     live index, or a deletion whose child sorts before its parent.

## Consequences

- Replication is eventually consistent per replica. Policy at the source is
  enforced before content leaves it; the replica's own review, grants and
  policy apply again on read.
- A full pass lists the whole source repository; an incremental feed can
  later shorten passes without changing the contract.
