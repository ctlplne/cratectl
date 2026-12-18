# 0178: Hugging Face releases carry a revision, not its history

Status: accepted. Local macOS ARM64 evidence with stock huggingface_hub
2.5.0 (`hf`) and real PostgreSQL. No Linux replay yet. No schema change.

## Problem

GOAL section 8 asks for promotion of releases that preserves their bytes.
ADR 0172 made 23 formats promotable. Hugging Face model and dataset
repositories were left out, because a Hub revision is not a file with a
version. A branch is a chain of commits. Each commit names its parent and
lists the content-addressed objects of its tree. A commit's ID is the SHA-1
of its canonical bytes, so it binds the parent ID too.

A promoted revision therefore raises two questions:

- does the stage receive the branch's earlier commits?
- what does the stage's branch resolve to afterwards?

## Decision

1. **A release entry is one revision.** Name it in either form:
   - `hf/TYPE/NAMESPACE/NAME/revision/REVISION`, where REVISION is a branch,
     tag or commit ID. It resolves to its commit when the release is
     created, as a reader of the repository would see it under current
     policy, just as an OCI tag resolves to its digest.
   - `hf/TYPE/NAMESPACE/NAME/commits/ID.json`, the commit itself.

   The release records the commit and every object it names, with the
   digests and sizes the commit records. A release names one revision per
   Hub repository. An object or tag on its own is not a revision and is
   refused.
2. **Promotion carries the revision, not its history.** The stage receives
   the same commit bytes and objects, so the commit keeps its ID and
   `hf download --revision ID` works there. Earlier commits are not copied.
   The promoted commit's parent may therefore be absent at the stage.
   cratectl serves no commit-history listing, and nothing it serves needs
   the parent to be present. Copying ancestors would also copy every
   earlier tree's objects, which the release never named.
3. **The branch follows promotion.** At the stage, as everywhere, a branch
   resolves to its newest commit (by when it was recorded) whose objects
   are all consumable. A promoted commit new to the stage therefore becomes
   its branch's revision there, as a promoted npm version becomes `latest`.
4. **Rollback does not move the branch.** Moving it back would mean
   recording a new commit at the stage that no release names. So a rollback
   changes the stage's current release, as it does for the index-derived
   formats. Clients that need the earlier release pin its commit.
5. **Release creation explains conflicts.** A refused entry now returns
   `409 conflict` with its reason, such as an object named without its
   commit or two revisions of one repository.

## Consequences

- Promoting a commit that is already at the stage changes no branch.
- Promoting an older revision that is new to the stage moves the branch
  back to it. The most recently recorded commit wins.
- The stage's own writers build on the promoted commit as usual. A commit
  made there names it as parent.
- Tags are not promoted. Release versions are not recorded as Hub tags,
  because a tag is stored content that no release names.
