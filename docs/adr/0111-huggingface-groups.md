# 0111: Serve ordered Hugging Face groups by repository ownership

Status: accepted. Local macOS ARM64 evidence with stock huggingface_hub; no
Linux replay yet.

## Problem

GOAL requires Hugging Face groups (FMT.HUGGINGFACE.GROUP). A group gives
`huggingface_hub` one `HF_ENDPOINT` over several hosted repositories. A Hub
repository is one revision history: mixing commits or files of one
`NAMESPACE/NAME` from several members would let a lower member change a model
another team owns. A group must not widen anyone's access.

## Decision

1. **Members.** A group's members are 1–32 hosted Hugging Face repositories,
   read in order. Proxies, groups and other formats are refused as members.
   Each member is read with the requester's own grant, so a restricted member
   stays restricted through the group.
2. **Ownership.** A Hub repository (model or dataset `NAMESPACE/NAME`)
   belongs to its explicit namespace owner, or else to the first member that
   holds any commit of it, whatever that commit's state. A denied or deleted
   commit still holds the repository, so the group never falls through to a
   lower member's content.
3. **Reads.** `info`, `revision`, `tree` and `resolve` answer from the
   owner's revisions under the group's and the owner's review policy, with
   the hosted rules for `main` (ADR 0091): denying or deleting a commit or an
   object it names moves `main` back to the previous complete commit. Files
   are served through the shared read path with the group recorded, so
   current decisions, grants and lifecycle apply at admission. Listing models
   or datasets is not offered by a group.
4. **Read-only.** Creation, preupload, LFS batch and commit answer `405`;
   publish to a hosted member.

## Consequences

- Hugging Face proxies cannot be group members yet.
- Ownership is by whole Hub repository, so two members cannot contribute
  revisions of one repository.
- Linux replay remains planned.
