# Release distribution and edge sites

A release is distributed to named destinations in waves (ADR 0122). Each
destination downloads a deterministic bundle of the release's files and the
customer's DSSE signature, verifies it with `cratectl dist-import` under an
independently trusted key, and returns the receipt, which the source accepts
only when it matches exactly. A withdrawn distribution's bundle is no longer
served.

## Edge sites

Run `cratectl edge-sync` on a schedule at each edge (ADR 0147):

```bash
cratectl edge-sync --source-config /private/source.json --config /private/edge.json \
  --destination edge-1 --trusted-key signer.pub --map builds=edge-apps --state /private/edge-state
```

It downloads open bundles (resuming interrupted transfers), imports them
only under the trusted key, acknowledges each release to the source and
retires withdrawn releases from the edge.

The credential in `--source-config` must be able to read every repository of
the releases. A release that it may not read stays `pending` at the source. The
report counts such releases as `hidden` and does not name them; the others are
still synchronized. Give the credential a read grant and run the command again.
