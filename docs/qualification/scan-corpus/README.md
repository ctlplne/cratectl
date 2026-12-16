# Scanner accuracy corpus

`github-advisories-2025-h1.json` is the labeled corpus for SEC.CORPUS-FP-FN
(ADR 0141).

- Vulnerability cases: built by `python3 -I scripts/build_scan_corpus.py`
  from GitHub's reviewed advisories (CC-BY-4.0). Each has a version the
  advisory names as vulnerable (`expect: present`) and the first patched
  version (`expect: absent`).
- Secret cases: provider-documented token formats and benign look-alikes.
  `{{CHARSET:N}}` fields are generated at run time.

Measure the pinned scanners against offline osv.dev archives laid out as
`DB/osv-scalibr/ECOSYSTEM/all.zip`:

```bash
cratectl scan-corpus --corpus docs/qualification/scan-corpus/github-advisories-2025-h1.json \
  --osv-db /private/path/osv-db --osv-scanner /opt/osv-scanner --osv-scanner-sha256 SHA256 \
  --gitleaks /opt/gitleaks --gitleaks-sha256 SHA256
```
