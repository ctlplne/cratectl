# SPDX-License-Identifier: BUSL-1.1
ARG POSTGRES_IMAGE=docker.io/library/postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
FROM ${POSTGRES_IMAGE} AS trust

FROM scratch
COPY --chmod=0644 --from=trust /etc/ssl/certs/ca-certificates.crt /ca-certificates.crt
ENV SSL_CERT_FILE=/ca-certificates.crt
COPY --chmod=0755 cratectld cratectl /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cratectld"]
