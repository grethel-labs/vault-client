# Bitwarden's command-line client (GPL build) from the publisher's release, version and
# checksum fixed (client.env), and the script of one run. The one package added is pinned by checksum.
FROM docker.io/library/python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS fetch
ARG TARGETARCH
ARG BW_VERSION
ARG BW_SHA256_AMD64
ARG BW_SHA256_ARM64
COPY src/fetch_client.py /fetch_client.py
RUN python3 -I /fetch_client.py "$TARGETARCH" "$BW_VERSION" "$BW_SHA256_AMD64" "$BW_SHA256_ARM64" /out

FROM docker.io/library/python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534
ARG VERSION=0.0.0
ARG BW_VERSION
# What the script seals its answer with, every file by its checksum (requirements.txt).
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: \
      -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
COPY --from=fetch /out/bw /usr/local/bin/bw
COPY --chmod=0755 src/vault_read.py /usr/local/bin/opstend-vault-read
COPY LICENSE NOTICE LICENSE_GPL.txt /usr/share/doc/vault-client/
RUN useradd --uid 1000 --no-create-home --home-dir /data vault \
 && install -d -m 0700 -o vault -g vault /data \
 && echo "Bitwarden CLI $BW_VERSION (GPL-3.0): https://github.com/bitwarden/clients/tree/cli-v$BW_VERSION" \
    > /usr/share/doc/vault-client/SOURCE
USER 1000
ENV HOME=/data BITWARDENCLI_APPDATA_DIR=/data/bw VAULT_CLIENT_VERSION=$VERSION
CMD ["opstend-vault-read", "idle"]
