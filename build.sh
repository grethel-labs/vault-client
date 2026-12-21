#!/bin/sh
# Build the image with what client.env fixes. ENGINE=docker|podman, extra arguments pass on.
set -eu
cd "$(dirname "$0")"
. ./client.env
exec "${ENGINE:-docker}" build -f Containerfile \
  --build-arg BW_VERSION="$BW_VERSION" \
  --build-arg BW_SHA256_AMD64="$BW_SHA256_AMD64" \
  --build-arg BW_SHA256_ARM64="$BW_SHA256_ARM64" \
  "$@" .
