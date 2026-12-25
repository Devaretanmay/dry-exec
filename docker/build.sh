#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

IMAGE_NAME="dry-exec-test-harness"

echo "==> Building Linux verification container image: ${IMAGE_NAME}..."
docker build -t "${IMAGE_NAME}" -f docker/Dockerfile.ci .

echo "==> Image built. Run the verification suite inside the container:"
echo "    docker run --rm --privileged --cgroupns=host ${IMAGE_NAME}"
