#!/bin/bash

# Tests systemd/install.sh in a clean Ubuntu container. Requires Docker.
# Usage: ./run-install-tests.sh
#
# The installation downloads SDKMAN, JDK, JBang and the qulog.java dependencies, so one run
# takes a few minutes and needs internet access.

set -euo pipefail

cd "$(dirname "$0")"

IMAGE=qulog-install-test

echo "Building test image $IMAGE"
docker build -q -t "$IMAGE" systemd/test > /dev/null

exec docker run --rm -v "$PWD:/src:ro" "$IMAGE" /src/systemd/test/install-test.sh
