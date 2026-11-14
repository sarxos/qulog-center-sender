#!/bin/bash

# Tests systemd/install.sh and the qulog service in a clean Ubuntu container with systemd.
# Requires Docker. Usage: ./run-install-tests.sh
#
# The installation downloads SDKMAN, JDK, JBang and the qulog.java dependencies, so one run
# takes a few minutes and needs internet access.

set -euo pipefail

cd "$(dirname "$0")"

IMAGE=qulog-install-test
CONTAINER="qulog-install-test-$$"

echo "Building test image $IMAGE"
docker build -q -t "$IMAGE" systemd/test > /dev/null

# Remove the container at the end, also when the tests fail.

trap 'docker rm -f "$CONTAINER" > /dev/null 2>&1' EXIT

echo "Starting container $CONTAINER with systemd"
docker run -d --name "$CONTAINER" \
  --privileged \
  --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  --tmpfs /run \
  --tmpfs /run/lock \
  -v "$PWD:/src:ro" \
  "$IMAGE" > /dev/null

# Wait until systemd finished the startup ("degraded" means that some unit failed, which is
# usual in containers and does not matter for the tests).

for _ in $(seq 1 30); do
  STATE=$(docker exec "$CONTAINER" systemctl is-system-running 2> /dev/null || true)
  [[ "$STATE" == "running" || "$STATE" == "degraded" ]] && break
  sleep 1
done

docker exec "$CONTAINER" /src/systemd/test/install-test.sh
