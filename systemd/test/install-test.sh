#!/bin/bash

# Runs inside the test container (see systemd/test/Dockerfile). Installs qulog with
# systemd/install.sh and checks the result. The repository must be mounted in /src.

set -uo pipefail

FAILED=0

pass() {
  echo "PASS: $1"
}

fail() {
  echo "FAIL: $1"
  FAILED=1
}

# Usage: check "description" command [args...]
check() {
  local description="$1"
  shift
  if "$@" > /dev/null 2>&1; then
    pass "$description"
  else
    fail "$description"
  fi
}

# Run the command as the qulog user, with SDKMAN tools (java, jbang) on the PATH.
as_qulog() {
  sudo -u qulog bash -c "source /var/lib/qulog/.sdkman/bin/sdkman-init.sh && $1"
}

# Run install.sh. Print the end of its output when it fails.
run_install() {
  local log="$1"
  if systemd/install.sh < /dev/null > "$log" 2>&1; then
    pass "install.sh exits with code 0 ($log)"
  else
    fail "install.sh exits with code 0 ($log)"
    tail -20 "$log"
  fi
}

# Work on a copy, because the repository is mounted as read-only.

cp -r /src /work
cd /work

echo "--- First installation"

run_install /tmp/install-1.log

sdk_current=$(as_qulog "sdk current" 2>&1)
check "Java 25.0.1 is the default SDKMAN Java" grep -Eq "java +25\.0\.1-open" <<< "$sdk_current"
check "JBang 0.132.1 is the default SDKMAN JBang" grep -Eq "jbang +0\.132\.1" <<< "$sdk_current"

check "User qulog is in the systemd-journal group" bash -c "id -nG qulog | grep -qw systemd-journal"

check "/opt/qulog/qulog.java is executable" test -x /opt/qulog/qulog.java
check "/opt/qulog/qulog-start.sh is executable" test -x /opt/qulog/qulog-start.sh
check "/opt/qulog/qulog.java is owned by qulog" test "$(stat -c %U /opt/qulog/qulog.java 2> /dev/null)" = qulog
check "/usr/local/bin/qulog is a symlink" test -L /usr/local/bin/qulog
check "/usr/local/bin/qulog.java is a symlink" test -L /usr/local/bin/qulog.java
check "/usr/local/bin/qulog-start.sh is a symlink" test -L /usr/local/bin/qulog-start.sh
check "/etc/qulog/qulog.cfg exists" test -f /etc/qulog/qulog.cfg
check "/etc/qulog/rules.js exists" test -f /etc/qulog/rules.js
check "/etc/systemd/system/qulog.service exists" test -f /etc/systemd/system/qulog.service

check "systemctl daemon-reload was called" grep -qx "daemon-reload" /var/log/systemctl.log
check "systemctl enable qulog.service was called" grep -qx "enable qulog.service" /var/log/systemctl.log
check "systemctl restart qulog.service was called" grep -qx "restart qulog.service" /var/log/systemctl.log

# This also downloads the qulog.java dependencies, so it can take some time.

echo "--- Running qulog --version as qulog user"

version=$(as_qulog "qulog --version" 2> /tmp/qulog-version.log)
check "qulog --version prints the version ($version)" grep -Eq "^qulog [0-9]+\.[0-9]+" <<< "$version"

echo "--- Second installation"

# The second run must not overwrite the existing configuration.

marker="# install test marker"
echo "$marker" >> /etc/qulog/qulog.cfg

run_install /tmp/install-2.log

check "Second installation keeps /etc/qulog/qulog.cfg" grep -qx "$marker" /etc/qulog/qulog.cfg

echo "---"

if [[ $FAILED -eq 0 ]]; then
  echo "All install tests passed."
else
  echo "Some install tests failed."
fi

exit $FAILED
