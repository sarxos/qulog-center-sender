#!/bin/bash

# Runs inside the test container with systemd (see systemd/test/Dockerfile). Installs qulog with
# systemd/install.sh, checks the result, and checks that the qulog service sends journal entries
# to a fake Log Receiver, also after the service restarts. The repository must be mounted in /src.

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

FRAMES_FILE=/tmp/frames.txt

# Start the fake QuLog Center Log Receiver on port 15141. Netcat accepts the connections one after
# another (-k), which is enough, because qulog keeps only one connection open at a time. Sed saves
# the message (the text after the structured data) of each received syslog frame in one line of
# the frames file.
start_log_receiver() {
  touch "$FRAMES_FILE"
  nohup bash -c "nc -lk 127.0.0.1 15141 | sed -u 's/.*\\] //' >> $FRAMES_FILE" > /dev/null 2>&1 &
}

# Stop the fake QuLog Center Log Receiver, the same as when the NAS is not available.
stop_log_receiver() {
  pkill -f "nc -lk 127.0.0.1 15141"
}

# Usage: wait_for_frame "message" seconds
# Wait until the fake Log Receiver gets the frame with the message, at most the given seconds.
wait_for_frame() {
  local message="$1"
  local seconds="$2"
  for _ in $(seq 1 "$seconds"); do
    grep -qx "$message" "$FRAMES_FILE" && return 0
    sleep 1
  done
  return 1
}

# Usage: count_frames "message"
count_frames() {
  grep -cx "$1" "$FRAMES_FILE"
}

# Usage: log "message"
# Write the message to the journal, with the tag which the test rules accept.
log() {
  logger -t qulogtest "$1"
}

# Run install.sh. Print the end of its output when it fails.
run_install() {
  local log="$1"
  if systemd/install.sh < /dev/null > "$log" 2>&1; then
    pass "install.sh exits with code 0 ($log)"
  else
    fail "install.sh exits with code 0 ($log)"
    tail -20 "$log"
    journalctl -u qulog --no-pager -n 10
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
check "/opt/qulog/qulog.jar exists" test -f /opt/qulog/qulog.jar
check "/opt/qulog/lib contains the dependencies" bash -c "ls /opt/qulog/lib/picocli-*.jar /opt/qulog/lib/rhino-*.jar"
check "/usr/local/bin/qulog is a symlink" test -L /usr/local/bin/qulog
check "/usr/local/bin/qulog.java is a symlink" test -L /usr/local/bin/qulog.java
check "/usr/local/bin/qulog-start.sh is a symlink" test -L /usr/local/bin/qulog-start.sh
check "/etc/qulog/qulog.cfg exists" test -f /etc/qulog/qulog.cfg
check "/etc/qulog/rules.js exists" test -f /etc/qulog/rules.js
check "/etc/systemd/system/qulog.service exists" test -f /etc/systemd/system/qulog.service

check "qulog service is enabled" systemctl is-enabled qulog
check "/run/qulog directory is owned by qulog" test "$(stat -c %U /run/qulog 2> /dev/null)" = qulog

echo "--- Running qulog service"

# The default configuration has no Log Receiver address, so the service cannot run yet. Configure
# it to send the entries with the "qulogtest" tag to the fake Log Receiver.

start_log_receiver

cat > /etc/qulog/qulog.cfg <<'CONFIG'
source = InstallTest
host   = 127.0.0.1
port   = 15141
mac    = AA:BB:CC:DD:EE:FF
rules  = /etc/qulog/rules.js
CONFIG

cat > /etc/qulog/rules.js <<'RULES'
function filter() {
  return $LOG.SYSLOG_IDENTIFIER == 'qulogtest' ? { application: 'Install Test' } : null;
}
RULES

systemctl reset-failed qulog > /dev/null 2>&1
systemctl restart qulog

# The service starts the JVM and loads the rules, so the first entries can be missed. Repeat the
# entry until it is received.

started=1
for i in $(seq 1 60); do
  log "warmup $i"
  if wait_for_frame "warmup $i" 2; then
    started=0
    break
  fi
done

check "qulog service is active" systemctl is-active qulog
check "qulog service sends journal entries" test $started -eq 0
check "Journal cursor is saved in /run/qulog" test -s /run/qulog/journal.cursor
check "qulog service runs qulog.jar with java" pgrep -u qulog -f -- "-jar /opt/qulog/qulog.jar journal"
check "qulog service runs without the JBang launcher" bash -c "! pgrep -u qulog -f dev.jbang"

# Run it when the service already works, so JBang does not build qulog.java in the service and
# here at the same time, with the same JBang cache. Print the errors when it fails.

echo "--- Running qulog --version as qulog user"

version=$(as_qulog "qulog --version" 2> /tmp/qulog-version.log)
check "qulog --version prints the version ($version)" grep -Eq "^qulog [0-9]+\.[0-9]+" <<< "$version"

if [[ -z "$version" ]]; then
  tail -20 /tmp/qulog-version.log
fi

echo "--- Restarting qulog service"

# Entries written before the stop, during the downtime and after the start must be received once.

log "before stop A"
log "before stop B"
wait_for_frame "before stop B" 10
systemctl stop qulog

check "Journal cursor stays in /run/qulog after the stop" test -s /run/qulog/journal.cursor
check "CDS archive is created when the service stops" test -s /var/lib/qulog/qulog.jsa

log "during downtime C"
systemctl start qulog
wait_for_frame "during downtime C" 60

log "after start D"
wait_for_frame "after start D" 10
systemctl restart qulog

log "after restart E"
wait_for_frame "after restart E" 60

for message in "before stop A" "before stop B" "during downtime C" "after start D" "after restart E"; do
  check "Entry \"$message\" is received once" test "$(count_frames "$message")" -eq 1
done

echo "--- Log Receiver not available"

# Entries written while the Log Receiver is not available must wait in the journal and be received
# once, when it is available again.

stop_log_receiver
sleep 1

log "receiver down F"
log "receiver down G"
sleep 5

check "qulog service is active while the Log Receiver is not available" systemctl is-active qulog

start_log_receiver
wait_for_frame "receiver down G" 90

for message in "receiver down F" "receiver down G"; do
  check "Entry \"$message\" is received once" test "$(count_frames "$message")" -eq 1
done

echo "--- Log Receiver not available on service start"

# The service must wait on start until the Log Receiver is available, instead of failing.

# The service was started a few times in a short time above, so reset the start limit
# (StartLimitBurst in qulog.service), to test only the start without the Log Receiver.

stop_log_receiver
systemctl reset-failed qulog
systemctl restart qulog || journalctl -u qulog --no-pager -n 10

log "receiver down on start H"
sleep 10

check "qulog service is active while it waits for the Log Receiver" systemctl is-active qulog

start_log_receiver
wait_for_frame "receiver down on start H" 90

check "Entry \"receiver down on start H\" is received once" test "$(count_frames "receiver down on start H")" -eq 1

echo "--- Second installation"

# The second run must not overwrite the existing configuration.

# The service was started a few times in a short time above, so systemd refuses the next start
# (StartLimitBurst in qulog.service), unless install.sh resets this limit.

marker="# install test marker"
echo "$marker" >> /etc/qulog/qulog.cfg

run_install /tmp/install-2.log

check "Second installation keeps /etc/qulog/qulog.cfg" grep -qx "$marker" /etc/qulog/qulog.cfg

# The second installation exports a new jar, so the CDS archive must be created again for it.
# Java writes the archive when it stops, so stop the service when it works with the new jar.

log "after reinstall I"
wait_for_frame "after reinstall I" 60
systemctl stop qulog
check "CDS archive is created again for the new jar" test /var/lib/qulog/qulog.jsa -nt /opt/qulog/qulog.jar

echo "---"

if [[ $FAILED -eq 0 ]]; then
  echo "All install tests passed."
else
  echo "Some install tests failed."
fi

exit $FAILED
