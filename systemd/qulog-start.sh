#!/bin/bash

SDKMAN_DIR="/var/lib/qulog/.sdkman"

export SDKMAN_DIR
[[ -s "$SDKMAN_DIR/bin/sdkman-init.sh" ]] && source "$SDKMAN_DIR/bin/sdkman-init.sh"

# The qulog journal command saves the cursor of the last processed journal entry in this file.
# After a restart of the service, continue after this entry, so the entries from the downtime are
# not lost and the already sent entries are not sent again. The file is in /run (RAM, see the
# RuntimeDirectory in qulog.service), so it does not wear out SD cards, and it is removed on
# reboot. Without the cursor, start with new entries only (without the last 10 entries which
# journalctl -f shows).

CURSOR_FILE="/run/qulog/journal.cursor"

if [[ -s "$CURSOR_FILE" ]]; then
  JOURNAL_START=(--after-cursor "$(cat "$CURSOR_FILE")")
else
  JOURNAL_START=(--lines 0)
fi

# Run jar exported by jbang export command.
# The JVM options are the same as in the //JAVA_OPTIONS line in qulog.java. The CDS archive is
# created on the first run and updated when the jar changes, the same as //CDS does with JBang.

JAVA="$SDKMAN_DIR/candidates/java/current/bin/java"
JAR="/opt/qulog/qulog.jar"
CDS_ARCHIVE="/var/lib/qulog/qulog.jsa"

read -ra JAVA_OPTIONS <<< "$(sed -n 's|^//JAVA_OPTIONS ||p' /opt/qulog/qulog.java)"
JAVA_OPTIONS+=(-XX:SharedArchiveFile="$CDS_ARCHIVE" -XX:+AutoCreateSharedArchive)

journalctl -o json -f "${JOURNAL_START[@]}" | "$JAVA" "${JAVA_OPTIONS[@]}" -jar "$JAR" journal --cursor-file "$CURSOR_FILE"
