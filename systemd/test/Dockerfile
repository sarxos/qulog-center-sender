# Clean Ubuntu system to test systemd/install.sh. Used by run-install-tests.sh.

FROM ubuntu:24.04

RUN apt-get update \
 && apt-get install -y --no-install-recommends sudo curl ca-certificates zip unzip \
 && rm -rf /var/lib/apt/lists/*

# Containers do not run systemd. Create the journal group, which exists on systems with systemd,
# and a fake systemctl, which only records its arguments in /var/log/systemctl.log.

RUN groupadd -r systemd-journal \
 && printf '#!/bin/sh\necho "$*" >> /var/log/systemctl.log\necho "[fake systemctl] $*"\n' \
      > /usr/local/bin/systemctl \
 && chmod +x /usr/local/bin/systemctl
