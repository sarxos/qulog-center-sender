# Clean Ubuntu system with systemd, to test systemd/install.sh and the qulog service. Used by
# run-install-tests.sh. The container runs systemd as PID 1, so it must be started with the
# --privileged and --cgroupns=host options (see run-install-tests.sh).

FROM ubuntu:24.04

ENV container=docker

# netcat runs the fake QuLog Center Log Receiver in the tests

RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv sudo curl ca-certificates zip unzip netcat-openbsd \
 && rm -rf /var/lib/apt/lists/*

# systemd stops with this signal, so "docker stop" shuts the container down cleanly

STOPSIGNAL SIGRTMIN+3

CMD ["/sbin/init"]
