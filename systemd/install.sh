#!/bin/bash

set -euo pipefail

# consts

SDK_DIR="/var/lib/qulog/.sdkman"
SDK_INIT="source $SDK_DIR/bin/sdkman-init.sh" 

# ask for sudo early (once)

sudo -v

# create qulog user if not yet created

create_user() {
  if ! id qulog &>/dev/null; then
    sudo useradd -r -s /usr/sbin/nologin -d /var/lib/qulog -m qulog
  fi
  if ! id -nG qulog | grep -qw systemd-journal; then
    sudo usermod -aG systemd-journal qulog
  fi
}

# install sdkman if not yet installed, download the installer to a file first, so it runs only
# when the download is complete, and an HTTP error stops the installation (curl -f)

install_sdkman() {
  if ! sudo -u qulog test -d "$SDK_DIR"; then
    local installer
    installer=$(sudo -u qulog mktemp)
    sudo -u qulog curl -fsSL --proto '=https' --tlsv1.2 -o "$installer" "https://get.sdkman.io"
    sudo -u qulog bash "$installer"
    sudo -u qulog rm -f "$installer"
  fi
}

# install java 25, ignored if already installed

install_java() {
  if ! sudo -u qulog bash -c "$SDK_INIT && sdk current | grep -q java"; then
    sudo -u qulog bash -c "$SDK_INIT && sdk install java 25.0.1-open"
  fi
}

# install jbang, ignored if already installed

install_jbang() {
  if ! sudo -u qulog bash -c "$SDK_INIT && sdk current | grep -q jbang"; then
    sudo -u qulog bash -c "$SDK_INIT && sdk install jbang 0.132.1"
  fi
}

# copy binaries and setup

copy_binaries() {
  sudo mkdir -p /opt/qulog
  sudo cp -f qulog.java /opt/qulog/
  sudo cp -f systemd/qulog-start.sh /opt/qulog/
  sudo chown -R qulog:qulog /opt/qulog
  sudo chmod 755 /opt/qulog/qulog.java
  sudo chmod 755 /opt/qulog/qulog-start.sh
  sudo chmod +x /opt/qulog/qulog.java
  sudo chmod +x /opt/qulog/qulog-start.sh
}

# export qulog.java with its dependencies to /opt/qulog/qulog.jar and /opt/qulog/lib, so the
# service starts it with java, without the JBang launcher (see qulog-start.sh), and remove the CDS
# archive, because java cannot use it with the new jar and does not create it again by itself

export_jar() {
  sudo -u qulog bash -c "$SDK_INIT && cd /opt/qulog && jbang export portable --force -O qulog.jar qulog.java"
  sudo rm -f /var/lib/qulog/qulog.jsa
}

# create symlink in /usr/local/bin

create_symlink() {
  sudo ln -sf /opt/qulog/qulog.java /usr/local/bin/qulog.java
  sudo ln -sf /opt/qulog/qulog.java /usr/local/bin/qulog
  sudo ln -sf /opt/qulog/qulog-start.sh /usr/local/bin/qulog-start.sh
}

# create config file

create_config() {
  sudo mkdir -p /etc/qulog
  sudo chown -R qulog:qulog /etc/qulog
  sudo chmod 755 /etc/qulog
  if ! sudo test -f /etc/qulog/qulog.cfg; then
    sudo cp -f systemd/qulog.cfg /etc/qulog/qulog.cfg
    sudo cp -f rules-sample.js /etc/qulog/rules.js
  fi
}

# setup systemd service

setup_systemd() {
  sudo cp -f systemd/qulog.service /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl enable qulog.service
  # reset the start limit (StartLimitBurst in qulog.service), so the restart is not refused when
  # the service failed or was restarted a few times in a short time before
  sudo systemctl reset-failed qulog.service
  sudo systemctl restart qulog.service
}

# installation steps

echo "Creating qulog user"    && create_user
echo "Installing SDKMAN"      && install_sdkman
echo "Installing OpenJDK 25"  && install_java
echo "Installing JBang"       && install_jbang
echo "Copying binaries"       && copy_binaries
echo "Exporting qulog.jar"    && export_jar
echo "Creating symlink"       && create_symlink
echo "Creating configuration" && create_config
echo "Setting up systemd"     && setup_systemd

echo "Done."
