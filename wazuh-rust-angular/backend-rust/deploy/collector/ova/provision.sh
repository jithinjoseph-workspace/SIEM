#!/bin/bash
# Runs inside the build VM (collector.pkr.hcl): installs the agent and hardens the appliance.
set -euo pipefail
F=/tmp/provigil-files
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get -y upgrade
apt-get -y install --no-install-recommends nftables keepalived chrony unattended-upgrades whiptail \
  openssl ca-certificates curl auditd rsyslog qemu-guest-agent open-vm-tools
# no compilers or debuggers on the appliance; no snaps or crash reporter either (seen running on
# the first boot test, 2026-12-11)
apt-get -y purge gcc g++ make gdb 2>/dev/null || true
apt-get -y purge snapd apport 2>/dev/null || true
rm -rf /snap /var/snap /var/lib/snapd
apt-get -y autoremove --purge
apt-get clean

# the agent
install -d -m 0700 /opt/provigil-agent /etc/provigil-agent /var/lib/provigil-setup
install -m 0755 /tmp/provigil-agent /opt/provigil-agent/provigil-agent
echo "${PROVIGIL_VERSION:-dev}" > /etc/provigil-collector-version
install -m 0644 $F/provigil-agent.service /etc/systemd/system/provigil-agent.service
install -m 0644 $F/provigil-setup.service /etc/systemd/system/provigil-setup.service
install -m 0750 $F/provigil-setup /usr/local/sbin/provigil-setup
install -m 0750 $F/provigil-support /usr/local/sbin/provigil-support
systemctl enable provigil-agent.service provigil-setup.service

# firewall
install -m 0644 $F/nftables.conf /etc/nftables.conf
install -d -m 0755 /etc/nftables.d
systemctl enable nftables.service

# kernel, updates, SSH, time
install -m 0644 $F/99-provigil-hardening.conf /etc/sysctl.d/99-provigil-hardening.conf
install -m 0644 $F/52-provigil-upgrades /etc/apt/apt.conf.d/52-provigil-upgrades
install -m 0644 $F/sshd-provigil.conf /etc/ssh/sshd_config.d/50-provigil.conf
# not stopped now: Packer is connected over SSH until the shutdown
systemctl disable ssh.service ssh.socket 2>/dev/null || true
systemctl mask ssh.socket
systemctl disable keepalived.service
systemctl enable chrony.service auditd.service unattended-upgrades.service
install -m 0644 $F/issue /etc/issue

# the first-boot setup screen owns tty1: no boot status or kernel lines printed over it
install -d -m 0755 /etc/systemd/system.conf.d /etc/default/grub.d
printf '[Manager]\nShowStatus=no\n' > /etc/systemd/system.conf.d/10-provigil-quiet.conf
echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT quiet loglevel=3"' > /etc/default/grub.d/99-provigil-quiet.cfg
update-grub

# CIS Level 1 extras: no core dumps, unused filesystems off, root locked, strict umask
echo '* hard core 0' > /etc/security/limits.d/99-provigil.conf
printf 'install %s /bin/true\n' cramfs freevxfs hfs hfsplus jffs2 udf usb-storage > /etc/modprobe.d/99-provigil.conf
passwd -l root
sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs
[ ! -f /etc/crontab ] || chmod 0600 /etc/crontab   # minimal Ubuntu has no cron
systemctl mask ctrl-alt-del.target

# no default password: the build user is locked until the first-boot setup sets one (the
# build's password-less sudo goes in the shutdown command)
echo 'provigil ALL=(ALL) ALL' > /etc/sudoers.d/90-provigil && chmod 0440 /etc/sudoers.d/90-provigil
passwd -l provigil

# make each copy of the image unique on first boot
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
cloud-init clean --logs --seed 2>/dev/null || true
mkdir -p /etc/cloud && touch /etc/cloud/cloud-init.disabled
rm -rf /tmp/provigil-agent $F /var/log/installer
journalctl --rotate && journalctl --vacuum-time=1s
find /var/log -type f -exec truncate -s 0 {} +
