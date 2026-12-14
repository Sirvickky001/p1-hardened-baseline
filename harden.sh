#!/usr/bin/env bash
set -euo pipefail

LOG=/var/log/harden.log
log() { echo "[$(date -Is)] $*" | tee -a "$LOG"; }

set_kv() {
  local file="$1" key="$2" value="$3"
  if grep -qE "^${key}[[:space:]]" "$file"; then
    sed -i -E "s|^${key}[[:space:]].*|${key} ${value}|" "$file"
  else
    echo "${key} ${value}" >> "$file"
  fi
}


harden_packages() { log "installing packages"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y auditd audispd-plugins aide aide-common ufw libpam-pwquality
}


harden_accounts() {  log "hardening accounts and passwords"
  set_kv /etc/login.defs PASS_MAX_DAYS 90
  set_kv /etc/login.defs PASS_MIN_DAYS 1
  set_kv /etc/login.defs PASS_WARN_AGE 7
  set_kv /etc/login.defs UMASK 027

  mkdir -p /etc/security/pwquality.conf.d
  cat > /etc/security/pwquality.conf.d/90-hardening.conf <<'EOF'
minlen = 12
minclass = 3
maxrepeat = 3
EOF

  cat > /etc/sudoers.d/90-hardening <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=5
EOF
  chmod 0440 /etc/sudoers.d/90-hardening
  if ! visudo -cf /etc/sudoers.d/90-hardening; then
    rm -f /etc/sudoers.d/90-hardening
    log "ERROR: sudoers drop-in invalid, removed"
    exit 1
  fi 
}   # login.defs values, pwquality.conf, sudoers drop-in


harden_ssh()      {  log "hardening SSH"
  local dropin=/etc/ssh/sshd_config.d/00-hardening.conf

  mkdir -p /run/sshd
  if [[ -f "$dropin" ]]; then
    cp -f "$dropin" "$dropin.bak"
  fi

  cat > "$dropin" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
AllowUsers ubuntu
X11Forwarding no
AllowAgentForwarding no
LogLevel VERBOSE
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  chmod 0644 "$dropin"

  if sshd -t; then
    systemctl reload ssh
    log "SSH hardened and reloaded"
  else
    log "ERROR: sshd config invalid, rolling back"
    if [[ -f "$dropin.bak" ]]; then
      mv -f "$dropin.bak" "$dropin"
    else
      rm -f "$dropin"
    fi
    exit 1
  fi 
}   # 00-hardening.conf, with validation


harden_network()  { 
  log "configuring firewall"
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow 22/tcp
  ufw logging low
  ufw --force enable

  log "applying kernel hardening"
  cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
  chmod 0644 /etc/sysctl.d/99-hardening.conf
  if ! sysctl --system > /dev/null; then
    log "WARN: some sysctl settings failed to apply"
  fi 
}   # ufw rules, sysctl file


harden_audit()    {  log "configuring auditd"
  cat > /etc/audit/rules.d/99-hardening.rules <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
EOF
  chmod 0640 /etc/audit/rules.d/99-hardening.rules
  systemctl enable --now auditd
  augenrules --load

  log "setting up AIDE"
  if [[ ! -f /var/lib/aide/aide.db ]]; then
    aideinit
    cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
    log "AIDE baseline created"
  else
    log "AIDE baseline already exists, skipping"
  fi
 }   # audit rules, aide baseline

main() {
  [[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
  log "hardening started"
  harden_packages
  harden_accounts
  harden_ssh
  harden_network
  harden_audit
  log "hardening finished"
}
main "$@"
