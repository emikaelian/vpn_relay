#!/usr/bin/env bash
#
# setup-relay.sh — turn this server into a TCP/UDP relay (port forwarder).
# Clients connect to THIS server; traffic is forwarded to the target server.
#
# Run:  sudo ./setup-relay.sh
# The script asks for everything it needs.

set -euo pipefail

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLD=$'\e[1m'; RST=$'\e[0m'
info() { echo "${GRN}[+]${RST} $*"; }
warn() { echo "${YLW}[!]${RST} $*"; }
die()  { echo "${RED}[x]${RST} $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root (sudo)."

# Read from the terminal even if the script is piped (curl ... | bash)
TTY=/dev/tty
ask() {  # ask <prompt> <default> -> echoes answer
  local prompt=$1 def=${2:-} ans
  if [[ -n "$def" ]]; then
    read -r -p "$prompt [$def]: " ans <"$TTY"
  else
    read -r -p "$prompt: " ans <"$TTY"
  fi
  echo "${ans:-$def}"
}
valid_ip()   { [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] &&
               (( BASH_REMATCH[1]<=255 && BASH_REMATCH[2]<=255 && BASH_REMATCH[3]<=255 && BASH_REMATCH[4]<=255 )); }
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }

# ---------- menu ----------
echo
echo "${BLD}Relay setup${RST}"
echo "  1) Add relay"
echo "  2) Remove relay"
echo "  3) Show status"
CHOICE=$(ask "Choose" "1")

if [[ "$CHOICE" == "3" ]]; then
  echo "ip_forward = $(sysctl -n net.ipv4.ip_forward)"
  echo; iptables -t nat -L PREROUTING -n -v --line-numbers
  echo; iptables -t nat -L POSTROUTING -n -v --line-numbers
  echo; iptables -L FORWARD -n -v --line-numbers | head -n 15
  exit 0
fi
case "$CHOICE" in
  1) MODE="add" ;;
  2) MODE="remove" ;;
  *) die "Unknown choice: $CHOICE" ;;
esac

# ---------- inputs ----------
while :; do
  TARGET_IP=$(ask "Target server IP (where traffic should go)")
  valid_ip "$TARGET_IP" && break
  warn "Not a valid IPv4 address, try again."
done

while :; do
  LISTEN_PORT=$(ask "Port clients connect to on THIS server" "443")
  valid_port "$LISTEN_PORT" && break
  warn "Port must be 1-65535."
done

while :; do
  TARGET_PORT=$(ask "Port on the target server" "$LISTEN_PORT")
  valid_port "$TARGET_PORT" && break
  warn "Port must be 1-65535."
done

UDP_ANS=$(ask "Also forward UDP? (y/N)" "n")
PROTOS=(tcp); [[ "$UDP_ANS" =~ ^[Yy] ]] && PROTOS+=(udp)

echo
echo "${BLD}Summary${RST}"
echo "  Action:      $MODE"
echo "  Forward:     :$LISTEN_PORT -> $TARGET_IP:$TARGET_PORT"
echo "  Protocols:   ${PROTOS[*]}"
CONFIRM=$(ask "Proceed? (Y/n)" "y")
[[ "$CONFIRM" =~ ^[Yy] ]] || die "Aborted."
echo

# Add a rule only if it isn't already there; delete it only if it exists.
rule() {  # rule <table> <chain> <args...>
  local table=$1 chain=$2; shift 2
  if [[ $MODE == add ]]; then
    iptables -t "$table" -C "$chain" "$@" 2>/dev/null || iptables -t "$table" -A "$chain" "$@"
  else
    while iptables -t "$table" -C "$chain" "$@" 2>/dev/null; do
      iptables -t "$table" -D "$chain" "$@"
    done
  fi
}

# ---------- safety: don't hijack our own SSH ----------
SSH_PORTS=$(ss -tlnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}' | sort -u)
if [[ $MODE == add ]] && grep -qx "$LISTEN_PORT" <<<"$SSH_PORTS"; then
  die "SSH is listening on port $LISTEN_PORT. Forwarding it would lock you out. Pick another port."
fi

# ---------- install persistence tooling ----------
if [[ $MODE == add ]] && ! dpkg -s iptables-persistent >/dev/null 2>&1; then
  info "Installing iptables-persistent..."
  echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections
  echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables-persistent
fi

# ---------- IP forwarding ----------
if [[ $MODE == add ]]; then
  info "Enabling IPv4 forwarding (persistent)..."
  echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-relay-forward.conf
  sysctl -q -w net.ipv4.ip_forward=1
  if grep -rqsE '^\s*net\.ipv4\.ip_forward\s*=\s*0' /etc/sysctl.conf /etc/sysctl.d/ ; then
    warn "Another sysctl file sets ip_forward=0 — check: grep -r ip_forward /etc/sysctl.conf /etc/sysctl.d/"
  fi
fi

# ---------- NAT + FORWARD rules ----------
for proto in "${PROTOS[@]}"; do
  info "${MODE^}ing $proto rules: :$LISTEN_PORT -> $TARGET_IP:$TARGET_PORT"
  rule nat PREROUTING  -p "$proto" --dport "$LISTEN_PORT" -j DNAT --to-destination "$TARGET_IP:$TARGET_PORT"
  rule nat POSTROUTING -p "$proto" -d "$TARGET_IP" --dport "$TARGET_PORT" -j MASQUERADE
  # Needed when FORWARD policy is DROP (UFW, Docker); harmless otherwise.
  rule filter FORWARD -p "$proto" -d "$TARGET_IP" --dport "$TARGET_PORT" -j ACCEPT
  rule filter FORWARD -p "$proto" -s "$TARGET_IP" --sport "$TARGET_PORT" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
done

# ---------- UFW: allow the listen port ----------
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  if [[ $MODE == add ]]; then
    for proto in "${PROTOS[@]}"; do
      ufw allow "$LISTEN_PORT/$proto" >/dev/null && info "UFW: allowed $LISTEN_PORT/$proto"
    done
  fi
  warn "UFW is active. If traffic is dropped, also run:"
  warn "  ufw route allow proto tcp to $TARGET_IP port $TARGET_PORT"
fi

# ---------- save ----------
info "Saving rules..."
netfilter-persistent save >/dev/null 2>&1 || iptables-save > /etc/iptables/rules.v4

# ---------- quick check ----------
if [[ $MODE == add ]]; then
  info "Testing TCP reachability of $TARGET_IP:$TARGET_PORT from this server..."
  if timeout 5 bash -c "</dev/tcp/$TARGET_IP/$TARGET_PORT" 2>/dev/null; then
    info "Target is reachable."
  else
    warn "Could not reach $TARGET_IP:$TARGET_PORT — check the target's firewall or route."
  fi
  echo
  info "Done. Clients connect to: $(curl -4 -s --max-time 5 ifconfig.me || echo THIS_SERVER_IP):$LISTEN_PORT"
  info "Keep the rest of the client config unchanged; only the address (and port) changes."
  info "Watch traffic:  watch -n1 'iptables -t nat -L -n -v'"
else
  info "Relay removed. (ip_forward left enabled; delete /etc/sysctl.d/99-relay-forward.conf to disable.)"
fi
