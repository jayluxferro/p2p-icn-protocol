#!/usr/bin/env bash
# Reusable isolated IEEE 802.11n AP + DHCP + Mosquitto controller for TP-Link AR9271 (ath9k_htc).
# Run inside the Linux AP host (e.g., CBE-Playground):
#   sudo ./scripts/setup_wifi_ap.sh start|stop|status
set -euo pipefail

IFACE="${LEVIS_IFACE:-wlan0}"
SSID="${LEVIS_SSID:-Levis-Testbed}"
PASSPHRASE="${LEVIS_PASS:-LevisTestbed2026}"
CHANNEL="${LEVIS_CHANNEL:-6}"
AP_IP="${LEVIS_AP_IP:-10.99.0.1}"
WORK_DIR="/tmp/levis-ap"

start_ap() {
  mkdir -p "${WORK_DIR}"
  if command -v nmcli >/dev/null 2>&1; then
    nmcli device set "${IFACE}" managed no 2>/dev/null || true
  fi
  pkill -f "wpa_supplicant.*${IFACE}" 2>/dev/null || true
  pkill -f "${WORK_DIR}/hostapd.conf" 2>/dev/null || true
  pkill -f "${WORK_DIR}/dnsmasq.conf" 2>/dev/null || true
  pkill -f "${WORK_DIR}/mosquitto.conf" 2>/dev/null || true
  sleep 0.5

  if command -v ufw >/dev/null 2>&1; then
    ufw allow in on "${IFACE}" >/dev/null 2>&1 || true
  fi

  cat > "${WORK_DIR}/hostapd.conf" <<HCONF
interface=${IFACE}
driver=nl80211
ssid=${SSID}
hw_mode=g
channel=${CHANNEL}
ieee80211n=1
wmm_enabled=1
auth_algs=1
wpa=2
wpa_passphrase=${PASSPHRASE}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
HCONF

  cat > "${WORK_DIR}/dnsmasq.conf" <<DCONF
port=0
interface=${IFACE}
bind-interfaces
dhcp-authoritative
dhcp-range=10.99.0.10,10.99.0.50,255.255.255.0,12h
dhcp-option=3,${AP_IP}
dhcp-option=6,${AP_IP}
dhcp-leasefile=${WORK_DIR}/dnsmasq.leases
log-dhcp
log-facility=${WORK_DIR}/dnsmasq.log
DCONF

  cat > "${WORK_DIR}/mosquitto.conf" <<MCONF
listener 1883 0.0.0.0
allow_anonymous true
MCONF

  ip link set "${IFACE}" down || true
  ip addr flush dev "${IFACE}" || true
  ip link set "${IFACE}" up
  ip addr add "${AP_IP}/24" dev "${IFACE}"

  nohup hostapd "${WORK_DIR}/hostapd.conf" > "${WORK_DIR}/hostapd.log" 2>&1 &
  sleep 2
  nohup dnsmasq -C "${WORK_DIR}/dnsmasq.conf" -k >/dev/null 2>&1 &
  nohup mosquitto -c "${WORK_DIR}/mosquitto.conf" > "${WORK_DIR}/mosquitto.log" 2>&1 &
  sleep 1
  status_ap
}

stop_ap() {
  pkill -f "${WORK_DIR}/hostapd.conf" 2>/dev/null || true
  pkill -f "${WORK_DIR}/dnsmasq.conf" 2>/dev/null || true
  pkill -f "${WORK_DIR}/mosquitto.conf" 2>/dev/null || true
  sleep 0.5
  ip addr flush dev "${IFACE}" 2>/dev/null || true
  ip link set "${IFACE}" down 2>/dev/null || true
  if command -v nmcli >/dev/null 2>&1; then
    nmcli device set "${IFACE}" managed yes 2>/dev/null || true
  fi
  if command -v ufw >/dev/null 2>&1; then
    ufw delete allow in on "${IFACE}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_DIR}"
  echo "AP stopped and cleaned."
}

status_ap() {
  iw dev "${IFACE}" info || true
  echo "--- STATIONS ---"
  iw dev "${IFACE}" station dump || true
  echo "--- PROCESSES ---"
  pgrep -af "hostapd|dnsmasq|mosquitto" || echo "none"
}

case "${1:-status}" in
  start) start_ap ;;
  stop) stop_ap ;;
  status) status_ap ;;
  *) echo "Usage: $0 {start|stop|status}" >&2; exit 2 ;;
esac
