#!/bin/bash
set -e

sysctl -w net.ipv4.ip_forward=1 || true

bash /usr/local/lib/vpn-firewall.sh apply /etc/ppp/vpn_egress.conf /var/run/vpn

if [ ! -c /dev/ppp ]; then
    mknod /dev/ppp c 108 0
    chmod 600 /dev/ppp
fi

if ! mountpoint -q /dev/pts; then
    mkdir -p /dev/pts
    mount -t devpts devpts /dev/pts || true
fi

chmod 755 /usr/sbin/pppd 2>/dev/null || true

mkdir -p /var/run/xl2tpd /var/run/vpn
touch /var/run/vpn/active_ppp_users.txt
ln -sf /var/run/vpn/active_ppp_users.txt /var/run/active_ppp_users.txt 2>/dev/null || true
echo "0" > /var/run/radius.seq
chmod 666 /var/run/radius.seq

# Containers do not run cron/systemd, so invoke size-based rotation explicitly.
mkdir -p /var/lib/logrotate
rotate_ppp_log() {
    logrotate --state /var/lib/logrotate/ppp.status /etc/logrotate.d/ppp || \
        echo "[logrotate] Failed to rotate PPP log" >&2
}
rotate_ppp_log
(
    while sleep 60; do
        rotate_ppp_log
    done
) &

echo "Starting L2TP Server (xl2tpd)..."
exec xl2tpd -D -c /etc/xl2tpd/xl2tpd.conf
