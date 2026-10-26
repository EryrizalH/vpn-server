#!/bin/bash
set -e

sysctl -w net.ipv4.ip_forward=1 || true

# ponytail: Universal NAT MASQUERADE for all outgoing interfaces, top-of-chain insert (-I) to bypass UFW default DROP
iptables -t nat -C POSTROUTING -s 192.168.0.0/16 ! -o ppp+ -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s 192.168.0.0/16 ! -o ppp+ -j MASQUERADE
iptables -C FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -C FORWARD -i ppp+ -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i ppp+ -j ACCEPT
iptables -C FORWARD -o ppp+ -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o ppp+ -j ACCEPT
iptables -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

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
