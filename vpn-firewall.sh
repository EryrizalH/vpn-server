#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ( $1 != apply && $1 != remove ) ]]; then
    echo "Penggunaan: bash vpn-firewall.sh {apply|remove} berkas_konfigurasi direktori_run" >&2
    exit 2
fi

action=$1
config=$2
run_dir=$3
chain=VPN-EGRESS-GUARD
jump="-A FORWARD -i ppp+ -j $chain"
iptables=(iptables-nft -w)

mkdir -p -- "$run_dir"
exec 9>>"$run_dir/iptables.lock"
flock -x 9

forward_rules=$("${iptables[@]}" -S FORWARD)
jump_count=$(grep -Fxc -- "$jump" <<< "$forward_rules" || true)

write_jump_deletions() {
    local i
    for (( i=0; i<jump_count; i++ )); do
        printf '%s\n' "-D FORWARD -i ppp+ -j $chain"
    done
}

if [[ $action == remove ]]; then
    if "${iptables[@]}" -S "$chain" >/dev/null 2>&1; then
        {
            echo '*filter'
            write_jump_deletions
            printf '%s\n' "-F $chain" "-X $chain" COMMIT
        } | iptables-nft-restore -w --noflush
    fi
    if nft list table ip vpn_egress_early >/dev/null 2>&1; then
        nft delete table ip vpn_egress_early
    fi
    exit 0
fi

VPN_EGRESS_LIMITS=0
VPN_EGRESS_CONN_LIMIT=300
VPN_EGRESS_RATE=30
VPN_EGRESS_BURST=60
VPN_EGRESS_TOTAL_LIMIT=0
VPN_EGRESS_BLOCK_TORRENT_PORTS=1
source "$config"

if [[ $VPN_EGRESS_BLOCK_TORRENT_PORTS != 0 && $VPN_EGRESS_BLOCK_TORRENT_PORTS != 1 ]]; then
    echo 'VPN_EGRESS_BLOCK_TORRENT_PORTS harus 0 atau 1.' >&2
    exit 2
fi

profile=observasi
case "$VPN_EGRESS_LIMITS" in
    0) ;;
    1)
        for value in "$VPN_EGRESS_CONN_LIMIT" "$VPN_EGRESS_RATE" "$VPN_EGRESS_BURST" "$VPN_EGRESS_TOTAL_LIMIT"; do
            if [[ ! $value =~ ^[1-9][0-9]{0,8}$ ]]; then
                echo 'Nilai limit egress harus berupa bilangan bulat positif.' >&2
                exit 2
            fi
        done
        read -r conntrack_max < /proc/sys/net/netfilter/nf_conntrack_max
        if (( VPN_EGRESS_TOTAL_LIMIT >= conntrack_max || VPN_EGRESS_CONN_LIMIT > VPN_EGRESS_TOTAL_LIMIT )); then
            echo 'Batas per IP harus paling tinggi sebesar batas gabungan, dan batas gabungan harus di bawah nf_conntrack_max.' >&2
            exit 2
        fi
        profile="${VPN_EGRESS_CONN_LIMIT}:${VPN_EGRESS_RATE}:${VPN_EGRESS_BURST}:${VPN_EGRESS_TOTAL_LIMIT}"
        ;;
    *) echo 'VPN_EGRESS_LIMITS harus 0 atau 1.' >&2; exit 2 ;;
esac

# The PPP route disappears on disconnect. Check the fallback before conntrack/NAT.
if ! nft list chain ip vpn_egress_early prerouting >/dev/null 2>&1; then
    nft -f - <<'EOF'
add table ip vpn_egress_early
delete table ip vpn_egress_early
table ip vpn_egress_early {
    counter vpn_route_drop { }
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "ppp*" ip daddr 192.168.0.0/16 fib daddr type != local fib daddr oifname != "ppp*" counter name vpn_route_drop drop
    }
}
EOF
fi

marker="vpn-config-v2:$VPN_EGRESS_BLOCK_TORRENT_PORTS:$profile"
rebuild_guard=1
if "${iptables[@]}" -C "$chain" -m comment --comment "$marker" -j RETURN >/dev/null 2>&1; then
    rebuild_guard=0
fi

write_missing_forward_rule() {
    if ! "${iptables[@]}" -C FORWARD "$@" >/dev/null 2>&1; then
        printf '%s\n' "-I FORWARD 1 $*"
    fi
}

write_duplicate_deletions() {
    local target=$1 rules=$2
    shift 2
    local rule generated position=0 i
    local -A seen=()
    local -a duplicates=()
    while IFS= read -r rule; do
        [[ $rule == "-A $target "* ]] || continue
        position=$((position + 1))
        for generated in "$@"; do
            if [[ $rule == "$generated" ]]; then
                if [[ ${seen[$generated]+present} ]]; then
                    duplicates+=("$position")
                fi
                seen[$generated]=1
                break
            fi
        done
    done <<< "$rules"
    for (( i=${#duplicates[@]}-1; i>=0; i-- )); do
        printf '%s\n' "-D $target ${duplicates[i]}"
    done
}

# Replace the VPN chain and its jump in a single filter-table transaction.
{
    echo '*filter'
    if (( rebuild_guard )); then
        printf ':%s - [0:0]\n' "$chain"
        for prefix in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32; do
            printf '%s\n' "-A $chain ! -o ppp+ -d $prefix -m comment --comment vpn-drop-private -j DROP"
        done
        for proto in tcp udp; do
            printf '%s\n' "-A $chain ! -o ppp+ -p $proto -m multiport --dports 135,137,138,139,445 -m conntrack --ctdir ORIGINAL -m comment --comment vpn-drop-smb -j DROP"
            if [[ $VPN_EGRESS_BLOCK_TORRENT_PORTS == 1 ]]; then
                printf '%s\n' "-A $chain ! -o ppp+ -p $proto -m multiport --dports 6881:6889,6969,51413 -m conntrack --ctdir ORIGINAL -m comment --comment vpn-drop-bt-port -j DROP"
            fi
            printf '%s\n' "-A $chain ! -o ppp+ -p $proto -m string --algo kmp --from 28 --to 160 --hex-string \"|13|BitTorrent protocol\" -m comment --comment vpn-drop-bt-signature -j DROP"
        done
        # BEP 15 UDP tracker connect header, then the BEP 5 DHT ID and message type.
        printf '%s\n' "-A $chain ! -o ppp+ -p udp -m string --algo kmp --from 28 --to 84 --hex-string \"|000004172710198000000000|\" -m comment --comment vpn-drop-bt-signature -j DROP"
        for type in q r; do
            printf '%s\n' "-A $chain ! -o ppp+ -p udp -m string --algo kmp --from 28 --to 192 --string 2:id20: -m string --algo kmp --from 28 --to 768 --string 1:y1:$type -m comment --comment vpn-drop-bt-signature -j DROP"
        done
        new_flow='-m conntrack --ctstate NEW --ctdir ORIGINAL'
        printf '%s\n' "-A $chain $new_flow -m comment --comment vpn-observe-new"
        if [[ $VPN_EGRESS_LIMITS == 1 ]]; then
            # The kernel reuses the named bucket table while the old rule still exists.
            read -r rate_key _ < <(printf '%s\n' "$VPN_EGRESS_RATE:$VPN_EGRESS_BURST" | cksum)
            printf '%s\n' \
                "-A $chain $new_flow -m hashlimit --hashlimit-above $VPN_EGRESS_RATE/sec --hashlimit-burst $VPN_EGRESS_BURST --hashlimit-mode srcip --hashlimit-name vpn_$rate_key -m comment --comment vpn-drop-rate -j DROP" \
                "-A $chain $new_flow -m connlimit --connlimit-saddr --connlimit-mask 32 --connlimit-above $VPN_EGRESS_CONN_LIMIT -m comment --comment vpn-drop-per-ip -j DROP" \
                "-A $chain $new_flow -m connlimit --connlimit-saddr --connlimit-mask 0 --connlimit-above $VPN_EGRESS_TOTAL_LIMIT -m comment --comment vpn-drop-total -j DROP"
        fi
        printf '%s\n' "-A $chain -m comment --comment $marker -j RETURN"
    fi
    # Keep the first copy of each old VPN rule, including its original position.
    write_duplicate_deletions FORWARD "$forward_rules" \
        '-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' \
        '-A FORWARD -i ppp+ -j ACCEPT' \
        '-A FORWARD -o ppp+ -j ACCEPT' \
        '-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu'
    write_jump_deletions
    write_missing_forward_rule -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    write_missing_forward_rule -i ppp+ -j ACCEPT
    write_missing_forward_rule -o ppp+ -j ACCEPT
    write_missing_forward_rule -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    printf '%s\n' "-I FORWARD 1 -i ppp+ -j $chain" COMMIT
} | iptables-nft-restore -w --noflush

masquerade=(-s 192.168.0.0/16 ! -o ppp+ -j MASQUERADE)
nat_rules=$("${iptables[@]}" -t nat -S POSTROUTING)
nat_deletions=$(write_duplicate_deletions POSTROUTING "$nat_rules" "-A POSTROUTING ${masquerade[*]}")
if [[ -n $nat_deletions ]]; then
    printf '%s\n' '*nat' "$nat_deletions" COMMIT | iptables-nft-restore -w --noflush
fi
if ! "${iptables[@]}" -t nat -C POSTROUTING "${masquerade[@]}" >/dev/null 2>&1; then
    "${iptables[@]}" -t nat -I POSTROUTING 1 "${masquerade[@]}"
fi
