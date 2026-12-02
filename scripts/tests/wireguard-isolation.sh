#!/usr/bin/env bash
set -euo pipefail

# The guest kernel need not support WireGuard: route simulated peers through
# one test interface, as the real router does with decrypted packets on wg0.
if [[ ${1:-} != isolated ]]; then
	exec unshare -Urn bash "$0" isolated "$@"
fi

table=$2
fixtures=$3
router_ns=$(readlink /proc/self/ns/net)
peers=()
trap 'for peer in "${peers[@]}"; do kill "$peer" 2>/dev/null || true; done' EXIT

in_peer() {
	local peer=$1
	shift
	nsenter --net="/proc/$peer/ns/net" -- "$@"
}

make_peer() {
	local link=$1 ipv4=$2 ipv6=$3 gateway4=$4 gateway6=$5
	unshare -n sleep infinity &
	peer=$!
	peers+=("$peer")

	local ns
	for ((i = 0; i < 100; i++)); do
		ns=$(readlink "/proc/$peer/ns/net")
		[[ $ns != "$router_ns" ]] && break
		sleep 0.02
	done
	[[ $ns != "$router_ns" ]]

	ip link add "$link" type veth peer name eth0 netns "$peer"
	ip link set "$link" up
	in_peer "$peer" ip link set eth0 up
	in_peer "$peer" ip addr add "$ipv4/32" dev eth0
	in_peer "$peer" ip addr add "$ipv6/128" dev eth0 nodad
	in_peer "$peer" ip route add default via "$gateway4" dev eth0 onlink
	in_peer "$peer" ip -6 route add default via "$gateway6" dev eth0 onlink
}

reaches() {
	local peer=$1 target=$2
	shift 2
	in_peer "$peer" ping -n -c 1 -W 1 "$@" "$target"
}

blocked() {
	local status=0
	reaches "$@" || status=$?
	if [[ $status != 1 ]]; then
		echo "expected packets to $2 to be dropped, ping exited $status" >&2
		exit 1
	fi
}

sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
# Do not let same-interface ICMP redirects enable a layer-2 shortcut in the test.
sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0
# Disable DAD in this isolated topology so link-local addresses are ready for NDP.
sysctl -qw net.ipv6.conf.default.accept_dad=0
ip link add wg-test type bridge mcast_snooping 0
ip link set wg-test up
ip addr add 10.77.0.1/24 dev wg-test
ip addr add 10.77.1.1/24 dev wg-test
ip addr add fd77::1/64 dev wg-test nodad
ip addr add fd77:1::1/64 dev wg-test nodad

make_peer vpn-a 10.77.0.2 fd77::2 10.77.0.1 fd77::1
a=$peer
make_peer vpn-a2 10.77.0.3 fd77::3 10.77.0.1 fd77::1
a2=$peer
make_peer vpn-b 10.77.1.2 fd77:1::2 10.77.1.1 fd77:1::1
b=$peer
for link in vpn-a vpn-a2 vpn-b; do
	ip link set "$link" master wg-test
done

make_peer outside 192.0.2.2 2001:db8::2 192.0.2.1 2001:db8::1
ip addr add 192.0.2.1/24 dev outside
ip addr add 2001:db8::1/64 dev outside nodad

# Confirm the routes work in both directions without the filter.
reaches "$a" 10.77.1.2
reaches "$a" fd77:1::2
reaches "$b" 10.77.0.2
reaches "$b" fd77::2
reaches "$a" 10.77.1.1
reaches "$a" fd77:1::1

# On a fresh install no isolation table exists yet.
nft -f "$fixtures/isolated.nft"

# Simulate stale configuration left behind across a restart. Reloading must
# both succeed and remove obsolete chains without touching other tables.
nft add chain inet "$table" obsolete_chain
nft add table inet unrelated_firewall
nft -f "$fixtures/isolated.nft"
installed=$(nft list table inet "$table")
if [[ $installed == *obsolete_chain* ]]; then
	echo 'reinstall left the obsolete chain in the isolation table' >&2
	exit 1
fi
nft list table inet unrelated_firewall >/dev/null

blocked "$a" 10.77.1.2
blocked "$a" fd77:1::2
blocked "$b" 10.77.0.2
blocked "$b" fd77::2
blocked "$a" 10.77.1.1
blocked "$a" fd77:1::1

reaches "$a" 10.77.0.3
reaches "$a" fd77::3
reaches "$a" 10.77.0.1
reaches "$a" fd77::1
reaches "$a" 192.0.2.2
reaches "$a" 2001:db8::2

# Only the shared peer can start connections across the boundary; replies
# return, but neither a different device nor the reverse direction can start.
nft -f "$fixtures/shared.nft"
reaches "$a" 10.77.1.2 -e 42007
reaches "$a" fd77:1::2 -e 42007
blocked "$a" 10.77.1.1
blocked "$a" fd77:1::1
blocked "$a2" 10.77.1.2
blocked "$a2" fd77:1::2
blocked "$b" 10.77.0.2
blocked "$b" fd77::2

# Reuse the flow identifiers to exercise revocation while the conntrack
# entries are still alive. The opposite grant must not keep those flows open.
nft -f "$fixtures/reversed.nft"
blocked "$a" 10.77.1.2 -e 42007
blocked "$a" fd77:1::2 -e 42007
reaches "$b" 10.77.0.2
reaches "$b" fd77::2

# The simulated IPv4-only exit and the ordinary uplink can both reach the
# test destination. The exit has no route back to the client pool, so
# receiving a reply through the exit also checks masquerading.
make_peer vpn-exit 198.51.100.2 2001:db8:1::2 198.51.100.1 2001:db8:1::1
exit_peer=$peer
ip addr add 198.51.100.1/24 dev vpn-exit
in_peer "$exit_peer" ip route del default
in_peer "$exit_peer" ip addr del 198.51.100.2/32 dev eth0
in_peer "$exit_peer" ip addr add 198.51.100.2/24 dev eth0
in_peer "$exit_peer" ip addr add 192.0.2.2/32 dev lo
in_peer "$exit_peer" ip link set lo up

mark=1073741824
ip -4 route add default via 198.51.100.2 dev vpn-exit table "$mark" metric 100
ip -4 route add blackhole default table "$mark" metric 32767
ip -6 route add blackhole default table "$mark" metric 32767
ip -4 rule add pref 11000 fwmark "$mark" lookup "$mark"
ip -6 rule add pref 11000 fwmark "$mark" lookup "$mark"
nft -f "$fixtures/egress.nft"

# The exit can return established traffic but cannot initiate connections to Brücke.
blocked "$exit_peer" 198.51.100.1

# Remove the ordinary IPv4 route briefly to prove the packet used the exit.
ip addr del 192.0.2.1/24 dev outside
reaches "$a" 192.0.2.2
blocked "$b" 192.0.2.2
ip addr add 192.0.2.1/24 dev outside
reaches "$b" 192.0.2.2
reaches "$b" 2001:db8::2
blocked "$a" 2001:db8::2

# Access grants and same-domain traffic work independently of the exit.
reaches "$a" 10.77.0.3
blocked "$a" 10.77.1.2
reaches "$b" 10.77.0.2

# Deleting even the policy rule cannot leak client traffic to the uplink.
ip -4 rule del pref 11000 fwmark "$mark" lookup "$mark"
blocked "$a" 192.0.2.2
reaches "$b" 192.0.2.2

# Switch to an IPv6-only exit. It also has no route back to the client
# pool, so a reply proves IPv6 masquerading as well as policy routing.
ip addr add 2001:db8:1::1/64 dev vpn-exit nodad
in_peer "$exit_peer" ip -6 route del default
in_peer "$exit_peer" ip addr del 2001:db8:1::2/128 dev eth0
in_peer "$exit_peer" ip addr add 2001:db8:1::2/64 dev eth0 nodad
in_peer "$exit_peer" ip addr add 2001:db8::2/128 dev lo nodad

# The simulated exit uses Ethernet, unlike WireGuard. Avoid NDP on this
# link because the exit's input policy drops unsolicited packets.
router_mac=$(ip -o link show dev vpn-exit | awk -F 'link/ether ' '{split($2, fields, " "); print fields[1]}')
exit_mac=$(in_peer "$exit_peer" ip -o link show dev eth0 | awk -F 'link/ether ' '{split($2, fields, " "); print fields[1]}')
ip -6 neigh replace 2001:db8:1::2 lladdr "$exit_mac" nud permanent dev vpn-exit
in_peer "$exit_peer" ip -6 neigh replace 2001:db8:1::1 lladdr "$router_mac" nud permanent dev eth0

ip -4 route del default via 198.51.100.2 dev vpn-exit table "$mark" metric 100
ip -4 rule add pref 11000 fwmark "$mark" lookup "$mark"
ip -6 route add default via 2001:db8:1::2 dev vpn-exit table "$mark" metric 100

ip addr del 2001:db8::1/64 dev outside
reaches "$a" 2001:db8::2
blocked "$b" 2001:db8::2
blocked "$a" 192.0.2.2
ip addr add 2001:db8::1/64 dev outside nodad
reaches "$b" 2001:db8::2

ip -6 rule del pref 11000 fwmark "$mark" lookup "$mark"
blocked "$a" 2001:db8::2
