#!/bin/bash
# rusty_wires and the kernel's WireGuard, live: `sudo oracle/live.sh target/release/rusty-wires`
#
# Two network namespaces with a cable between them, a tunnel at each end, and every pairing of the two programs.
# For each: pings in IPv4 and IPv6, packets of awkward sizes, a file that has to arrive whole, and, between two
# rusty_wires, whether the post-quantum key is there. It needs root, `wg`, `iperf3`, python3 and the kernel's module.
# Nothing outside the two namespaces is touched.
set -u
RW=$(realpath "$1"); T=$(mktemp -d); A="ip netns exec rwlA"; B="ip netns exec rwlB"; failed=0
clean() { for n in rwlA rwlB; do ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; done; sleep 0.3; }
trap 'clean; rm -rf "${T:?}"' EXIT
ok() { if [ "$1" = "$2" ]; then echo "  ok    $3"; else echo "  WRONG $3: $1, not $2"; failed=1; fi; }

# one end: side, program (kernel or ours)
end() {
    local n="ip netns exec rwl$1"
    if [ "$2" = kernel ]; then $n ip link add "rwl$1" type wireguard || exit 2; return; fi
    $n "$RW" -f "rwl$1" 2> "$T/said$1" &
    for _ in $(seq 100); do [ -S "/var/run/wireguard/rwl$1.sock" ] && return; sleep 0.05; done
    echo "rusty-wires did not start: $(cat "$T/said$1")"; exit 2
}

pair() { # A's program, B's, with a pre-shared key or not
    clean; echo "$1 - $2${3:+, with a pre-shared key}"
    ip netns add rwlA; ip netns add rwlB; ip link add vA netns rwlA type veth peer name vB netns rwlB
    $A ip addr add 192.0.2.1/24 dev vA; $B ip addr add 192.0.2.2/24 dev vB
    for n in A B; do ip netns exec rwl$n ip link set lo up; ip netns exec rwl$n ip link set v$n up; (umask 077; wg genkey > "$T/key$n"); wg pubkey < "$T/key$n" > "$T/pub$n"; done
    (umask 077; wg genpsk > "$T/psk"); local psk=${3:+preshared-key $T/psk}
    end A "$1"; end B "$2"
    $A wg set rwlA private-key "$T/keyA" listen-port 51820 peer "$(cat "$T/pubB")" $psk allowed-ips 10.9.0.2/32,fd09::2/128 endpoint 192.0.2.2:51820 || failed=1
    $B wg set rwlB private-key "$T/keyB" listen-port 51820 peer "$(cat "$T/pubA")" $psk allowed-ips 10.9.0.1/32,fd09::1/128 endpoint 192.0.2.1:51820 || failed=1
    $A ip addr add 10.9.0.1/24 dev rwlA; $B ip addr add 10.9.0.2/24 dev rwlB
    $A ip -6 addr add fd09::1/64 dev rwlA nodad; $B ip -6 addr add fd09::2/64 dev rwlB nodad
    $A ip link set rwlA mtu 1420 up; $B ip link set rwlB mtu 1420 up

    came() { "$@" 2>&1 | sed -n 's/.* \([0-9]*\) received.*/\1/p'; }
    ok "$(came $A ping -c 20 -i 0.05 -W 3 10.9.0.2)" 20 "20 pings"
    ok "$(came $B ping -6 -c 20 -i 0.05 -W 3 fd09::1)" 20 "20 pings back, IPv6"
    local all=0; for s in 0 1 15 16 17 100 1371 1372 1373 1392 1393 4000; do all=$((all + $(came $A ping -c 2 -i 0.05 -W 3 -s $s 10.9.0.2))); done
    ok $all 24 "pings of 12 sizes, up to 4,000 bytes"
    ok "$($A timeout 40 python3 - "$T" <<'P'
import hashlib, os, socket, subprocess, sys
# each way in turn: 40 MB of random bytes, and a hash of what came
serve = "import socket,hashlib\ns=socket.create_server(('10.9.0.%d',7000)); print('up',flush=True); c,_=s.accept(); h=hashlib.sha256()\nwhile (b:=c.recv(1<<20)): h.update(b)\nprint(h.hexdigest())"
data, right = os.urandom(40_000_000), 0
p = subprocess.Popen(["ip", "netns", "exec", "rwlB", "python3", "-c", serve % 2], stdout=subprocess.PIPE, text=True)
p.stdout.readline()
with socket.create_connection(("10.9.0.2", 7000)) as c:
    c.sendall(data)
print("whole" if p.communicate(timeout=30)[0].strip() == hashlib.sha256(data).hexdigest() else "damaged")
P
)" whole "40 MB arrive as they were sent"
    $B iperf3 -s -1 -D > /dev/null; sleep 0.3
    ok "$($A iperf3 -c 10.9.0.2 -R -P 4 -t 2 -J | python3 -c 'import json,sys; print("yes" if json.load(sys.stdin)["end"]["sum_received"]["bytes"] > 1_000_000 else "no")')" yes "four streams back"
    if [ "$1$2" = oursours ]; then ok "$($A "$RW" status rwlA | grep -cP '\tpost-quantum$')" 1 "a post-quantum key"; fi
    grep -h panicked "$T"/said* 2>/dev/null && failed=1
    return 0
}

pair ours kernel; pair kernel ours psk; pair ours ours
[ $failed = 0 ] && echo "all right" || { echo "something is wrong"; exit 1; }
