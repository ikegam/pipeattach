#!/bin/sh
# Two pipeattach on two E220 that aren't there (air.rb), each in its own network
# namespace: about 50 s. Needs ruby and socat; no modem, no root.
cd "$(dirname "$0")/.." || exit 1
B=${1:-$PWD/target/release/pipeattach}
D=$(mktemp -d); trap 'kill $AIR $PEER 2>/dev/null; rm -r "$D"' EXIT
host() { # host NUMBER COMMAND
  # -pf: whatever still runs at the end is ended with it.
  unshare -Urnpf --kill-child sh -c '
    ip link set lo up; ip tuntap add lora0 mode tun user 0
    ip addr add 10.220.0.'"$1"'/24 dev lora0; ip link set lora0 mtu 1280 up
    ip -6 addr add fd0a:dc00:e220::ff:fe00:'"$1"'/64 dev lora0 nodad
    ip route change 10.220.0.0/24 dev lora0 src 10.220.0.'"$1"' mtu 570
    timeout 75 "'"$B"'" "'"$D/$1"'" lora0 --modem e220 --ipv6 > "'"$D"'/log'"$1"'" & sleep 1.5
    '"$2"
}
ruby test/air.rb "$D" 70 > "$D/air" & AIR=$!
sleep 0.5
host 1 "socat -u UDP-RECV:5009 OPEN:$D/udp,creat,append & socat -u TCP-LISTEN:5000,reuseaddr OPEN:$D/tcp4,creat &
  timeout 60 socat -u TCP6-LISTEN:5001,reuseaddr OPEN:$D/tcp6,creat; sleep 1" & PEER=$!
head -c 600 /dev/urandom > "$D/sent"
S=fd0a:dc00:e220::ff:fe00:1
host 2 "ping -c 3 -W 5 10.220.0.1; ping -c 2 -W 5 $S; ping -c 1 -W 5 ff02::1%lora0
  ping -c 1 -W 8 -s 300 10.220.0.1; ping -c 1 -W 8 -s 300 $S
  for i in 1 2 3; do echo beacon \$i; sleep 1; done | while read -r l; do echo \"\$l\" | socat -u - UDP-DATAGRAM:10.220.0.255:5009,broadcast; done
  date +%s.%N; timeout 25 socat -u OPEN:$D/sent TCP:10.220.0.1:5000
  for i in \$(seq 80); do cmp -s $D/sent $D/tcp4 && break; sleep 0.25; done; date +%s.%N
  timeout 25 socat -u OPEN:$D/sent TCP6:[$S]:5001
  for i in \$(seq 100); do cmp -s $D/sent $D/tcp6 && break; sleep 0.25; done; date +%s.%N" > "$D/out" 2>&1
sleep 0.5
grep -E 'statistics|received|rtt|^[0-9]+\.' "$D/out"
for f in tcp4 tcp6; do cmp "$D/sent" "$D/$f" && echo "ok: $f"; done
[ "$(grep -c beacon "$D/udp")" = 3 ] && echo "ok: 3 broadcasts"
[ -n "$V" ] && cat "$D/air" "$D/log2"
exit 0
