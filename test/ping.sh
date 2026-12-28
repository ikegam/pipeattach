#!/bin/sh
# Two pipeattach on a serial line that isn't there, each in its own network
# namespace: ping, a ping in fragments, and TCP. Needs socat; no modem, no root.
cd "$(dirname "$0")/.." || exit 1
D=$(mktemp -d); trap 'kill $LINE $PEER 2>/dev/null; rm -r "$D"' EXIT
host() { # host NUMBER COMMAND
  # -pf: whatever still runs at the end is ended with it.
  unshare -Urnpf --kill-child sh -c '
    ip link set lo up; ip tuntap add radio0 mode tun user 0
    ip addr add 10.9.0.'"$1"'/32 dev radio0; ip link set radio0 up
    ip route add 10.9.0.0/24 dev radio0 src 10.9.0.'"$1"' mtu 180
    timeout 20 target/release/pipeattach "'"$D/$1"'" radio0 & sleep 0.5
    '"$2"
}
socat "pty,raw,echo=0,link=$D/1" "pty,raw,echo=0,link=$D/2" & LINE=$!
sleep 0.5
host 1 "timeout 15 socat -u TCP-LISTEN:5000,reuseaddr OPEN:$D/got,creat" & PEER=$!
sleep 0.3
head -c 20000 /dev/urandom > "$D/sent"
host 2 "ping -q -c 3 -i 0.2 -W 2 10.9.0.1 && ping -q -c 2 -i 0.2 -W 2 -s 700 10.9.0.1 &&
  timeout 10 socat -u OPEN:$D/sent TCP:10.9.0.1:5000 &&
  for i in \$(seq 40); do cmp -s $D/sent $D/got && break; sleep 0.25; done" > "$D/log" || { cat "$D/log"; echo FAILED; exit 1; }
sleep 0.5
cmp "$D/sent" "$D/got" && echo "ok: ping, fragments, TCP"
