#!/bin/bash
# Inside a throwaway container: its own network (none), the host's tools read-only.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -o remount,rw /proc/sys && mkdir -p /run/netns /out && cd /out
ip -V; iptables --version
ip netns add t1 && ip netns exec t1 ip link set lo up && ip netns exec t1 iptables -t nat -A POSTROUTING -o lo -j MASQUERADE --random-fully && ip netns exec t1 iptables -t nat -S | tail -1; ip netns del t1
exec "$@"
