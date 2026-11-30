#!/usr/bin/env bash
# Disposable GitHub-hosted runner only; no host addresses/routes/DNS touched.
set -Eeuo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "$RUNNER_OS" = Linux
core=h35-core
device=h35-device
owned_core=0
owned_device=0
cleanup() {
  if [ "$owned_device" = 1 ]; then sudo -n ip netns del "$device"; fi
  if [ "$owned_core" = 1 ]; then sudo -n ip netns del "$core"; fi
}
trap cleanup EXIT
sudo -n ip netns add "$core"
owned_core=1
sudo -n ip netns add "$device"
owned_device=1
sudo -n ip link add h35c netns "$core" type veth peer name h35d netns "$device"
sudo -n ip -n "$core" addr add 10.203.0.1/30 dev h35c
sudo -n ip -n "$device" addr add 10.203.0.2/30 dev h35d
for ns in "$core" "$device"; do
  sudo -n ip -n "$ns" link set lo up
  test -z "$(sudo -n ip -n "$ns" route show default)"
  test -z "$(sudo -n ip -n "$ns" -6 route show default)"
done
sudo -n ip -n "$core" link set h35c up
sudo -n ip -n "$device" link set h35d up
test "$(sudo -n ip netns exec "$core" readlink /proc/self/ns/net)" != "$(sudo -n ip netns exec "$device" readlink /proc/self/ns/net)"
echo 'LAB_NETWORK=PASS (two private namespaces, no default routes)'
sudo -n ip netns exec "$core" runuser -u "$(id -un)" -- env PATH="$PATH" "$@"
