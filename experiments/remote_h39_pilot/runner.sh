#!/usr/bin/env bash
# GitHub-hosted disposable runner ONLY. Not a deployment script.
set -Eeuo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "${RUNNER_ENVIRONMENT:-}" = github-hosted
test "${RUNNER_OS:-}" = Linux
test "$(id -u)" != 0
test "$(id -u)" != 65534
[[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+$ ]]
ns="h39c-pilot-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
py="$(readlink -f "$(command -v python)")"
stage="$(mktemp -d /tmp/h39c-pilot.XXXXXXXX)"
owned=0
cleanup(){
  local failure=0
  if [ "$owned" = 1 ]; then
    local pids
    pids="$(sudo -n ip netns pids "$ns")"
    if [ -n "$pids" ]; then
      echo 'H39C_TEARDOWN=FAIL; OWNED_NAMESPACE_HAS_PROCESSES'
      failure=1
      # Exact owned namespace, no host process search or broad kill.
      for p in $pids; do sudo -n kill -TERM "$p" 2>/dev/null || true; done
      sleep 1
      for p in $(sudo -n ip netns pids "$ns"); do sudo -n kill -KILL "$p" 2>/dev/null || true; done
    fi
    sudo -n ip netns del "$ns" || failure=1
    owned=0
  fi
  if [ -d "$stage/relay" ]; then
    sudo -n rm -f -- "$stage/relay/relay.py" "$stage/relay/relay_worker.py"
    sudo -n rmdir -- "$stage/relay" || failure=1
  fi
  # Only this newly created synthetic scratch root.
  [[ "$stage" == /tmp/h39c-pilot.* ]] && rm -rf -- "$stage"
  return "$failure"
}
trap cleanup EXIT
chmod 0711 "$stage"
mkdir -m 0700 "$stage/core"
sudo -n install -d -o root -g root -m 0755 "$stage/relay"
sudo -n install -o root -g root -m 0444 "$root/../remote_h39_lab/relay.py" "$stage/relay/relay.py"
sudo -n install -o root -g root -m 0444 "$root/relay_worker.py" "$stage/relay/relay_worker.py"
sudo -n chmod 0555 "$stage/relay"
sudo -n ip netns add "$ns"
owned=1
sudo -n ip -n "$ns" link set lo up
test "$(sudo -n ip -n "$ns" -o link show | wc -l)" = 1
test -z "$(sudo -n ip -n "$ns" route show default)"
test -z "$(sudo -n ip -n "$ns" -6 route show default)"
# Dedicated UID inside this namespace only. Existing flows allowed, new
# connections only to fixed Core port; all other IP output denied.
sudo -n ip netns exec "$ns" iptables -A OUTPUT -m owner --uid-owner 65534 -m conntrack --ctstate ESTABLISHED -j ACCEPT
sudo -n ip netns exec "$ns" iptables -A OUTPUT -m owner --uid-owner 65534 -p tcp -d 127.0.0.1 --dport 28443 -m conntrack --ctstate NEW -j ACCEPT
sudo -n ip netns exec "$ns" iptables -A OUTPUT -m owner --uid-owner 65534 -j REJECT
sudo -n ip netns exec "$ns" ip6tables -A OUTPUT -m owner --uid-owner 65534 -j REJECT
echo 'H39C_NETWORK=PASS; NAMESPACE_LOOPBACK_ONLY; RELAY_UID_FIXED_UPSTREAM'
# For the future pin-gated joint QA, reuse this setup and replace ONLY the
# exact test entry point in QA's temporary workflow/script.
sudo -n ip netns exec "$ns" runuser -u "$(id -un)" -- env PATH="$PATH" \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux \
  GITHUB_RUN_ID="$GITHUB_RUN_ID" GITHUB_RUN_ATTEMPT="$GITHUB_RUN_ATTEMPT" \
  H39C_NS="$ns" H39C_STAGE="$stage" \
  "$py" -I -B -c 'import runpy,sys; from pathlib import Path; p=Path(sys.argv[1]).resolve(); sys.path.insert(0,str(p.parent)); runpy.run_path(str(p),run_name="__main__")' "$root/focal.py"
cleanup
trap - EXIT
echo 'H39C_NAMESPACE_TEARDOWN=PASS'
