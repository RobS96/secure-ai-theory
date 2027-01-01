#!/usr/bin/env bash
# offline.sh COMMAND [ARGUMENT ...]: run COMMAND without a network.
#
# Once `cargo fetch` has run, nothing that compiles or tests this project
# needs one. So a build script, a macro or a test that tries to fetch
# something or to send something away, ours or a dependency's, fails here
# instead of succeeding unnoticed. On GitHub's runners:
#
#   Linux    the command gets a network of its own with a loopback interface
#            and nothing else. It also loses what would reach the network for
#            it: sudo, and everything under /run, where Docker and the user's
#            own systemd take orders.
#   macOS    sandbox-exec refuses everything but loopback, name lookups
#            included, and sudo.
#   Windows  has nothing comparable for a command line program, so the
#            command runs as it is.
#
# This stops code that simply connects. It is no jail: code written to break
# out of a GitHub runner can.
set -euo pipefail

case "${RUNNER_OS:?set by GitHub}" in
  Linux)
    inside=(sudo --preserve-env unshare --net --mount
      sh -c 'ip link set lo up && mount -t tmpfs none /run && exec "$@"' sh
      setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups --no-new-privs
      env "PATH=$PATH" "HOME=$HOME" "USER=$USER" "LOGNAME=$USER")
    ;;
  macOS)
    inside=(sandbox-exec -p '(version 1) (allow default) (deny network*)
      (allow network-bind network-inbound (local ip "localhost:*"))
      (allow network-outbound (remote ip "localhost:*"))')
    ;;
  *)
    echo "::notice::no network isolation on $RUNNER_OS: $*"
    exec "$@"
    ;;
esac

# The same request has to work out here and fail in there, by name and by
# address (a failed lookup alone would leave every address reachable).
probe=(curl --ipv4 --silent --max-time 15 --output /dev/null https://github.com)
address=$("${probe[@]}" --write-out '%{remote_ip}') \
  || { echo "::error::github.com does not answer out here either, so this cannot be checked"; exit 1; }
if "${inside[@]}" "${probe[@]}" ||
  "${inside[@]}" "${probe[@]}" --resolve "github.com:443:$address"; then
  echo "::error::github.com answers, so the network is not off"; exit 1
fi

echo "Without a network: $*"
exec "${inside[@]}" "$@"
