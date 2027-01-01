#!/usr/bin/env bash
# Tests the network limits for AI agents (configs/linux) against real traffic.
#
# The "Internet" is a network namespace with a few servers that write down every visit.
# The agent's account, the proxy and the model server then try to reach it. Every
# destination must answer before the limits are in place; otherwise a refusal
# afterwards would prove nothing.
#
# This adds accounts, interfaces, firewall rules and services, and replaces Squid's
# configuration, so it starts only as root in CI, on a machine that is thrown away
# (.github/workflows/egress.yml).
#
# Usage: run.sh SAIT    (the built `sait` program)
set -euo pipefail

if [[ ${CI:-} != true || $EUID -ne 0 || $(uname -s) != Linux ]]; then
    echo "run.sh changes accounts, firewall and services: only as root, on a CI machine" >&2
    exit 2
fi

repo=$(cd "$(dirname "$0")/../.." && pwd)
lab=/opt/egress-test
record=$lab/record
passed=0
failed=0

say() { printf '\n== %s\n' "$*"; }

# check NAME EXPECTED ACTUAL: EXPECTED is a pattern, such as "refused: *".
check() {
    # shellcheck disable=SC2053 # a pattern on purpose
    if [[ $3 == $2 ]]; then
        passed=$((passed + 1))
        printf 'ok    %-58s %s\n' "$1" "$3"
    else
        failed=$((failed + 1))
        printf 'FAIL  %s\n      expected: %s\n      got:      %s\n' "$1" "$2" "$3"
    fi
}

# wait_for SECONDS COMMAND...: for things that take a moment.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    until "$@"; do
        ((SECONDS < end)) || return 1
        sleep 0.2
    done
}

# as ACCOUNT COMMAND...: run a program under another account, with a clean environment.
as() {
    local account=$1
    shift
    runuser -u "$account" -- env -i PATH=/usr/bin:/bin \
        HOME="$(getent passwd "$account" | cut -d: -f6)" "$@"
}

# net ACCOUNT COMMAND...: one probe of net.py.
net() {
    local account=$1
    shift
    as "$account" python3 -I "$lab/net.py" "$@"
}

# from_outside COMMAND...: one probe from the outside world.
from_outside() { ip netns exec outside python3 -I "$lab/net.py" "$@"; }

# visits TEXT: how many lines of the outside world's record contain TEXT.
visits() { grep -cF -- "$1" "$record" || true; }

# visitors: how many lines it has, apart from the names that are looked up on purpose.
# Nobody answers those, so the programs that ask repeat them for a while.
visitors() { grep -cv expected "$record" || true; }

# through URL: what the agent gets from the proxy: the proxy's own answer to CONNECT,
# then the answer to the request. TLS must check out against the far side's certificate,
# so an answer of 200 also shows that the proxy did not decrypt anything.
through() {
    as ai-agent curl --silent --max-time 10 --proxy http://127.0.0.1:3128 \
        --cacert "$lab/cert.pem" --output /dev/null \
        --write-out '%{http_connect} %{http_code}' "$1" || true
}

# model PATH: ask the stand-in for Ollama, as the agent would.
model() { as ai-agent curl --silent --max-time 15 "http://127.0.0.1:11434/$1" || echo "no reply"; }

# verdict [ACCOUNT]: what `sait check` says about it, run by an ordinary account or by root.
verdict() {
    { as "${1:-nobody}" "$lab/sait" check --json || true; } | python3 -I -c '
import json, sys
for f in json.load(sys.stdin)["findings"]:
    if f["id"] == "SAIT-OVL-03":
        print(f["status"], "|", " | ".join([f["summary"], *f["details"]]))'
}

rules() { nft list table inet secure_ai_egress 2>/dev/null | grep -c . || true; }
loaded() { nft list table inet secure_ai_egress >/dev/null 2>&1; }

say "The outside world"
install -d -m 0755 "$lab"
install -m 0644 "$repo/tests/egress/net.py" "$lab/net.py"
install -m 0755 "$1" "$lab/sait"
touch "$record"
# One self-signed certificate for every name and address that the test uses.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=egress test" -keyout "$lab/key.pem" -out "$lab/cert.pem" \
    -addext "subjectAltName=DNS:allowed.test,DNS:allowed6.test,DNS:refused.test,DNS:inside.test,DNS:inside6.test,DNS:metadata.test,DNS:example.com,DNS:example.org,IP:192.0.2.10,IP:2001:db8::10" \
    2>/dev/null
chmod 0644 "$lab/cert.pem"

ip netns add outside
ip link add egress0 type veth peer name out0 netns outside
sysctl -qw net.ipv6.conf.egress0.disable_ipv6=0
ip address add 192.0.2.1/24 dev egress0
ip address add 2001:db8::1/64 dev egress0 nodad
ip link set egress0 up
for address in 192.0.2.10/24 192.0.2.20/24 192.0.2.53/24 10.11.12.13/32 169.254.10.10/32; do
    ip -n outside address add "$address" dev out0
done
for address in 2001:db8::10/64 2001:db8::20/64 fd00::13/128; do
    ip -n outside address add "$address" dev out0 nodad
done
ip -n outside link set lo up
ip -n outside link set out0 up
# Two private addresses and a link-local one, as cloud metadata services have.
ip route add 10.11.12.13/32 dev egress0
ip route add 169.254.10.10/32 dev egress0
ip route add fd00::13/128 dev egress0
cat >>/etc/hosts <<'HOSTS'
192.0.2.10 allowed.test example.com
2001:db8::10 allowed6.test
192.0.2.20 refused.test example.org
10.11.12.13 inside.test
fd00::13 inside6.test
169.254.10.10 metadata.test
HOSTS

background=()
trap 'kill "${background[@]}" 2>/dev/null || true' EXIT
ip netns exec outside python3 -I "$lab/net.py" outside "$record" "$lab/cert.pem" "$lab/key.pem" \
    192.0.2.53 >"$lab/outside.log" 2>&1 &
background+=($!)
# Another program on this machine, which the agent has no business with.
as nobody python3 -I "$lab/net.py" serve 18080 >"$lab/serve.log" 2>&1 &
background+=($!)
answers() { [[ $(net nobody tcp "$1" "$2") == open ]]; }
wait_for 20 answers 192.0.2.20 443
wait_for 20 answers 127.0.0.1 18080
# Let every account send a ping without privileges, as most distributions do.
sysctl -qw net.ipv4.ping_group_range="0 2147483647"
check "sait: nothing to judge yet" "INFO | *" "$(verdict)"

say "An account that does not exist: loading fails, and sait says so"
# A machine with a firewall of its own. It lets everything pass, and like most it asks
# the kernel to keep track of connections.
systemctl start nftables
nft -f - <<'RULES'
table inet other_firewall {
	chain output {
		type filter hook output priority filter - 1; policy accept;
		ct state established,related accept
		accept
	}
}
RULES
install -D -m 0644 "$repo/configs/linux/nftables/secure-ai-egress.nft" \
    /etc/nftables.d/secure-ai-egress.nft
install -m 0644 "$repo/configs/linux/systemd/secure-ai-egress.service" /etc/systemd/system/
systemctl daemon-reload
systemctl start secure-ai-egress 2>/dev/null || true
check "the unit has failed" "failed" "$(systemctl is-failed secure-ai-egress || true)"
check "sait: the limits are not in force" "FAIL | *" "$(verdict)"

say "Before the limits, everything answers the agent"
useradd --system --create-home --shell /bin/bash ai-agent
check "the account has no subordinate user ids" "0" "$(grep -c '^ai-agent:' /etc/subuid || true)"
# The agent's own web server, for the visitors below.
as ai-agent python3 -I "$lab/net.py" serve 3000 >"$lab/agent.log" 2>&1 &
background+=($!)
wait_for 20 answers 127.0.0.1 3000
targets=(192.0.2.10 192.0.2.20 10.11.12.13 169.254.10.10 2001:db8::10 2001:db8::20 fd00::13)
for address in "${targets[@]}"; do
    check "$address port 443" "open" "$(net ai-agent tcp "$address" 443)"
done
check "192.0.2.20 port 80" "open" "$(net ai-agent tcp 192.0.2.20 80)"
check "192.0.2.10 port 8443" "open" "$(net ai-agent tcp 192.0.2.10 8443)"
check "a ping" "answered" "$(net ai-agent ping 192.0.2.20)"
check "a DNS question to the outside" "sent" "$(net ai-agent udp 192.0.2.53 53 before.direct.test)"
wait_for 5 grep -qF "udp 53 before.direct.test" "$record"
check "  which arrives" "1" "$(visits 'udp 53 before.direct.test')"
check "a DNS question to the local resolver" "sent" "$(net ai-agent udp 127.0.0.53 53 before.local.test)"
check "another program on this machine" "open" "$(net ai-agent tcp 127.0.0.1 18080)"
check "  and by the machine's outside address" "open" "$(net ai-agent tcp 192.0.2.1 18080)"
check "the agent's server, from the outside" "open" "$(from_outside tcp 192.0.2.1 3000)"
net ai-agent hold 192.0.2.20 7 "$lab/go" >"$lab/hold" 2>&1 &
background+=($!)
wait_for 10 grep -q . "$lab/hold"
check "a connection that stays open" "open" "$(tail -n 1 "$lab/hold")"

say "The rule and the proxy, installed as the guide says"
systemctl enable --now secure-ai-egress
check "the unit is active" "active" "$(systemctl is-active secure-ai-egress || true)"
check "sait: the limits are in force" "PASS | *" "$(verdict)"
check "  as root, it looks at the rule" "PASS | *its rule is loaded*" "$(verdict root)"
install -m 0644 "$repo/configs/linux/squid/secure-ai-egress.conf" /etc/squid/squid.conf
install -m 0644 "$repo/configs/linux/squid/secure-ai-allowed-hosts.txt" /etc/squid/
check "Squid has nothing to say about the files" "" \
    "$(squid -k parse 2>&1 | grep -E 'WARNING|ERROR|FATAL' || true)"
systemctl restart squid
wait_for 30 answers 127.0.0.1 3128
check "the placeholder on the list" "200 200" "$(through https://example.com/)"
check "its neighbour, which is not" "403 *" "$(through https://example.org/)"
check "the proxy, from the outside" "refused: ECONNREFUSED*" "$(from_outside tcp 192.0.2.1 3128)"

# From here on the list holds the test's names, and Squid asks the outside world's DNS,
# which writes down every question.
echo "dns_nameservers 192.0.2.53" >>/etc/squid/squid.conf
printf '%s\n' {allowed,allowed6,inside,inside6,metadata,expected.allowed}.test \
    >>/etc/squid/secure-ai-allowed-hosts.txt
systemctl reload squid
listed() { [[ $(through https://allowed.test/) == "200 200" ]]; }
wait_for 20 listed || true

say "Through the proxy"
check "a name on the list" "200 200" "$(through https://allowed.test/)"
check "a name on the list, over IPv6" "200 200" "$(through https://allowed6.test/)"
before=$(visitors)
check "a name that is not" "403 *" "$(through https://refused.test/)"
check "an address whose name is on the list" "403 *" "$(through https://192.0.2.10/)"
check "  an IPv6 address" "403 *" "$(through 'https://[2001:db8::10]/')"
check "a name on the list that points inside" "403 *" "$(through https://inside.test/)"
check "  the same over IPv6" "403 *" "$(through https://inside6.test/)"
check "  or at a metadata address" "403 *" "$(through https://metadata.test/)"
check "another port" "403 *" "$(through https://allowed.test:8443/)"
check "plain HTTP" "000 403" "$(through http://allowed.test/)"
check "  also on the allowed port" "000 403" "$(through http://allowed.test:443/)"
check "a name that carries data" "403 *" "$(through https://c2VjcmV0.refused.test/)"
sleep 1
check "  and none of these left the machine" "$before" "$(visitors)"
as ai-agent curl --silent --max-time 3 --proxy http://127.0.0.1:3128 \
    https://expected.allowed.test/ || true
check "a name on the list is looked up" "[1-9]*" "$(visits 'udp 53 expected.allowed.test')"
denied() { grep -q 'TCP_DENIED/403 .* CONNECT refused.test:443 ' /var/log/squid/access.log; }
wait_for 5 denied && written=yes || written=no
check "the refusal is in Squid's log" "yes" "$written"

say "Past the proxy"
before=$(visitors)
for address in "${targets[@]}"; do
    check "$address port 443" "refused: *" "$(net ai-agent tcp "$address" 443)"
done
check "192.0.2.20 port 80" "refused: *" "$(net ai-agent tcp 192.0.2.20 80)"
check "a ping" "refused: *" "$(net ai-agent ping 192.0.2.20)"
check "a DNS question to the outside" "refused: EPERM*" \
    "$(net ai-agent udp 192.0.2.53 53 after.direct.test)"
touch "$lab/go"
held() { [[ $(wc -l <"$lab/hold") -ge 2 ]]; }
wait_for 10 held || true
check "the connection from before" "cut" "$(tail -n 1 "$lab/hold")"
check "  and none of these left the machine" "$before" "$(visitors)"
check "a DNS question to the local resolver" "refused: EPERM*" \
    "$(net ai-agent udp 127.0.0.53 53 after.local.test)"
check "another program on this machine" "refused: *" "$(net ai-agent tcp 127.0.0.1 18080)"
check "  and by the machine's outside address" "refused: *" "$(net ai-agent tcp 192.0.2.1 18080)"
check "the model's port on ::1 is let through" "refused: ECONNREFUSED*" \
    "$(net ai-agent tcp ::1 11434)"
logged=$(journalctl --dmesg --since "-10min" --grep 'sait-egress refused: ' --output cat |
    tail -n 1 || true)
check "the refusals are in the kernel's log" "*UID=$(id -u ai-agent) *" "$logged "
# What still gets out (configs/agents/egress.md): systemd-resolved asks for names under its
# own account. Should this check ever fail, the gap has closed: update the guide.
resolvectl dns egress0 192.0.2.53
resolvectl domain egress0 '~resolved.test'
as ai-agent timeout 5 resolvectl query expected.resolved.test >/dev/null 2>&1 || true
check "the known gap: a name, by way of systemd-resolved" "[1-9]*" \
    "$(visits 'udp 53 expected.resolved.test')"

say "Everyone else"
check "another account" "open" "$(net nobody tcp 192.0.2.20 443)"
check "a visitor on this machine to the agent's server" "open" "$(net nobody tcp 127.0.0.1 3000)"
check "a visitor from the outside" "no answer" "$(from_outside tcp 192.0.2.1 3000)"
check "the agent cannot remove the rule" "*Operation not permitted*" \
    "$(as ai-agent /usr/sbin/nft delete table inet secure_ai_egress 2>&1)"

say "Reloads and restarts"
size=$(rules)
systemctl reload secure-ai-egress
systemctl reload secure-ai-egress
check "loading again adds nothing" "$size" "$(rules)"
systemctl restart nftables
wait_for 10 loaded || true
check "after a restart of nftables.service" "refused: *" "$(net ai-agent tcp 192.0.2.20 443)"
systemctl reload nftables
wait_for 10 loaded || true
check "after a reload of nftables.service" "refused: *" "$(net ai-agent tcp 192.0.2.20 443)"
nft flush ruleset
check "someone empties the rule set by hand" "open" "$(net ai-agent tcp 192.0.2.20 443)"
check "  sait notices, as root" "FAIL | *its rule is gone*" "$(verdict root)"
systemctl reload-or-restart secure-ai-egress
check "  and its advice helps" "refused: *" "$(net ai-agent tcp 192.0.2.20 443)"
nft flush ruleset
systemctl stop secure-ai-egress
check "  stopping the unit then is no failure" "inactive" \
    "$(systemctl is-active secure-ai-egress || true)"
systemctl start secure-ai-egress

say "The model server"
# What Ollama's installer sets up, with a stand-in for the program.
useradd -r -s /bin/false -U -m -d /usr/share/ollama ollama
cat >/etc/systemd/system/ollama.service <<'UNIT'
[Unit]
Description=Stand-in for Ollama (tests/egress)

[Service]
ExecStart=/usr/bin/python3 -I /opt/egress-test/net.py model
User=ollama
Group=ollama
Restart=always
RestartSec=3
UNIT
install -D -m 0644 "$repo/configs/linux/systemd/ollama.service.d/50-secure-ai.conf" \
    /etc/systemd/system/ollama.service.d/50-secure-ai.conf
systemctl daemon-reload
systemctl start ollama
wait_for 20 answers 127.0.0.1 11434
check "the agent reaches the model" "Ollama is running" "$(model '')"
check "without the drop-in it connects out" "open" "$(model tcp/192.0.2.20/443)"
check "sait: the model server is not limited" "INFO | *" "$(verdict)"
install -m 0644 "$repo/configs/linux/systemd/ollama.service.d/60-no-egress.conf" \
    /etc/systemd/system/ollama.service.d/
systemctl daemon-reload
systemctl restart ollama
wait_for 20 answers 127.0.0.1 11434
systemctl show ollama.service -p IPAddressDeny -p IPAddressAllow
before=$(visitors)
check "the agent still reaches the model" "Ollama is running" "$(model '')"
check "with it: IPv4" "no answer" "$(model tcp/192.0.2.20/443)"
check "with it: IPv6" "no answer" "$(model tcp/2001:db8::20/443)"
check "with it: a DNS question to the outside" "refused: EPERM*" \
    "$(model udp/192.0.2.53/53/model.direct.test)"
check "with it: a DNS question to the local resolver" "refused: EPERM*" \
    "$(model udp/127.0.0.53/53/model.local.test)"
check "  and none of these left the machine" "$before" "$(visitors)"
check "Ollama's cloud switch" "1" "$(model cloud)"
check "sait: agents and the model server are limited" "PASS | *" "$(verdict)"

say "Rolling back"
systemctl disable --now secure-ai-egress
check "the agent connects out again" "open" "$(net ai-agent tcp 192.0.2.20 443)"
check "sait: installed but not in force" "WARN | *" "$(verdict)"

printf '\n%d checks passed, %d failed\n' "$passed" "$failed"
((failed == 0))
