#!/usr/bin/env bash
set -euo pipefail

POLICY_FILE="/etc/llm-hub-red-firewall.env"
# shellcheck source=/dev/null
source "$POLICY_FILE"

PUB_IF="$(ip -o -4 route show to default | awk '{print $5; exit}')"
[[ -n "$PUB_IF" ]] || {
	printf 'Unable to determine default IPv4 interface\n' >&2
	exit 1
}

if command -v tc >/dev/null 2>&1; then
	tc qdisc replace dev "$PUB_IF" root fq >/dev/null 2>&1 || true
fi
if command -v ethtool >/dev/null 2>&1; then
	ethtool -K "$PUB_IF" tx-udp-segmentation off >/dev/null 2>&1 || true
fi

UFW_STAMP="/opt/llm-hub-red/state/firewall-policy.sha256"
POLICY_HASH="$(sha256sum "$POLICY_FILE" "$0" | sha256sum | awk '{print $1}')"
UFW_CURRENT_HASH=""
[[ -r "$UFW_STAMP" ]] && UFW_CURRENT_HASH="$(cat "$UFW_STAMP")"

if [[ "$POLICY_HASH" != "$UFW_CURRENT_HASH" ]] || ! ufw status | grep -q '^Status: active'; then
	ufw --force reset >/dev/null
	ufw default deny incoming >/dev/null
	ufw default allow outgoing >/dev/null
	ufw allow 22/tcp comment 'SSH' >/dev/null
	ufw allow in on wg0 comment 'WireGuard mesh' >/dev/null
	ufw allow "${WG_PORT}/udp" comment 'WireGuard UDP' >/dev/null
	ufw allow 80/tcp comment 'ACME HTTP-01' >/dev/null

	if [[ -n "$VLESS_PORT" ]]; then
		ufw allow "${VLESS_PORT}/tcp" comment 'VLESS Reality' >/dev/null
	fi
	if [[ -n "$HY2_PORT" ]]; then
		ufw allow "${HY2_PORT}/udp" comment 'Hysteria2 QUIC' >/dev/null
		if [[ -n "$HY2_HOP_RANGE" ]]; then
			ufw allow "${HY2_HOP_RANGE}/udp" comment 'Hysteria2 hop' >/dev/null
		fi
	fi

	if [[ -n "$DIRECT_PORTS" ]]; then
		IFS=',' read -r -a dports <<<"$DIRECT_PORTS"
		for p in "${dports[@]}"; do
			[[ -n "$p" ]] || continue
			ufw allow "$p" comment 'Direct service' >/dev/null
		done
	fi

	if [[ "$IS_LEADER" == "true" ]]; then
		IFS=',' read -r -a cidrs4 <<<"$CF_IPV4_CIDRS"
		for c in "${cidrs4[@]}"; do
			[[ -n "$c" ]] || continue
			ufw allow from "$c" to any port 443 proto tcp comment 'Leader CF edge' >/dev/null
		done
		IFS=',' read -r -a cidrs6 <<<"$CF_IPV6_CIDRS"
		for c in "${cidrs6[@]}"; do
			[[ -n "$c" ]] || continue
			ufw allow from "$c" to any port 443 proto tcp comment 'Leader CF edge v6' >/dev/null
		done
	fi

	ufw --force enable >/dev/null
	mkdir -p "$(dirname "$UFW_STAMP")"
	printf '%s\n' "$POLICY_HASH" >"$UFW_STAMP"
fi

# Hysteria2 UDP port hopping -> single :443 UDP socket
while iptables -t nat -S PREROUTING | grep -q 'llm-hub-red-hy2-hop'; do
	rule="$(iptables -t nat -S PREROUTING | grep 'llm-hub-red-hy2-hop' | head -n1 | sed 's/^-A /-D /')"
	# shellcheck disable=SC2086
	iptables -t nat $rule || break
done
if [[ -n "$HY2_PORT" && -n "$HY2_HOP_RANGE" ]]; then
	iptables -t nat -I PREROUTING 1 -i "$PUB_IF" -p udp --dport "$HY2_HOP_RANGE" \
		-m comment --comment llm-hub-red-hy2-hop -j REDIRECT --to-ports "$HY2_PORT"
fi

enforce_docker_user() {
	local ipt="$1" pub_if="$2" chain="$3" leader_cidrs="$4"
	command -v "$ipt" >/dev/null 2>&1 || return 0
	"$ipt" -n -L DOCKER-USER >/dev/null 2>&1 || return 0

	while "$ipt" -C DOCKER-USER -j "$chain" 2>/dev/null; do
		"$ipt" -D DOCKER-USER -j "$chain"
	done
	"$ipt" -N "$chain" 2>/dev/null || true
	"$ipt" -F "$chain"
	"$ipt" -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
	"$ipt" -A "$chain" -i wg0 -j RETURN
	"$ipt" -A "$chain" -i "$pub_if" -p tcp --dport 80 -j RETURN

	if [[ "$IS_LEADER" == "true" ]]; then
		local -a cidrs=()
		IFS=',' read -r -a cidrs <<<"$leader_cidrs"
		for c in "${cidrs[@]}"; do
			[[ -n "$c" ]] || continue
			"$ipt" -A "$chain" -i "$pub_if" -s "$c" -p tcp --dport 443 -j RETURN
		done
	fi

	if [[ -n "$DIRECT_PORTS" ]]; then
		local -a dports=()
		IFS=',' read -r -a dports <<<"$DIRECT_PORTS"
		for p in "${dports[@]}"; do
			[[ -n "$p" ]] || continue
			"$ipt" -A "$chain" -i "$pub_if" -p "${p#*/}" --dport "${p%/*}" -j RETURN
		done
	fi

	"$ipt" -A "$chain" -i "$pub_if" -p tcp -j DROP
	"$ipt" -A "$chain" -i "$pub_if" -p udp -j DROP
	"$ipt" -I DOCKER-USER 1 -j "$chain"
}

# DOCKER-USER enforcement (Docker DNAT bypasses UFW INPUT)
enforce_docker_user iptables "$PUB_IF" "LLM_HUB_RED_EDGE" "$CF_IPV4_CIDRS"
PUB_IF6="$(ip -o -6 route show to default 2>/dev/null | awk '{print $5; exit}')"
[[ -n "$PUB_IF6" ]] || PUB_IF6="$PUB_IF"
enforce_docker_user ip6tables "$PUB_IF6" "LLM_HUB_RED_EDGE6" "$CF_IPV6_CIDRS"
