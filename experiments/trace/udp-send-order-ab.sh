#!/usr/bin/env bash
# RINGLINE-48: interleaved A/B of io_uring UDP send order, as-is against the
# ordered-send prototype (RINGLINE_UDP_ORDERED=1, 2 or 3, at d9efe2e9) and
# one send slot. Run from the ringline checkout by
# experiments/udp-send-order-ab.toml. Needs root via sudo.
#
# The traced runs recorded in the journal (experiments
# 01a25274-7659-71d5-1251-f2471c16cf32 and
# 01a25274-76cb-713c-20ff-23f37f56f669) used a bpftrace script with a
# kprobe on an internal kernel function; it is not kept in the tree, and
# this script no longer runs a trace.
#
# Env: ROUNDS, COUNT, RATE, OUT (results file), BIN (test binary),
# VARIANTS (see one below).
set -u -o pipefail
: "${ROUNDS:=6}" "${COUNT:=200000}" "${RATE:=2gbit}"
: "${OUT:=/home/anvil/order.out}"
: "${BIN:?test binary}"

# one LABEL VARIANT PREFIX: one run; VARIANT is asis, asis2, ordered
# (queue), linked (queue and link chains), adaptive (links after an
# -EAGAIN), slots1 (as-is with one send slot) or std. VARIANTS replaces the
# whole list of variants a round runs (default
# "asis ordered asis2 linked adaptive"); it does not add to it. The tbf
# cases run std after that list.
one() {
	local label=$1 variant=$2 prefix=$3 envs="UDP_SEND_ORDER_COUNT=$COUNT"
	case $variant in
	ordered) envs="$envs RINGLINE_UDP_ORDERED=1" ;;
	linked) envs="$envs RINGLINE_UDP_ORDERED=2" ;;
	adaptive) envs="$envs RINGLINE_UDP_ORDERED=3" ;;
	slots1) envs="$envs UDP_SEND_ORDER_SLOTS=1" ;;
	std) envs="$envs UDP_SEND_ORDER_STD=1" ;;
	esac
	env $envs $prefix "$BIN" --ignored --nocapture udp_send_order_with_a_full_send_buffer 2>&1 |
		grep -E "udp-send-order:|panicked|FAILED" | sed "s/^/$label variant=$variant /" | tee -a "$OUT"
}

# round LABEL PREFIX WITH_STD I
round() {
	local label=$1 prefix=$2 with_std=$3 i=$4
	local v
	for v in ${VARIANTS:-asis ordered asis2 linked adaptive}; do
		one "$label run=$i" "$v" "$prefix"
	done
	if [ "$with_std" = 1 ]; then one "$label run=$i" std "$prefix"; fi
}

: >"$OUT"
sudo tc qdisc del dev lo root 2>/dev/null
sudo tc qdisc show dev lo
for i in $(seq "$ROUNDS"); do
	round noq "" 0 "$i"
	round pin-noq "taskset -c 0" 0 "$i"
done
sudo tc qdisc add dev lo root tbf rate "$RATE" burst 64kb limit 8mb || { echo "TC FAILED"; exit 1; }
sudo tc qdisc show dev lo
for i in $(seq "$ROUNDS"); do
	round tbf "" 1 "$i"
	round pin "taskset -c 0" 1 "$i"
done
sudo tc -s qdisc show dev lo
sudo tc qdisc del dev lo root

# Totals per case and variant. rate = received datagrams per second of the
# receiver's span (first receive call to last datagram).
awk '{
	key = $1 " " $3
	for (i = 1; i <= NF; i++) {
		split($i, kv, "=")
		if (kv[1] == "received") rec[key] += kv[2]
		if (kv[1] == "inversions") inv[key] += kv[2]
		if (kv[1] == "max_displacement" && kv[2] > md[key]) md[key] = kv[2]
		if (kv[1] == "last_arrival_us") { span[key] += kv[2]; r = kv[2] }
		if (kv[1] == "send_us") snd[key] += kv[2]
		if (kv[1] == "received") got = kv[2]
	}
	n[key]++
}
END {
	for (k in n) printf "RESULT case=%s runs=%d received=%d inversions=%d max_displacement=%d mean_span_ms=%.1f mean_send_ms=%.1f\n", k, n[k], rec[k], inv[k], md[k], span[k] / n[k] / 1000, snd[k] / n[k] / 1000
}' "$OUT" | sort
