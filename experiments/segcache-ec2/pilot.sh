#!/bin/bash
# Client-side driver for segcache-ec2-pilot.toml: runs every closed-loop cell
# RUNS times, interleaved (run r visits the cells in an order rotated by r), and
# appends one JSON line per run to results.jsonl.
#
# Each run: restart bench-server on the server host through control.py with the
# cell's workers and value size, sample its CPU for IDLE seconds with no
# connections, start PROCS bench-client processes (CONNS connections each,
# pinned to disjoint CPU sets), read the server's CPU time at the end of the
# warmup and at the end of the window, and collect the clients' JSON reports.
#
# Usage: pilot.sh <server_control_addr> <control_port> <bench_port>
# Environment: RUNS, CELLS ("workers:size ..."), PROCS, CONNS, THREADS,
#   WARMUP, DURATION, IDLE.
set -uo pipefail
SERVER=$1 CTL=$2 PORT=$3
RUNS=${RUNS:-8}
CELLS=${CELLS:-"4:256 4:1024 4:4096 8:256 8:1024 8:4096 16:256 16:1024 16:4096"}
PROCS=${PROCS:-8} CONNS=${CONNS:-16} THREADS=${THREADS:-4}
WARMUP=${WARMUP:-5} DURATION=${DURATION:-30} IDLE=${IDLE:-5}

ctl() { python3 -c '
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=120)
s.sendall((" ".join(sys.argv[3:]) + "\n").encode())
print(s.makefile().readline().strip())' "$SERVER" "$CTL" "$@"; }

# Control traffic uses the address SystemsLab gives; benchmark traffic uses the
# server's VPC address, which control.py reads from instance metadata.
BENCH_ADDR=$(ctl addr)
case $BENCH_ADDR in err*|"") echo "addr failed: $BENCH_ADDR"; exit 1 ;; esac
echo "control at $SERVER, benchmark traffic to $BENCH_ADDR:$PORT"

read -r -a cells <<< "$CELLS"
n=${#cells[@]}
ncpu=$(nproc)
per=$((ncpu / PROCS))
: > results.jsonl
for ((r = 0; r < RUNS; r++)); do
  for ((i = 0; i < n; i++)); do
    cell=${cells[$(((i + r) % n))]}
    workers=${cell%%:*} size=${cell##*:}
    tag="run=$r workers=$workers size=$size"
    start=$(ctl start "$workers" "$size")
    case $start in ok*) ;; *) echo "$tag: start failed: $start"; exit 1 ;; esac
    i0=$(ctl cpu); sleep "$IDLE"; i1=$(ctl cpu)
    dir=out/r$r-w$workers-s$size
    mkdir -p "$dir"
    pids=()
    for ((p = 0; p < PROCS; p++)); do
      taskset -c $((p * per))-$((p * per + per - 1)) bench-client --runtime ringline \
        --addr "$BENCH_ADDR:$PORT" --clients "$CONNS" --threads "$THREADS" \
        --msg-size "$size" --warmup "$WARMUP" --duration "$DURATION" \
        > "$dir/client-$p.json" 2> "$dir/client-$p.err" &
      pids+=($!)
    done
    sleep "$WARMUP"; c0=$(ctl cpu)
    sleep "$DURATION"; c1=$(ctl cpu)
    rc=0
    for pid in "${pids[@]}"; do wait "$pid" || rc=$?; done
    python3 - "$dir" "$r" "$workers" "$size" "$i0" "$i1" "$c0" "$c1" "$rc" "$start" "$PROCS" <<'EOF' >> results.jsonl
import glob, json, sys
d, r, w, s = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
i0, i1, c0, c1 = (list(map(float, a.split())) for a in sys.argv[5:9])
reports = []
for f in sorted(glob.glob(f"{d}/client-*.json")):
    try:
        reports.append(json.load(open(f)))
    except ValueError:
        pass
print(json.dumps({
    "run": r, "workers": w, "size": s, "procs": int(sys.argv[11]),
    "client_rc": int(sys.argv[9]),
    "start_reply": sys.argv[10],
    "idle_cpu_s": i1[0] - i0[0], "idle_wall_s": i1[1] - i0[1],
    "cpu_s": c1[0] - c0[0], "wall_s": c1[1] - c0[1],
    "clients": reports,
}))
EOF
    echo "$tag rc=$rc $(tail -1 results.jsonl | python3 -c 'import json,sys; d=json.load(sys.stdin); print(round(sum(c["ops_per_sec"] for c in d["clients"])), "ops/s", round(d["cpu_s"],2), "cpu-s")')"
  done
done
final=$(ctl stop)
echo "final: $final"
echo "{\"final_stop\": \"$final\"}" >> results.jsonl
