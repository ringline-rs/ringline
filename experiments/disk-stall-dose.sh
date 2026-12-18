#!/bin/bash
# Disk-test stalls in rack guests: does dirty page-cache data in the guest
# make ringline's O_DIRECT/O_DSYNC/fsync tests take tens of seconds, on both
# io_uring drivers, and does a program with no ringline code stall with them?
#
# Runs inside an anvil-vm guest. Arguments: <repo> <ref> <rounds> <doses>, doses comma-separated:
# N = N GiB written and left dirty; dN = N GiB written, synced, then deleted unsynced
#
# Per cell (round x dose x driver): sync, write <dose> GiB of incompressible
# data through the page cache without syncing, then at once start the disk
# tests of that driver and two controls (dd O_DIRECT+O_DSYNC, fio io_uring
# direct+fsync) together, and sample guest state every second until all exit.
# Any process still running at 10 s gets its kernel stacks and wchan recorded.
#
# Output lines a reader greps:
#   CELL round=R dose=D driver=X <name>=<seconds>:<rc> ...
#   SAMPLE ...  (per-second guest state while a cell runs)
#   STACK ...   (stacks of a process past 10 s)
set -uo pipefail
REPO=$1; REF=$2; ROUNDS=$3; DOSES=$(echo "$4" | tr , ' ')
H=/home/anvil
cd $H
uname -r; nproc; free -g; findmnt -no SOURCE,FSTYPE,OPTIONS /; lsblk -o NAME,SIZE,ROTA,SCHED,MOUNTPOINT
cat /sys/block/vda/queue/scheduler 2>/dev/null
for k in dirty_ratio dirty_background_ratio dirty_bytes dirty_background_bytes dirty_expire_centisecs dirty_writeback_centisecs; do echo "vm.$k=$(cat /proc/sys/vm/$k)"; done
sudo prlimit --pid $$ --memlock=unlimited:unlimited --nofile=65536:65536
command -v fio >/dev/null || { sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio 2>&1 | tail -3; }
fio --version || echo "NO FIO"
# A control with no ringline code and no dependency: O_DIRECT 4 KiB writes, each followed by fsync.
cat > $H/ctl_py.py <<'PYEOF'
import os, mmap, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_DIRECT, 0o644)
buf = mmap.mmap(-1, 4096)
for i in range(16):
    os.pwrite(fd, buf, i * 4096)
    os.fsync(fd)
os.close(fd)
print("ctl_py ok")
PYEOF

git clone -q "$REPO" src && git -C src checkout -q "$REF" && git -C src log --oneline -1
cd src
WORK=$H/work; mkdir -p $WORK

build() { # driver -> prints executables
  local drv=$1 rf=""
  [ "$drv" = portable ] && rf="--cfg ringline_uring_backend"
  RUSTFLAGS="$rf" CARGO_TARGET_DIR=$H/target-$drv cargo test --locked -q -p ringline \
    --lib --test direct_io --test disk_io_in_flight_bound --no-run --message-format=json 2>$H/build-$drv.err \
    | python3 -c '
import json,sys
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["kind"]!=["bin"]:
        print(m["target"]["name"], m["executable"])'
}
for drv in uring portable; do
  build $drv > $H/bins-$drv.txt
  [ -s $H/bins-$drv.txt ] || { echo "BUILD FAILED $drv"; tail -30 $H/build-$drv.err; exit 1; }
  echo "== bins $drv"; cat $H/bins-$drv.txt
done
bin() { awk -v n="$2" '$1==n{print $2}' $H/bins-$1.txt | head -1; }

# The tests that timed out, per driver. The lib test exists only in the io_uring driver build.
tests_for() {
  local drv=$1
  echo "dsync $(bin $drv direct_io) a_direct_dsync_file_round_trips_and_its_fsync_future_resolves"
  echo "queued $(bin $drv direct_io) a_close_with_an_operation_queued_finishes_it_on_the_closed_file"
  echo "bound $(bin $drv disk_io_in_flight_bound) operations_past_max_commands_in_flight_are_refused"
  if [ "$drv" = uring ]; then
    echo "unit $(bin $drv ringline) backend::uring::event_loop::tests::an_fsync_on_an_o_direct_file_waits_for_an_earlier_write"
  fi
  return 0
}
for drv in uring portable; do
  tests_for $drv | while read n b t; do
    "$b" --exact "$t" --list 2>/dev/null > $H/list.txt; grep -q ': test' $H/list.txt || { echo "TEST MISSING $drv $n $t"; exit 1; }
    echo "test ok $drv $n"
  done || exit 1
done

# 1 GiB of incompressible data in tmpfs, copied <dose> times to make dirty pages.
head -c 1073741824 /dev/urandom > /dev/shm/rand.bin
sync; sleep 5

sample() { # one line of guest state
  local d w
  d=$(awk '/^Dirty:/{print $2}' /proc/meminfo); w=$(awk '/^Writeback:/{print $2}' /proc/meminfo)
  echo "SAMPLE t=$(date +%s.%N | cut -c1-14) dirtyKB=$d writebackKB=$w inflight=$(cat /sys/block/vda/inflight | tr -s ' ' ,) stat=$(cat /sys/block/vda/stat | tr -s ' ' ,) psi=$(head -1 /proc/pressure/io | cut -d' ' -f2-3 | tr ' ' ,) full=$(tail -1 /proc/pressure/io | cut -d' ' -f2 )"
}

run_cell() { # round dose driver
  local r=$1 dose=$2 drv=$3
  sync
  local t0=$(date +%s.%N)
  case $dose in
    d*) # write, sync, then delete without syncing: the next commit carries the frees (and discards)
      for i in $(seq 1 ${dose#d}); do cp /dev/shm/rand.bin $WORK/dirty-$i.bin; done
      sync; t0=$(date +%s.%N)
      rm -f $WORK/dirty-*.bin ;;
    *) for i in $(seq 1 $dose); do cp /dev/shm/rand.bin $WORK/dirty-$i.bin; done ;;
  esac
  local tc=$(date +%s.%N)
  echo "DOSE round=$r dose=$dose driver=$drv copy_s=$(awk "BEGIN{print $tc - $t0}")"
  sample
  local names=() pids=() starts=()
  local d=$WORK/cell; rm -rf $d; mkdir -p $d
  while read n b t; do
    ( cd $d && exec "$b" --exact "$t" --test-threads=1 ) > $d/$n.out 2>&1 &
    pids+=($!); names+=($n)
  done < <(tests_for $drv)
  ( cd $d && exec dd if=/dev/zero of=$d/ctl-dd bs=4k count=16 oflag=direct,dsync ) > $d/dd.out 2>&1 &
  pids+=($!); names+=(ctl_dd)
  ( cd $d && exec python3 $H/ctl_py.py $d/ctl-py ) > $d/ctl_py.out 2>&1 &
  pids+=($!); names+=(ctl_py)
  if command -v fio >/dev/null; then
    ( cd $d && exec fio --name=ctl --filename=$d/ctl-fio --ioengine=io_uring --direct=1 --fsync=1 \
        --rw=write --bs=4k --size=64k --output-format=terse ) > $d/fio.out 2>&1 &
    pids+=($!); names+=(ctl_fio)
  fi
  local start=$(date +%s.%N) n=${#pids[@]} done_s=() stacked=()
  for i in $(seq 0 $((n-1))); do done_s[$i]=""; stacked[$i]=0; done
  while :; do
    local left=0 now=$(date +%s.%N)
    for i in $(seq 0 $((n-1))); do
      [ -n "${done_s[$i]}" ] && continue
      if ! kill -0 ${pids[$i]} 2>/dev/null || grep -q '^State:[[:space:]]*Z' /proc/${pids[$i]}/status 2>/dev/null; then
        wait ${pids[$i]}; local rc=$?
        done_s[$i]="$(awk "BEGIN{printf \"%.2f\", $now - $start}"):$rc"
      else
        left=1
        local el=$(awk "BEGIN{printf \"%d\", $now - $start}")
        if [ "${el:-0}" -ge 10 ] && [ ${stacked[$i]} = 0 ]; then
          stacked[$i]=1
          local p=${pids[$i]}
          echo "STACK round=$r dose=$dose driver=$drv name=${names[$i]} at=${el}s"
          for tsk in /proc/$p/task/*; do
            echo "STACK   task=$(basename $tsk) comm=$(cat $tsk/comm 2>/dev/null) wchan=$(cat $tsk/wchan 2>/dev/null) state=$(awk '/^State/{print $2}' $tsk/status 2>/dev/null)"
            sudo cat $tsk/stack 2>/dev/null | sed 's/^/STACK     /'
          done
          sudo cat /sys/kernel/debug/block/vda/hctx*/busy 2>/dev/null | sed 's/^/STACK   blk-busy /'
          for k in /proc/[0-9]*; do
            st=$(awk '/^State/{print $2}' $k/status 2>/dev/null)
            [ "$st" = D ] && echo "STACK   D-state pid=$(basename $k) comm=$(cat $k/comm 2>/dev/null) wchan=$(cat $k/wchan 2>/dev/null)"
          done
        fi
      fi
    done
    [ $left = 0 ] && break
    sample
    sleep 1
  done
  local line="CELL round=$r dose=$dose driver=$drv"
  for i in $(seq 0 $((n-1))); do line="$line ${names[$i]}=${done_s[$i]}"; done
  echo "$line"
  for nm in "${names[@]}"; do
    f=$d/$nm.out; [ "$nm" = ctl_dd ] && f=$d/dd.out; [ "$nm" = ctl_fio ] && f=$d/fio.out
    grep -qE "test result: ok|copied|^3;|ctl_py ok" $f 2>/dev/null || { echo "OUTPUT $drv $nm:"; tail -15 $f | sed 's/^/    /'; }
  done
  rm -f $WORK/dirty-*.bin
  sync
}

for r in $(seq 1 $ROUNDS); do
  # Rotate the order each round so no dose or driver always runs first.
  set -- $DOSES; ds="$*"
  [ $((r % 2)) = 0 ] && ds=$(echo $ds | tr ' ' '\n' | tac | tr '\n' ' ')
  for dose in $ds; do
    if [ $((r % 2)) = 1 ]; then order="uring portable"; else order="portable uring"; fi
    for drv in $order; do run_cell $r $dose $drv; done
  done
done
echo "DONE"
