#!/usr/bin/env bash
# Time launder over the files given, one run each, and print throughput.
#
#   script/bench.sh [-b BIN] [-n RUNS] FILE...
#
# BIN defaults to target/release/launder (build it first). With -n, each file
# runs RUNS times and the best is kept. CPU time (user+sys) is the figure to
# compare on a busy machine; wall time swings with load. Output is discarded,
# its sha256 printed so two builds can be checked for identical output.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bin=$root/target/release/launder
runs=1
while getopts b:n: opt; do
  case $opt in
    b) bin=$OPTARG ;;
    n) runs=$OPTARG ;;
    *) exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || { echo "usage: $0 [-b BIN] [-n RUNS] FILE..." >&2; exit 2; }

TIMEFORMAT='%R %U %S'
printf '%-24s %8s %8s %8s %8s  %s\n' file MB wall_s cpu_s MB/s sha256
for f in "$@"; do
  mb=$(awk -v b="$(wc -c <"$f")" 'BEGIN { printf "%.1f", b / 1e6 }')
  best=
  for _ in $(seq "$runs"); do
    t=$({ time "$bin" "$f" >/dev/null 2>&1; } 2>&1)
    read -r wall user sys <<<"$t"
    cpu=$(awk -v u="$user" -v s="$sys" 'BEGIN { printf "%.2f", u + s }')
    if [ -z "$best" ] || awk -v a="$cpu" -v b="$best" 'BEGIN { exit !(a < b) }'; then
      best=$cpu best_wall=$wall
    fi
  done
  sha=$("$bin" "$f" 2>/dev/null | shasum -a 256 | cut -c1-12)
  rate=$(awk -v m="$mb" -v c="$best" 'BEGIN { printf "%.0f", (c > 0 ? m / c : 0) }')
  printf '%-24s %8s %8s %8s %8s  %s\n' "$(basename "$f")" "$mb" "$best_wall" "$best" "$rate" "$sha"
done
