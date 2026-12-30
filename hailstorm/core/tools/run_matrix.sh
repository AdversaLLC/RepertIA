#!/bin/bash
# Generates the spec 008 ground-truth matrix. Usage: run_matrix.sh ROOT
set -u
ROOT=$1; mkdir -p "$ROOT"
cd "$(dirname "$0")/.."
export JULIA_DEPOT_PATH=${JULIA_DEPOT_PATH:-/home/claude/.julia}
gen() { # name fat sizek spc files depth scenario churn seed
  [ -f "$ROOT/$1/truth.json" ] && return
  julia --project=. tools/gt_fat.jl "$ROOT/$1" --fat $2 --size-kib $3 --spc $4 --files $5 --depth $6 --scenario $7 --churn $8 --seed $9 > "$ROOT/$1.gen.log" 2>&1 || echo "GEN FAIL $1"
}
jobs=()
for seed in 1 2 3; do
  for sc in "move 0" "move_churn 3" "move_churn 15" "copydel 0"; do
    set -- $sc; scen=$1; ch=$2; tag=${scen}${ch}
    gen fat12_${tag}_s$seed 12 2048 1 40 3 $scen $ch $seed &
    gen fat16_${tag}_s$seed 16 32768 4 300 4 $scen $ch $seed &
    wait
    gen fat32_${tag}_s$seed 32 40960 1 600 5 $scen $ch $seed
  done
done
ls "$ROOT" | grep -c '\.gen\.log'
