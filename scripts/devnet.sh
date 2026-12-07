#!/usr/bin/env bash
# One-command local devnet: N validators on 127.0.0.1 producing and finalizing blocks with
# ML-DSA-65 votes, a funded faucet account, and a hybrid ML-DSA + SLH-DSA signed transfer end to end.
#
#   scripts/devnet.sh                 build, start 4 validators, run the transfer check, keep running
#   scripts/devnet.sh --smoke         same, then stop one validator, restart it, check it catches up, exit
#   scripts/devnet.sh --bench         same as --smoke plus a load test (tx/s, finality)
#   options: --validators N  --bin PATH (skip the build)  --dir PATH  --senders S  --txs T
#
# Linux, macOS or WSL2. Needs curl. Validator keys and the faucet wallet are generated fresh into
# the devnet directory (git-ignored); nothing secret is committed. Everything binds to 127.0.0.1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$ROOT/devnet"
N=4
MODE=run
BIN=""
SENDERS=8
TXS=40
RPC_BASE=18540
P2P_BASE=30400

while [[ $# -gt 0 ]]; do
  case "$1" in
    --smoke) MODE=smoke ;;
    --bench) MODE=bench ;;
    --validators) N="$2"; shift ;;
    --bin) BIN="$2"; shift ;;
    --dir) DIR="$2"; shift ;;
    --senders) SENDERS="$2"; shift ;;
    --txs) TXS="$2"; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

if [[ -z "$BIN" ]]; then
  echo "==> building (release)"
  (cd "$ROOT" && cargo build --release --locked)
  BIN="$ROOT/target/release/qstate-chain"
fi
[[ -x "$BIN" ]] || { echo "binary not found: $BIN" >&2; exit 1; }

PIDS=()
cleanup() {
  if [[ ${#PIDS[@]} -gt 0 ]]; then
    echo "==> stopping ${#PIDS[@]} validators"
    kill "${PIDS[@]}" 2>/dev/null || true
    wait "${PIDS[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

rpc() { echo "http://127.0.0.1:$((RPC_BASE + $1))"; }
json_num() { grep -o "\"$1\":[0-9]*" | head -1 | cut -d: -f2; }
height() { curl -sf "$(rpc "$1")/status" | json_num height || echo 0; }

wait_height() {
  local target=$1 deadline=$((SECONDS + ${2:-120}))
  for ((i = 0; i < N; i++)); do
    until [[ "$(height "$i")" -ge "$target" ]]; do
      if [[ $SECONDS -gt $deadline ]]; then
        echo "validator $i did not reach height $target; last log lines:" >&2
        tail -20 "$DIR/node-$i.log" >&2
        return 1
      fi
      sleep 0.2
    done
  done
}

echo "==> writing devnet ($N validators) to $DIR"
rm -rf "$DIR"
"$BIN" devnet-init --dir "$DIR" --validators "$N" --p2p-base-port "$P2P_BASE" >"$DIR.init.log" 2>&1 || { cat "$DIR.init.log"; exit 1; }
mv "$DIR.init.log" "$DIR/init.log"
grep -E "genesis hash|chain id|validators" "$DIR/init.log" | head -3

start_validator() {
  RUST_LOG="${RUST_LOG:-info}" "$BIN" node \
    --genesis "$DIR/genesis.toml" \
    --key "$DIR/validator-$1.key" \
    --data "$DIR/data-$1" \
    --rpc "127.0.0.1:$((RPC_BASE + $1))" \
    --worker-threads 2 --signature-threads 1 \
    >>"$DIR/node-$1.log" 2>&1 &
  PIDS[$1]=$!
}

echo "==> starting validators (RPC $(rpc 0) .. $(rpc $((N - 1))))"
for ((i = 0; i < N; i++)); do
  start_validator "$i"
done

T0=$SECONDS
wait_height 5 120
echo "==> all $N validators finalized height 5 after $((SECONDS - T0))s"

echo "==> signed transfer: faucet -> new account (hybrid ML-DSA-87 + SLH-DSA-SHAKE-256f)"
"$BIN" wallet new --out "$DIR/alice.wallet.json" >/dev/null 2>&1
ALICE=$("$BIN" wallet address --wallet "$DIR/alice.wallet.json")
FAUCET=$("$BIN" wallet address --wallet "$DIR/faucet.wallet.json")
"$BIN" wallet send --wallet "$DIR/faucet.wallet.json" --to "$ALICE" --amount 5000000000 --rpc "$(rpc 0)"
for ((i = 0; i < N; i++)); do
  BAL=$(curl -sf "$(rpc "$i")/accounts/$ALICE" | json_num balance)
  [[ "$BAL" == "5000000000" ]] || { echo "validator $i shows balance $BAL for $ALICE" >&2; exit 1; }
done
echo "    every validator shows 5.000000000 QSTATE at $ALICE"

echo "==> signed transfer back (first spend: reveals Alice's key set), submitted to validator $((N - 1))"
"$BIN" wallet send --wallet "$DIR/alice.wallet.json" --to "$FAUCET" --amount 1000000000 --rpc "$(rpc $((N - 1)))"
EXPECT=$((5000000000 - 1000000000 - 1000))
for ((i = 0; i < N; i++)); do
  for _ in $(seq 1 50); do
    BAL=$(curl -sf "$(rpc "$i")/accounts/$ALICE" | json_num balance)
    [[ "$BAL" == "$EXPECT" ]] && break
    sleep 0.1
  done
  [[ "$BAL" == "$EXPECT" ]] || { echo "validator $i shows balance $BAL, expected $EXPECT" >&2; exit 1; }
done
echo "    every validator shows $EXPECT base units (amount + 1000 fee deducted)"

echo "==> key set rotation for Alice, then a spend with the new key"
"$BIN" wallet rotate --wallet "$DIR/alice.wallet.json" --rpc "$(rpc 1)"
"$BIN" wallet send --wallet "$DIR/alice.wallet.json" --to "$FAUCET" --amount 1 --rpc "$(rpc 2)"

if [[ "$MODE" == "bench" ]]; then
  wait_height 60 120
  echo "==> finality stats before the load test (validator 0, heights 1-$(height 0))"
  curl -sf "$(rpc 0)/stats" | tee "$DIR/idle-stats.json"
  echo
  echo "==> load test: $SENDERS senders x $TXS transfers"
  "$BIN" bench --wallet "$DIR/faucet.wallet.json" \
    --rpc "$(for ((i = 0; i < N; i++)); do printf '%s,' "$(rpc "$i")"; done)" \
    --senders "$SENDERS" --txs-per-sender "$TXS" --threads 4 | tee "$DIR/bench.json"
fi

H=$(height 0)
echo "==> finality stats from validator 0 (height $H)"
curl -sf "$(rpc 0)/stats"
echo

if [[ "$MODE" != "run" && "$N" -ge 4 ]]; then
  LAST=$((N - 1))
  echo "==> fault tolerance: stop validator $LAST, keep finalizing with $LAST of $N, restart it"
  kill "${PIDS[$LAST]}"
  wait "${PIDS[$LAST]}" 2>/dev/null || true
  BEFORE=$(height 0)
  "$BIN" wallet send --wallet "$DIR/faucet.wallet.json" --to "$ALICE" --amount 42 --rpc "$(rpc 0)"
  T1=$SECONDS
  until [[ "$(height 0)" -ge $((BEFORE + 25)) ]]; do
    [[ $((SECONDS - T1)) -lt 60 ]] || { echo "no progress with validator $LAST down" >&2; exit 1; }
    sleep 0.2
  done
  echo "    validators 0-$((LAST - 1)) went from height $BEFORE to $(height 0) without validator $LAST"
  start_validator "$LAST"
  T1=$SECONDS
  TARGET=$(height 0)
  until [[ "$(height "$LAST")" -ge "$TARGET" ]]; do
    if [[ $((SECONDS - T1)) -ge 120 ]]; then
      echo "validator $LAST did not catch up" >&2
      tail -20 "$DIR/node-$LAST.log" >&2
      exit 1
    fi
    sleep 0.2
  done
  BAL0=$(curl -sf "$(rpc 0)/accounts/$ALICE" | json_num balance)
  BALL=$(curl -sf "$(rpc "$LAST")/accounts/$ALICE" | json_num balance)
  ROOT0=$(curl -sf "$(rpc 0)/blocks/$TARGET" | grep -o '"state_root":"[0-9a-f]*"')
  ROOTL=$(curl -sf "$(rpc "$LAST")/blocks/$TARGET" | grep -o '"state_root":"[0-9a-f]*"')
  if [[ "$BAL0" != "$BALL" || -z "$ROOT0" || "$ROOT0" != "$ROOTL" ]]; then
    echo "restarted validator disagrees: balance $BALL vs $BAL0, root $ROOTL vs $ROOT0" >&2
    exit 1
  fi
  echo "    validator $LAST restarted from its data dir, caught up to height $TARGET in $((SECONDS - T1))s, same state root"
fi

if [[ "$MODE" == "run" ]]; then
  echo "==> devnet running. RPC: $(rpc 0)/status  logs: $DIR/node-*.log  stop: Ctrl-C"
  wait
else
  echo "==> devnet check passed"
fi
