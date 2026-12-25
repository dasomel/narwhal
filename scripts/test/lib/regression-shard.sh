#!/usr/bin/env bash
# Deterministic shard ownership for scripts/test/regression-check-kakao.sh --static --shard K/N.
# Compatible with macOS /bin/bash 3.2 (no associative arrays, no mapfile) and Ubuntu bash 5.

# Not exported: checks start child runners, which must not inherit the parent's shard.
SHARD_INDEX=0
SHARD_COUNT=0
SHARD_HEAVY_MAP="|"
SHARD_OWNER_OUT=0
SHARD_HEAVY_LOAD=()

# shard_parse_spec <K/N> — strictly validates 1 <= K <= N (positive decimal integers, no leading 0).
shard_parse_spec() {
  local spec="${1-}" k_str n_str
  case "${spec}" in
    */*/*|"")
      echo "ERROR: invalid --shard '${spec}' (expected K/N with 1 <= K <= N)" >&2
      return 2
      ;;
    */*)
      k_str="${spec%%/*}"
      n_str="${spec#*/}"
      ;;
    *)
      echo "ERROR: invalid --shard '${spec}' (expected K/N with 1 <= K <= N)" >&2
      return 2
      ;;
  esac
  case "${k_str}" in
    ""|0*|*[!0-9]*)
      echo "ERROR: invalid shard index '${k_str}' in --shard '${spec}' (expected positive integer)" >&2
      return 2
      ;;
  esac
  case "${n_str}" in
    ""|0*|*[!0-9]*)
      echo "ERROR: invalid shard count '${n_str}' in --shard '${spec}' (expected positive integer)" >&2
      return 2
      ;;
  esac
  if [ "${k_str}" -lt 1 ] || [ "${n_str}" -lt 1 ] || [ "${k_str}" -gt "${n_str}" ]; then
    echo "ERROR: --shard '${spec}' out of range (require 1 <= K <= N)" >&2
    return 2
  fi
  SHARD_INDEX=$((k_str))
  SHARD_COUNT=$((n_str))
  return 0
}

# shard_init <N> <heavy_tsv_path> — precomputes greedy longest-first heavy ID -> shard map.
shard_init() {
  local n="${1-}" table="${2-}"
  case "${n}" in
    ""|0*|*[!0-9]*)
      echo "ERROR: invalid shard count '${n}'" >&2
      return 2
      ;;
  esac
  if [ ! -f "${table}" ]; then
    echo "ERROR: heavy-check table not found: ${table}" >&2
    return 2
  fi

  local ids=() secs=() seen="|" hid hsec extra count=0
  while IFS=$'\t ' read -r hid hsec extra || [ -n "${hid:-}" ]; do
    case "${hid:-}" in
      ""|\#*) continue ;;
    esac
    if [ -n "${extra:-}" ]; then
      echo "ERROR: malformed heavy-check row in ${table}: unexpected extra field '${extra}'" >&2
      return 2
    fi
    case "${hid}" in
      *"|"*|*":"*)
        echo "ERROR: invalid check id '${hid}' in ${table}" >&2
        return 2
        ;;
    esac
    case "${hsec:-}" in
      ""|*[!0-9]*)
        echo "ERROR: invalid seconds '${hsec:-}' for '${hid}' in ${table}" >&2
        return 2
        ;;
    esac
    case "${seen}" in
      *"|${hid}|"*)
        echo "ERROR: duplicate check id '${hid}' in ${table}" >&2
        return 2
        ;;
    esac
    seen="${seen}${hid}|"
    ids[count]="${hid}"
    secs[count]=$((10#${hsec}))
    count=$((count + 1))
  done < "${table}"

  # D1: Stable descending insertion sort in pure bash arithmetic so bash 3.2 (macOS)
  # and bash 5 (Ubuntu) produce identical tie order without locale-dependent `sort`.
  # Cost: O(M^2) over ~22 heavy rows (<1 ms); escape hatch: pre-sort table if M grows >500.
  local i=1 j cur_id cur_sec
  while [ "${i}" -lt "${count}" ]; do
    cur_id="${ids[i]}"
    cur_sec="${secs[i]}"
    j="${i}"
    while [ "${j}" -gt 0 ] && [ "${secs[$((j - 1))]}" -lt "${cur_sec}" ]; do
      ids[j]="${ids[$((j - 1))]}"
      secs[j]="${secs[$((j - 1))]}"
      j=$((j - 1))
    done
    ids[j]="${cur_id}"
    secs[j]="${cur_sec}"
    i=$((i + 1))
  done

  SHARD_HEAVY_LOAD=()
  local k=1
  while [ "${k}" -le "${n}" ]; do
    SHARD_HEAVY_LOAD[k]=0
    k=$((k + 1))
  done

  SHARD_HEAVY_MAP="|"
  i=0
  local best_k best_load
  while [ "${i}" -lt "${count}" ]; do
    best_k=1
    best_load="${SHARD_HEAVY_LOAD[1]}"
    k=2
    while [ "${k}" -le "${n}" ]; do
      if [ "${SHARD_HEAVY_LOAD[k]}" -lt "${best_load}" ]; then
        best_k="${k}"
        best_load="${SHARD_HEAVY_LOAD[k]}"
      fi
      k=$((k + 1))
    done
    SHARD_HEAVY_LOAD[best_k]=$((best_load + secs[i]))
    SHARD_HEAVY_MAP="${SHARD_HEAVY_MAP}${ids[i]}:${best_k}|"
    i=$((i + 1))
  done
  SHARD_COUNT=$((n))
  return 0
}

# shard_owner <seq> <id> — sets SHARD_OWNER_OUT in 1..SHARD_COUNT without subshell forks.
shard_owner() {
  local seq="$1" id="$2" rest
  case "${id}" in
    *"|"*|*":"*)
      SHARD_OWNER_OUT=$(( ((seq - 1) % SHARD_COUNT) + 1 ))
      return 0
      ;;
  esac
  case "${SHARD_HEAVY_MAP}" in
    *"|${id}:"*)
      rest="${SHARD_HEAVY_MAP#*"|${id}:"}"
      SHARD_OWNER_OUT="${rest%%|*}"
      ;;
    *)
      SHARD_OWNER_OUT=$(( ((seq - 1) % SHARD_COUNT) + 1 ))
      ;;
  esac
}

# shard_owns <seq> <id> — returns 0 iff SHARD_INDEX owns (seq, id).
shard_owns() {
  shard_owner "$1" "$2"
  [ "${SHARD_OWNER_OUT}" -eq "${SHARD_INDEX}" ]
}
