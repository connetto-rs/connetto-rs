#!/usr/bin/env bash
# Sets CI's share of emi as GARM's heavy and light caps, sized to fit beside the phone and hands-on VMs.
#
# Run as: sudo bash ci-share.sh MEMORY_GIB VMS CPUS [HEAVY]   (on emi_machine)
#         sudo bash ci-share.sh 0 0 0                        (CI gets no runners)
# Lowering the share stops new runner VMs, and the VMs already running finish their jobs.
set -euo pipefail

PROJECT=ci
RUNNER_USER=ci-runner
GARM_CLI=/srv/ci-runner/garm/bin/garm-cli
PHONE_PROFILE=ci-android
HANDS_ON_PROFILE=ci-hands-on

usage() { echo "usage: sudo bash ci-share.sh MEMORY_GIB VMS CPUS [HEAVY]" >&2; exit 1; }
fail() { echo "$*" >&2; exit 1; }
number() { [[ $1 =~ ^(0|[1-9][0-9]*)$ ]]; }
min() { echo $(($1 < $2 ? $1 : $2)); }
garm() { sudo -u "$RUNNER_USER" -H "$GARM_CLI" "$@"; }
flavor() {
  local memory cpus
  memory=$(incus profile get "$1" limits.memory --project "$PROJECT")
  cpus=$(incus profile get "$1" limits.cpu --project "$PROJECT")
  [[ $memory =~ ^[1-9][0-9]*GiB$ ]] || fail "profile $1 has limits.memory $memory, expected a whole number of GiB"
  [[ $cpus =~ ^[1-9][0-9]*$ ]] || fail "profile $1 has limits.cpu $cpus, expected a CPU count"
  echo "${memory%GiB} $cpus"
}
# host-setup.sh sets the project's limits to the most of emi CI may take.
ceiling() {
  local value
  value=$(incus project get "$PROJECT" "$1")
  value=${value%GiB}
  number "$value" || fail "project $PROJECT has $1 $value, expected a whole number: run host-setup.sh"
  echo "$value"
}

{ [ $# -eq 3 ] || [ $# -eq 4 ]; } || usage
memory=$1 vms=$2 cpus=$3 heavy=${4-}
{ number "$memory" && number "$vms" && number "$cpus" && { [ -z "$heavy" ] || number "$heavy"; }; } || usage
[ "$(id -u)" -eq 0 ] || fail "run this with sudo"
{ [ "$memory" -eq 0 ] && [ "$vms" -eq 0 ] && [ "$cpus" -eq 0 ]; } \
  || { [ "$memory" -gt 0 ] && [ "$vms" -gt 0 ] && [ "$cpus" -gt 0 ]; } \
  || fail "MEMORY_GIB, VMS and CPUS are all 0 or all above 0"
{ [ -z "$heavy" ] || [ "$memory" -gt 0 ]; } || fail "HEAVY needs a share above 0"

ceiling_memory=$(ceiling limits.memory)
ceiling_vms=$(ceiling limits.virtual-machines)
ceiling_cpus=$(ceiling limits.cpu)
{ [ "$memory" -le "$ceiling_memory" ] && [ "$vms" -le "$ceiling_vms" ] && [ "$cpus" -le "$ceiling_cpus" ]; } \
  || fail "CI may take at most ${ceiling_memory} GiB, $ceiling_vms VMs and $ceiling_cpus CPUs of emi"

read -r light_gib light_cpus <<<"$(flavor ci-light)"
read -r heavy_gib heavy_cpus <<<"$(flavor ci-heavy)"
scale_sets=$(garm scaleset list --format json)
scale_set_of() {
  local ids
  ids=$(jq -r --arg flavor "$1" '.[] | select(.enabled == true and .flavor == $flavor) | .id' <<<"$scale_sets")
  [ "$(grep -c . <<<"$ids")" -eq 1 ] || fail "expected one enabled GARM scale set with flavor $1, found: ${ids//$'\n'/ }"
  echo "$ids"
}
light_set=$(scale_set_of ci-light)
heavy_set=$(scale_set_of ci-heavy)

light=0 kept=""
if [ "$memory" -gt 0 ]; then
  # Runners leave room for the phone VM and the hands-on VM, which are not GARM's.
  read -r phone_gib phone_cpus <<<"$(flavor "$PHONE_PROFILE")"
  read -r hands_on_gib hands_on_cpus <<<"$(flavor "$HANDS_ON_PROFILE")"
  reserved_memory=$((phone_gib + hands_on_gib)) reserved_cpus=$((phone_cpus + hands_on_cpus)) reserved_vms=2
  { [ "$reserved_memory" -le "$memory" ] && [ "$reserved_vms" -lt "$vms" ] && [ "$reserved_cpus" -le "$cpus" ]; } \
    || fail "the phone and hands-on VMs take ${reserved_memory} GiB, $reserved_vms VMs and $reserved_cpus CPUs, which leaves no room for a runner in the share"
  memory=$((memory - reserved_memory)) vms=$((vms - reserved_vms)) cpus=$((cpus - reserved_cpus))
  # Without a HEAVY count, half the memory and CPUs go to heavy VMs.
  if [ -z "$heavy" ]; then
    heavy=$(min $((memory / 2 / heavy_gib)) $((cpus / 2 / heavy_cpus)))
    heavy=$(min "$heavy" "$vms")
  elif [ $((heavy * heavy_gib)) -gt "$memory" ] || [ $((heavy * heavy_cpus)) -gt "$cpus" ] || [ "$heavy" -gt "$vms" ]; then
    fail "$heavy heavy runners need $((heavy * heavy_gib)) GiB, $((heavy * heavy_cpus)) CPUs and $heavy VMs, more than the ${memory} GiB, $cpus CPUs and $vms VMs left after the phone and hands-on VMs"
  fi
  light=$(min $(((memory - heavy * heavy_gib) / light_gib)) $(((cpus - heavy * heavy_cpus) / light_cpus)))
  light=$(min "$light" $((vms - heavy)))
  kept=" beside ${reserved_memory} GiB, $reserved_vms VMs and $reserved_cpus CPUs for the phone and hands-on VMs"
else
  heavy=0
fi

garm scaleset update "$light_set" --max-runners "$light" >/dev/null
garm scaleset update "$heavy_set" --max-runners "$heavy" >/dev/null
echo "GARM: scale set $heavy_set ci-heavy at most $heavy runners and scale set $light_set ci-light at most $light$kept"
