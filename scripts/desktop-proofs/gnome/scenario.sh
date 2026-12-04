#!/usr/bin/env bash
# Runs inside the container's session bus: drives gnome-keyring's real dialogs.
set -uo pipefail
out=/out
shot() { import -window root "$out/$1.png"; }
daemon() {
  pkill -x gnome-keyring-d 2>/dev/null; sleep 0.5
  gnome-keyring-daemon --foreground --components=secrets >"$out/daemon-$1.log" 2>&1 &
  for _ in $(seq 50); do
    dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -q 'boolean true' && return
    sleep 0.1
  done
  echo "gnome-keyring did not take org.freedesktop.secrets"; exit 1
}
dialog() {
  xdotool search --sync --onlyvisible --class "$1" | head -1
}
probe() { /probe "$@" >"$out/probe-$step.log" 2>&1; echo $? >"$out/probe-$step.status"; }
expect() {
  local status; status=$(cat "$out/probe-$step.status")
  if [ "$1" = ok ]; then [ "$status" = 0 ] || { echo "FAIL $step: exit $status"; cat "$out/probe-$step.log"; return 1; }
  else [ "$status" != 0 ] && grep -q "$1" "$out/probe-$step.log" || { echo "FAIL $step: wanted '$1'"; cat "$out/probe-$step.log"; return 1; }
  fi
  echo "PASS $step: $(tail -1 "$out/probe-$step.log")"
}
# gcr 3's prompter strips leading zero bytes from the DH secret of its exchange with
# gnome-keyring, which pads them, so about one exchange in 256 derives two keys and the
# daemon logs this message. A stage that fails with it runs once more (R113 candidate 10).
answered() {
  step=$1
  "$2" && return
  grep -q 'Cannot import an invalid key' "$out/daemon-$step.log" || exit 1
  echo "RETRY $step: the prompter's key exchange derived another key"
  for file in "$out"/*"$step"*; do mv "$file" "${file%.*}-first.${file##*.}"; done
  "$2" || exit 1
}
class=gcr-prompter

create() {
  daemon "$step"
  probe write secret-service & pid=$!
  win=$(timeout 30 bash -c "$(declare -f dialog); dialog $class") || { echo "FAIL $step: no create dialog"; return 1; }
  sleep 1; shot "$step-dialog"
  xdotool windowfocus --sync "$win" type --delay 50 'connetto-proof'
  xdotool key Tab; xdotool type --delay 50 'connetto-proof'; shot "$step-typed"; xdotool key Return
  wait $pid; expect ok
}
answered 1-create create

unlock() {
  daemon "$step"
  probe read secret-service & pid=$!
  win=$(timeout 30 bash -c "$(declare -f dialog); dialog $class") || { echo "FAIL $step: no unlock dialog"; return 1; }
  sleep 1; shot "$step-dialog"
  xdotool windowfocus --sync "$win" type --delay 50 'connetto-proof'; xdotool key Return
  wait $pid; expect ok
}
answered 2-unlock unlock

step=3-dismissed; daemon $step
probe read secret-service & pid=$!
win=$(timeout 30 bash -c "$(declare -f dialog); dialog $class") || { echo "FAIL $step: no unlock dialog"; exit 1; }
sleep 1; shot "$step-dialog"
xdotool windowfocus --sync "$win" key Escape
wait $pid; expect dismissed || exit 1

step=4-bound; daemon $step
start=$(date +%s)
probe read secret-service & pid=$!
timeout 30 bash -c "$(declare -f dialog); dialog $class" >/dev/null || { echo "FAIL $step: no unlock dialog"; exit 1; }
sleep 1; shot "$step-dialog"
wait $pid; expect "did not answer within" || exit 1
echo "  refused after $(( $(date +%s) - start )) s"
sleep 2; shot "$step-after"
if xdotool search --onlyvisible --class $class >/dev/null; then echo "FAIL $step: the dialog is still open"; exit 1; fi
echo "PASS $step: the dialog closed"
