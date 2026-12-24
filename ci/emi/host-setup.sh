#!/usr/bin/env bash
# Root setup of connetto's self-hosted CI on emi_machine, re-runnable, giving runners nothing until ci-share.sh sets a share.
# Run as: sudo bash /home/lucac/host-setup.sh
set -euo pipefail

RUNNER_USER=ci-runner
RUNNER_HOME=/srv/ci-runner
CACHE_ROOT=/srv/ci-cache
PROJECT=ci
POOL=ci
POOL_DIR=/srv/incus-ci
BRIDGE=incusbr-ci
BRIDGE_IP=10.77.0.1
BRIDGE_CIDR=10.77.0.1/24
BRIDGE_NET=10.77.0.0/24
# The dummy interface holding the cluster address emi kept from its two-host cluster.
CLUSTER_LINK=ci-cluster
ACL=ci-egress
GARM_PORT=9997
MIRROR_PORT=5000
# The runner account inside the golden image, which owns what it writes to the caches.
GUEST_UID=1001
GUEST_GID=1002
ZABBLY_FINGERPRINT=4EFC590696CB15B87C73A3AD82CC8797C838DCFD
# The most of emi CI may take, set as the project's limits and bounding ci-share.sh. emi keeps about 60 GiB of its 503 GiB.
CEILING_MEMORY_GIB=440
CEILING_VMS=28
# Above emi's 64 threads, since its runners leave most of their vCPUs idle and ci.slice yields to emi's people.
CEILING_CPUS=88
# The two runner flavors. A cold build of the dioxus demo for Android peaked at 13.7 GiB
# and was killed at 15.9 GiB on a 16 GiB light VM, and a heavy VM's largest measured peak is 21.8 GiB.
LIGHT_GIB=24
LIGHT_CPUS=4
HEAVY_GIB=32
HEAVY_CPUS=8
# The account whose ssh key ci-runner accepts, which also enrols and holds the phones with its own Incus certificate.
ADMIN_USER=lucac
PHONE_PROFILE=ci-android
# A small VM that holds a phone for hands-on adb while phone-hold.sh holds it.
HANDS_ON_PROFILE=ci-hands-on
HANDS_ON_GIB=12
HANDS_ON_CPUS=4

log() { printf '\n== %s\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "run this with sudo" >&2; exit 1; }
ADMIN_HOME=$(getent passwd "$ADMIN_USER" | cut -d: -f6)

log "Incus from the Zabbly 7.0 LTS repository"
if ! command -v incus >/dev/null; then
  mkdir -p /etc/apt/keyrings
  curl -fsSL https://pkgs.zabbly.com/key.asc -o /tmp/zabbly.asc
  got=$(gpg --show-keys --with-colons /tmp/zabbly.asc | awk -F: '$1 == "fpr" { print $10; exit }')
  if [ "$got" != "$ZABBLY_FINGERPRINT" ]; then
    echo "Zabbly key fingerprint is $got, expected $ZABBLY_FINGERPRINT" >&2
    exit 1
  fi
  install -m 0644 /tmp/zabbly.asc /etc/apt/keyrings/zabbly.asc
  # shellcheck source=/dev/null
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
  cat > /etc/apt/sources.list.d/zabbly-incus-lts-7.0.sources <<EOF
Enabled: yes
Types: deb
URIs: https://pkgs.zabbly.com/incus/lts-7.0
Suites: $codename
Components: main
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/zabbly.asc
EOF
  apt-get update
  apt-get install -y incus
fi
incus version

log "Incus starts after the cluster address it was clustered on, which never changes"
# Incus refuses to change cluster.https_address once clustered and fails to start without that address.
cluster_address=$(incus config get cluster.https_address)
if [ -n "$cluster_address" ]; then
  cluster_ip=${cluster_address%:*}
  cat > /etc/systemd/system/ci-cluster-address.service <<EOF
[Unit]
Description=Incus cluster address $cluster_ip on the dummy interface $CLUSTER_LINK
Before=incus.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=-/usr/sbin/ip link add $CLUSTER_LINK type dummy
ExecStart=/usr/sbin/ip address replace $cluster_ip/32 dev $CLUSTER_LINK
ExecStart=/usr/sbin/ip link set $CLUSTER_LINK up

[Install]
WantedBy=multi-user.target
EOF
  mkdir -p /etc/systemd/system/incus.service.d
  cat > /etc/systemd/system/incus.service.d/ci-cluster.conf <<EOF
[Unit]
Requires=ci-cluster-address.service
After=ci-cluster-address.service
EOF
  systemctl daemon-reload
  systemctl enable --now ci-cluster-address.service
  ip -brief address show dev "$CLUSTER_LINK"
fi

log "btrfs tools and jq"
dpkg -s btrfs-progs jq >/dev/null 2>&1 || { apt-get update; apt-get install -y btrfs-progs jq; }

log "CI storage on a btrfs subvolume, so each VM is a copy-on-write clone"
[ -d "$POOL_DIR" ] || btrfs subvolume create "$POOL_DIR"

log "CI VMs yield the CPU to everyone else"
# The VMs' QEMU runs in incus.service's own cgroup, and a weight counts only against its siblings,
# so Incus sits in a top-level slice beside user.slice and system.slice, each weighing 100.
# A busy host leaves CI about one percent of the CPU, the share of nice 19, and an idle one all of it.
mkdir -p /etc/systemd/system/incus.service.d
cat > /etc/systemd/system/ci.slice <<EOF
[Unit]
Description=connetto CI runner VMs

[Slice]
CPUWeight=1
EOF
cat > /etc/systemd/system/incus.service.d/ci-slice.conf <<EOF
[Service]
Slice=ci.slice
EOF
rm -f /etc/systemd/system/incus.service.d/ci-cpu-weight.conf
systemctl daemon-reload
current=$(systemctl show incus.service -p ControlGroup --value)
if [ "$current" != /ci.slice/incus.service ]; then
  # incus.service kills only its main process on a stop, so a running VM would stay behind in the old cgroup.
  vms=0
  if [ -n "$current" ]; then
    procs=$(cat "/sys/fs/cgroup$current/cgroup.procs") \
      || { echo "cannot read the processes of $current, so incus.service stays there" >&2; exit 1; }
    for pid in $procs; do
      case $(cat "/proc/$pid/comm" 2>/dev/null) in qemu-system*) vms=$((vms + 1)) ;; esac
    done
  fi
  if [ "$vms" -gt 0 ]; then
    echo "incus.service in $current still runs $vms VMs: run this again once there are none, ci-share.sh 0 0 0 stops new runners" >&2
    exit 1
  fi
  if [ -n "$current" ]; then
    systemctl stop incus.socket incus.service
    # systemd keeps a unit's old cgroup while anything is left in it, dnsmasq included, so the rest is killed first.
    [ -z "$(cat "/sys/fs/cgroup$current/cgroup.procs" 2>/dev/null || true)" ] || systemctl kill incus.service
    for _ in $(seq 1 30); do
      [ -z "$(systemctl show incus.service -p ControlGroup --value)" ] && break
      sleep 1
    done
    [ -z "$(systemctl show incus.service -p ControlGroup --value)" ] \
      || { echo "incus.service still holds $current and is stopped: start it with systemctl start incus.socket incus.service" >&2; exit 1; }
  fi
  systemctl start incus.socket incus.service
fi

log "Host caches every runner VM mounts"
# Only what is read and written with plain file IO: virtiofs in these VMs refuses shared mmap,
# which libgit2 needs for cargo's git checkouts and rustc for a target directory.
for dir in cargo-registry sccache handoff registry-mirror actions; do
  mkdir -p "$CACHE_ROOT/$dir"
done
chown "$GUEST_UID:$GUEST_UID" "$CACHE_ROOT/cargo-registry" "$CACHE_ROOT/sccache" "$CACHE_ROOT/handoff"
chmod 0755 "$CACHE_ROOT"
# The adb key the phones trust, readable by the phone VM's runner and by the account that enrols phones, which share uid 1001 on emi.
install -d -m 0700 -o "$GUEST_UID" -g "$GUEST_UID" "$CACHE_ROOT/android-adb"
[ -f "$CACHE_ROOT/android-adb/enrolled" ] || install -m 0600 -o "$GUEST_UID" -g "$GUEST_UID" /dev/null "$CACHE_ROOT/android-adb/enrolled"

log "Phones sync-phones.sh enrolled are root-only on emi from their next plug-in, so no host adb claims one before the phone VM"
# A serial only ever restricts a device, so the list may stay writable by the account that enrols phones.
install -d -m 0755 /usr/local/libexec
cat > /usr/local/libexec/ci-phone-enrolled <<EOF
#!/bin/sh
case "\$1" in ''|*[!A-Za-z0-9]*) exit 1 ;; esac
exec grep -qxF -- "\$1" $CACHE_ROOT/android-adb/enrolled
EOF
chmod 0755 /usr/local/libexec/ci-phone-enrolled
# Sorts after 60-libgphoto2 and 69-libmtp and before 70-uaccess, which would tag the phone for a desktop session's ACL, since udev 255 cannot untag a device mid-event.
cat > /etc/udev/rules.d/70-ci-phones.rules <<'EOF'
SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{serial}=="?*", PROGRAM="/usr/local/libexec/ci-phone-enrolled $attr{serial}", MODE:="0600", GROUP:="root", ENV{ID_USB_INTERFACES}="", ENV{ID_GPHOTO2}="", ENV{ID_MTP_DEVICE}="", ENV{ID_MEDIA_PLAYER}="", ENV{ID_PDA}=""
EOF
udevadm control --reload-rules
udevadm trigger --subsystem-match=usb --action=change

log "Daily cleanup of the run folders jobs hand files through"
cat > /etc/systemd/system/ci-handoff-clean.service <<EOF
[Unit]
Description=Delete CI handoff run folders older than two days

[Service]
Type=oneshot
ExecStart=/usr/bin/find $CACHE_ROOT/handoff -mindepth 1 -maxdepth 1 -mmin +2880 -exec rm -rf {} +
EOF
cat > /etc/systemd/system/ci-handoff-clean.timer <<'EOF'
[Unit]
Description=Daily cleanup of CI handoff run folders

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now ci-handoff-clean.timer

log "ufw lets the CI bridge reach DHCP, DNS, the mirror and GARM on the host, and route out"
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  ufw allow in on "$BRIDGE" to any port 67 proto udp
  ufw allow in on "$BRIDGE" to any port 53
  ufw allow in on "$BRIDGE" to "$BRIDGE_IP" port "$MIRROR_PORT" proto tcp
  ufw allow in on "$BRIDGE" to "$BRIDGE_IP" port "$GARM_PORT" proto tcp
  ufw route allow in on "$BRIDGE" from "$BRIDGE_NET"
fi

log "Docker's FORWARD drop policy must let the CI bridge through"
cat > /etc/systemd/system/ci-incus-docker-forward.service <<EOF
[Unit]
Description=Let Incus CI bridge traffic through Docker's FORWARD policy
After=docker.service incus.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -i $BRIDGE -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -i $BRIDGE -j ACCEPT'
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -o $BRIDGE -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -o $BRIDGE -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now ci-incus-docker-forward.service

log "CI pool, and bridge $BRIDGE at $BRIDGE_CIDR with IPv4 NAT only"
incus storage show "$POOL" >/dev/null 2>&1 || incus storage create "$POOL" btrfs source="$POOL_DIR"
incus network show "$BRIDGE" >/dev/null 2>&1 \
  || incus network create "$BRIDGE" ipv4.address="$BRIDGE_CIDR" ipv4.nat=true ipv6.address=none

log "Egress firewall: the internet, plus GARM and the image mirror on the host, nothing else local"
incus network acl show "$ACL" >/dev/null 2>&1 || incus network acl create "$ACL"
# The whole rule set is written on every run, so a run that stopped halfway or an older rule set is replaced.
{
  echo "egress:"
  # 10.0.0.0/8 except 10.77.0.0/24, the CI bridge itself, plus the other private, shared and campus ranges.
  for cidr in 10.0.0.0/10 10.64.0.0/13 10.72.0.0/14 10.76.0.0/16 \
      10.77.1.0/24 10.77.2.0/23 10.77.4.0/22 10.77.8.0/21 10.77.16.0/20 10.77.32.0/19 10.77.64.0/18 10.77.128.0/17 \
      10.78.0.0/15 10.80.0.0/12 10.96.0.0/11 10.128.0.0/9 \
      172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 134.21.0.0/16; do
    printf -- '- action: drop\n  destination: %s\n  state: enabled\n' "$cidr"
  done
  # The host itself, every port but the image mirror and GARM's callback (DHCP and DNS are allowed before any ACL).
  printf -- '- action: drop\n  destination: %s\n  protocol: tcp\n  destination_port: %s\n  state: enabled\n' \
    "$BRIDGE_IP" "1-$((MIRROR_PORT - 1)),$((MIRROR_PORT + 1))-$((GARM_PORT - 1)),$((GARM_PORT + 1))-65535"
  printf -- '- action: drop\n  destination: %s\n  protocol: udp\n  destination_port: 1-65535\n  state: enabled\n' "$BRIDGE_IP"
  printf -- '- action: allow\n  destination: 0.0.0.0/0\n  state: enabled\n'
  echo "ingress: []"
} | incus network acl edit "$ACL"
incus network set "$BRIDGE" security.acls="$ACL"

log "Incus API on localhost only, for ci-runner's confined certificate"
incus config set core.https_address=127.0.0.1:8443

log "Project $PROJECT, confined: its own pool and bridge, cache paths only, CI's ceiling at most"
incus project show "$PROJECT" >/dev/null 2>&1 || incus project create "$PROJECT" \
  -c features.images=true -c features.profiles=true -c features.storage.volumes=true -c features.networks=false
incus project set "$PROJECT" \
  restricted=true \
  restricted.devices.disk=allow \
  restricted.devices.disk.paths="$CACHE_ROOT" \
  restricted.devices.usb=allow \
  restricted.networks.access="$BRIDGE" \
  restricted.storage-pools.access="$POOL" \
  restricted.idmap.uid="$GUEST_UID" \
  restricted.idmap.gid="$GUEST_UID" \
  limits.memory="${CEILING_MEMORY_GIB}GiB" \
  limits.cpu="$CEILING_CPUS" \
  limits.virtual-machines="$CEILING_VMS" \
  limits.containers=0
# Incus 7.0.2 is the first to launch a project's own published images under this option (lxc/incus#4196).
dpkg --compare-versions "$(dpkg-query -W -f '${Version}' incus)" ge 1:7.0.2 \
  || { echo "Incus below 7.0.2 refuses the CI images with restricted.images.servers set, upgrade it first" >&2; exit 1; }
incus project set "$PROJECT" restricted.images.servers=images.linuxcontainers.org

log "Profiles: default (disk, network), ci-light, ci-heavy, $PHONE_PROFILE and $HANDS_ON_PROFILE (size and caches)"
incus profile device show default --project "$PROJECT" | grep -q '^root:' \
  || incus profile device add default root disk path=/ pool="$POOL" size=100GiB --project "$PROJECT"
incus profile device show default --project "$PROJECT" | grep -q '^eth0:' \
  || incus profile device add default eth0 nic network="$BRIDGE" name=eth0 --project "$PROJECT"
make_profile() {
  local name=$1 cpus=$2 memory=$3
  incus profile show "$name" --project "$PROJECT" >/dev/null 2>&1 || incus profile create "$name" --project "$PROJECT"
  # Setting a profile key updates every VM using it and fails when one is busy, so only a differing value is set.
  local key value idmap
  # Without raw.idmap, Incus refuses every guest id writing to a restricted project's shares with an I/O error.
  idmap=$(printf 'uid %s %s\ngid %s %s' "$GUEST_UID" "$GUEST_UID" "$GUEST_UID" "$GUEST_GID")
  for key in limits.cpu="$cpus" limits.memory="$memory" limits.cpu.priority=5 raw.idmap="$idmap"; do
    value=${key#*=} key=${key%%=*}
    [ "$(incus profile get "$name" "$key" --project "$PROJECT")" = "$value" ] \
      || incus profile set "$name" "$key=$value" --project "$PROJECT"
  done
  for dir in cargo-registry sccache handoff; do
    incus profile device show "$name" --project "$PROJECT" | grep -q "^$dir:" \
      || incus profile device add "$name" "$dir" disk source="$CACHE_ROOT/$dir" path="/srv/cache/$dir" --project "$PROJECT"
  done
  incus profile device show "$name" --project "$PROJECT" | grep -q "^actions:" \
    || incus profile device add "$name" actions disk source="$CACHE_ROOT/actions" path=/srv/cache/actions readonly=true --project "$PROJECT"
}
make_profile ci-light "$LIGHT_CPUS" "${LIGHT_GIB}GiB"
make_profile ci-heavy "$HEAVY_CPUS" "${HEAVY_GIB}GiB"
# The phone VM, sized as a heavy one. Its phones are usb devices sync-phones.sh adds from ci/emi/phones.
make_profile "$PHONE_PROFILE" "$HEAVY_CPUS" "${HEAVY_GIB}GiB"
make_profile "$HANDS_ON_PROFILE" "$HANDS_ON_CPUS" "${HANDS_ON_GIB}GiB"
for name in "$PHONE_PROFILE" "$HANDS_ON_PROFILE"; do
  incus profile device show "$name" --project "$PROJECT" | grep -q '^android-adb:' \
    || incus profile device add "$name" android-adb disk source="$CACHE_ROOT/android-adb" path=/srv/cache/android-adb readonly=true --project "$PROJECT"
done

log "Account $RUNNER_USER, which runs GARM and holds the GitHub App key"
id "$RUNNER_USER" >/dev/null 2>&1 \
  || useradd --system --create-home --home-dir "$RUNNER_HOME" --shell /bin/bash "$RUNNER_USER"
# Action archives, filled by ci-runner with the GitHub App's token and read-only in the VMs.
install -d -m 0755 -o "$RUNNER_USER" -g "$RUNNER_USER" "$CACHE_ROOT/actions"
install -d -m 0700 -o "$RUNNER_USER" -g "$RUNNER_USER" "$RUNNER_HOME/.ssh" "$RUNNER_HOME/incus"
install -m 0600 -o "$RUNNER_USER" -g "$RUNNER_USER" "$ADMIN_HOME/.ssh/authorized_keys" "$RUNNER_HOME/.ssh/authorized_keys"
loginctl enable-linger "$RUNNER_USER"

log "Incus client certificate for $RUNNER_USER, valid in project $PROJECT only"
if [ ! -f "$RUNNER_HOME/incus/client.crt" ]; then
  sudo -u "$RUNNER_USER" openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
    -days 3650 -subj "/CN=$RUNNER_USER" \
    -keyout "$RUNNER_HOME/incus/client.key" -out "$RUNNER_HOME/incus/client.crt"
fi
incus config trust list --format json | grep -q "\"name\":\"$RUNNER_USER\"" \
  || incus config trust add-certificate "$RUNNER_HOME/incus/client.crt" --name "$RUNNER_USER" --restricted --projects "$PROJECT"

log "Incus client certificate for $ADMIN_USER, valid in project $PROJECT only, for sync-phones.sh and phone-hold.sh"
admin_config=$ADMIN_HOME/.config/incus
sudo -u "$ADMIN_USER" mkdir -p "$admin_config"
if [ ! -f "$admin_config/client.crt" ]; then
  sudo -u "$ADMIN_USER" openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
    -days 3650 -subj "/CN=$ADMIN_USER" \
    -keyout "$admin_config/client.key" -out "$admin_config/client.crt"
fi
incus config trust list --format json | grep -q "\"name\":\"$ADMIN_USER\"" \
  || incus config trust add-certificate "$admin_config/client.crt" --name "$ADMIN_USER" --restricted --projects "$PROJECT"

log "The API's certificate, pinned by GARM's provider and both accounts' incus remotes"
# A server that was ever clustered serves cluster.crt.
cert=/var/lib/incus/cluster.crt
[ -f "$cert" ] || cert=/var/lib/incus/server.crt
install -m 0644 -o "$RUNNER_USER" -g "$RUNNER_USER" "$cert" "$RUNNER_HOME/incus/server.crt"
# ci-runner's own incus remote, which the image build uses.
remote_cert=$RUNNER_HOME/.config/incus/servercerts/emi.crt
[ -f "$remote_cert" ] && install -m 0644 -o "$RUNNER_USER" -g "$RUNNER_USER" "$cert" "$remote_cert"
if sudo -u "$ADMIN_USER" incus remote list --format csv | grep -q '^ci,'; then
  install -m 0644 -o "$ADMIN_USER" -g "$ADMIN_USER" "$cert" "$admin_config/servercerts/ci.crt"
else
  sudo -u "$ADMIN_USER" incus remote add ci https://127.0.0.1:8443 --project "$PROJECT" --accept-certificate
fi

log "Docker Hub pull-through mirror on $BRIDGE_IP:$MIRROR_PORT"
# Host networking, because a published port DNATs to Docker's 172.17/16, which the CI egress ACL drops.
if [ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' ci-registry-mirror 2>/dev/null)" != host ]; then
  docker rm -f ci-registry-mirror >/dev/null 2>&1 || true
  docker run -d --restart=always --name ci-registry-mirror --network host \
    -v "$CACHE_ROOT/registry-mirror:/var/lib/registry" \
    -e REGISTRY_HTTP_ADDR="$BRIDGE_IP:$MIRROR_PORT" \
    -e REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io \
    registry:2
fi

log "Done"
incus project show "$PROJECT"
incus config trust list
echo "ci-runner can now reach Incus at https://127.0.0.1:8443 with the certificate in $RUNNER_HOME/incus"
echo "$ADMIN_USER enrols the phones listed in ci/emi/phones with: bash ci/emi/sync-phones.sh"
