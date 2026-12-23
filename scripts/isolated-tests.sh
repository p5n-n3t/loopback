#!/usr/bin/env bash
# Run repository tests in disposable Linux namespaces, with no host sockets or account state.
set -euo pipefail
if [[ $# -lt 3 || $1 != --venv ]]; then
  echo "Usage: $0 --venv DIR [--node FILE] [--wheelhouse DIR] [--browser-deps DIR] [--automation-deps DIR] [--evidence DIR] -- command [args...]" >&2
  exit 2
fi
venv=$(realpath "$2")
shift 2
node=''
if [[ ${1:-} == --node ]]; then
  node=$(realpath "$2")
  shift 2
fi
wheelhouse=''
if [[ ${1:-} == --wheelhouse ]]; then
  wheelhouse=$(realpath "$2")
  [[ -d "$wheelhouse" && -n "$(find "$wheelhouse" -maxdepth 1 -type f -name '*.whl' -print -quit)" ]] || exit 2
  shift 2
fi
browser_deps=''
automation_deps=''
evidence=''
if [[ ${1:-} == --browser-deps ]]; then
  browser_deps=$(realpath "$2")
  shift 2
fi
if [[ ${1:-} == --automation-deps ]]; then
  automation_deps=$(realpath "$2")
  [[ -n "$browser_deps" && -d "$automation_deps/python" && -d "$automation_deps/desktop" &&
     -x "$automation_deps/agent-browser" ]] || exit 2
  shift 2
fi
if [[ ${1:-} == --evidence ]]; then
  evidence=$(realpath "$2")
  [[ -d "$evidence" && -z "$(ls -A "$evidence")" ]] || { echo "Evidence directory must be empty." >&2; exit 2; }
  shift 2
fi
[[ ${1:-} == -- && $# -gt 1 ]] || exit 2
shift
[[ -x "$venv/bin/python" && -f "$venv/pyvenv.cfg" ]] || { echo "A prepared virtualenv is required." >&2; exit 2; }
command -v bwrap >/dev/null || { echo "Bubblewrap is required for isolation." >&2; exit 2; }
# setup-python in CI uses a self-contained interpreter under the hosted tool cache.
python_base=$("$venv/bin/python" -I -c 'import sys; print(sys.base_prefix)')
case "$python_base" in
  /usr|/usr/local) ;;
  /opt/hostedtoolcache/Python/*) ;;
  *) echo "Use a virtualenv based on system Python or GitHub hosted-tool-cache Python." >&2; exit 2 ;;
esac
[[ $(id -u) != 0 ]] || { echo "Run as an ordinary user." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/loopback-isolated.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/source" "$scratch/home" "$scratch/guards" "$scratch/etc"
# Include the candidate's working changes, but never mount the Git metadata or parent checkout.
git -C "$root" ls-files -z -c -o --exclude-standard | tar -C "$root" --null --verbatim-files-from -T - -cf - | tar -C "$scratch/source" -xf -
uid=$(id -u)
gid=$(id -g)
printf 'root:x:0:0:root:/root:/bin/sh\nloopback-test:x:%s:%s:Test Account:/home/loopback-test:/bin/bash\n' "$uid" "$gid" > "$scratch/etc/passwd"
printf 'root:x:0:\nloopback-test:x:%s:\n' "$gid" > "$scratch/etc/group"
printf 'passwd: files\ngroup: files\nhosts: files\n' > "$scratch/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n::1 localhost\n' > "$scratch/etc/hosts"
cp /usr/lib/os-release "$scratch/etc/os-release"
cat > "$scratch/guards/blocked" <<'GUARD'
#!/bin/sh
printf '%s\n' "${0##*/}" >> /guard-log
if [ "${0##*/}" = ssh ]; then
  echo "SSH fixture: connection refused (isolated runner)" >&2
  exit 255
fi
exit 126
GUARD
chmod 755 "$scratch/guards/blocked"
: > "$scratch/blocked-commands.log"
args=(--unshare-all --unshare-user --unshare-net --unshare-pid --disable-userns --die-with-parent --new-session --cap-drop ALL
      --hostname loopback-isolated --clearenv
      --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin
      --symlink usr/lib /lib --symlink usr/lib64 /lib64
      --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run --tmpfs /sys
      --dir /home --bind "$scratch/home" /home/loopback-test
      --ro-bind "$scratch/etc" /etc
      --dir /work --bind "$scratch/source" /work/source --bind "$scratch/blocked-commands.log" /guard-log --ro-bind "$scratch/guards" /guards
      --ro-bind "$venv" /deps
      --setenv HOME /home/loopback-test --setenv USER loopback-test --setenv LOGNAME loopback-test
      --setenv SHELL /bin/bash --setenv PATH /guards:/deps/bin:/node-bin:/usr/local/bin:/usr/bin:/bin
      --setenv XDG_CONFIG_HOME /home/loopback-test/.config
      --setenv XDG_DATA_HOME /home/loopback-test/.local/share
      --setenv XDG_CACHE_HOME /home/loopback-test/.cache
      --setenv LOOPBACK_SERVICE_MANAGER none --setenv PYTHONDONTWRITEBYTECODE 1
      --setenv HOST_NET_NS "$(readlink /proc/self/ns/net)"
      --chdir /work/source)
if [[ "$python_base" == /opt/hostedtoolcache/Python/* ]]; then
  args+=(--ro-bind "$python_base" "$python_base")
fi
if [[ -n "$wheelhouse" ]]; then
  args+=(--dir /wheels --setenv PIP_NO_INDEX 1 --setenv PIP_FIND_LINKS /wheels)
  for wheel in "$wheelhouse"/*.whl; do
    [[ -f "$wheel" && ! -L "$wheel" ]] || exit 2
    args+=(--ro-bind "$wheel" "/wheels/${wheel##*/}")
  done
fi
if [[ -n "$browser_deps" ]]; then
  [[ -d "$browser_deps/venv/lib" && -d "$browser_deps/browsers" ]] || exit 2
  browser_packages=$(find "$browser_deps/venv/lib" -mindepth 2 -maxdepth 2 -type d -name site-packages -print -quit)
  [[ -n "$browser_packages" ]] || exit 2
  args+=(--ro-bind "$browser_packages" /browser-packages --ro-bind "$browser_deps/browsers" /browsers
         --setenv PYTHONPATH /browser-packages --setenv PLAYWRIGHT_BROWSERS_PATH /browsers
         --tmpfs /dev/shm)
  if [[ -d /etc/fonts ]]; then
    args+=(--ro-bind /etc/fonts /browser-fonts --setenv FONTCONFIG_PATH /browser-fonts)
  fi
fi
if [[ -n "$automation_deps" ]]; then
  # The usual ssh guard remains on PATH. The dedicated acceptance case
  # explicitly selects the isolated client after pinning the fixture host.
  browser_bin=$(find "$browser_deps/browsers" -type f -name chrome-headless-shell -executable -print -quit)
  [[ -n "$browser_bin" ]] || exit 2
  args+=(--ro-bind "$automation_deps/python" /fixture-python
         --ro-bind "$automation_deps/desktop" /fixture-desktop
         --dir /fixture-tools --ro-bind "$automation_deps/agent-browser" /fixture-tools/agent-browser
         --dir /fixture-ssh --ro-bind /usr/bin/ssh /fixture-ssh/ssh
         --setenv PYTHONPATH /fixture-python:/browser-packages
         --setenv PATH /guards:/deps/bin:/node-bin:/fixture-tools:/fixture-desktop/usr/bin:/usr/local/bin:/usr/bin:/bin
         --setenv LD_LIBRARY_PATH "/fixture-desktop/usr/lib/$(uname -m)-linux-gnu"
         --setenv IMLIB2_LOADER_PATH "/fixture-desktop/usr/lib/$(uname -m)-linux-gnu/imlib2/loaders"
         --setenv XDG_DATA_DIRS /fixture-desktop/usr/share:/usr/share
         --setenv AGENT_BROWSER_EXECUTABLE_PATH "/browsers/${browser_bin#"$browser_deps/browsers/"}"
         --setenv LOOPBACK_AUTOMATION_FIXTURES 1)
fi
if [[ -n "$evidence" ]]; then
  args+=(--bind "$evidence" /evidence)
fi
if [[ -n "$node" ]]; then
  [[ -x "$node" ]] || exit 2
  args+=(--dir /node-bin --ro-bind "$node" /node-bin/node)
fi
for name in tailscale tailscaled cloudflared ngrok warp-cli systemctl loginctl service sudo doas launchctl ssh scp sftp ssh-keyscan sshpass docker podman aws oci gcloud busctl dbus-send; do
  ln -s blocked "$scratch/guards/$name"
  for prefix in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin; do
    if [[ -f "$prefix/$name" && ! -L "$prefix/$name" ]]; then
      args+=(--ro-bind "$scratch/guards/blocked" "$prefix/$name")
    fi
  done
done
# Prove the actual execution boundary before loading any repository code.
bwrap "${args[@]}" -- /deps/bin/python -I -c '
import os, pathlib, pwd, socket, subprocess
assert os.readlink("/proc/self/ns/net") != os.environ["HOST_NET_NS"]
assert os.getuid() != 0 and pwd.getpwuid(os.getuid()).pw_dir == "/home/loopback-test"
assert list(pathlib.Path("/home").iterdir()) == [pathlib.Path("/home/loopback-test")]
assert not list(pathlib.Path("/run").iterdir())
assert set(pathlib.Path("/proc/net/dev").read_text().splitlines()[i].split(":")[0].strip() for i in range(2, len(pathlib.Path("/proc/net/dev").read_text().splitlines()))) == {"lo"}
assert not any(k in os.environ for k in ("SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "SUDO_USER", "AWS_ACCESS_KEY_ID"))
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    with socket.socket() as unrelated:
        unrelated.settimeout(.5)
        assert unrelated.connect_ex(("192.0.2.1", 443)) != 0
assert subprocess.run(["tailscale", "funnel", "443"]).returncode == 126
if pathlib.Path("/usr/bin/tailscale").exists():
    assert subprocess.run(["/usr/bin/tailscale", "funnel", "443"]).returncode == 126
print("PASS isolated namespace, account, socket and provider guard checks")
'
: > "$scratch/blocked-commands.log"
set +e
bwrap "${args[@]}" -- "$@"
result=$?
set -e
if [[ -s "$scratch/blocked-commands.log" ]]; then
  echo "Blocked host commands during test (names only):" >&2
  sort "$scratch/blocked-commands.log" | uniq -c >&2
fi
exit "$result"
