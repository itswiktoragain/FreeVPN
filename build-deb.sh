#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="${1:-$(pwd)/freevpn_1.4_amd64.deb}"
engine="${FREEVPN_ENGINE_DIR:-$(pwd)/build/engine-linux}"
[ -x "$engine/openvpn" ] && [ -s "$engine/depends.txt" ] && [ -s "$engine/architecture.txt" ] || { echo "Stage the Linux VPN engine first: bash packaging/stage-linux-engine.sh" >&2; exit 1; }
root=$(mktemp -d)
chmod 755 "$root"
trap 'rm -rf "$root"' EXIT
install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/freevpn/ui" "$root/usr/share/applications" "$root/usr/share/icons/hicolor/scalable/apps" "$root/usr/lib/systemd/user" "$root/usr/share/doc/freevpn"
sed -e "s/^Architecture:.*/Architecture: $(cat "$engine/architecture.txt")/" -e "s/^Depends:.*/&, $(cat "$engine/depends.txt")/" packaging/control > "$root/DEBIAN/control"
install -d "$root/usr/lib/freevpn/engine" "$root/usr/share/doc/freevpn/openvpn"
install -m 755 "$engine/openvpn" "$root/usr/lib/freevpn/engine/openvpn"
install -m 644 "$engine/copyright" "$engine/version.txt" "$root/usr/share/doc/freevpn/openvpn/"
install -m 755 packaging/freevpn "$root/usr/bin/freevpn"
install -m 755 freevpn-helper "$root/usr/lib/freevpn/freevpn-helper"
install -m 644 app.py core.py updater.py "$root/usr/lib/freevpn/"
install -m 644 ui/index.html ui/style.css ui/app.js "$root/usr/lib/freevpn/ui/"
install -m 644 packaging/freevpn.desktop "$root/usr/share/applications/freevpn.desktop"
install -m 644 packaging/freevpn.svg "$root/usr/share/icons/hicolor/scalable/apps/freevpn.svg"
install -m 644 packaging/freevpn-watch.service packaging/freevpn-watch.timer "$root/usr/lib/systemd/user/"
install -m 644 README.md "$root/usr/share/doc/freevpn/README.md"
dpkg-deb --root-owner-group --build "$root" "$out"
