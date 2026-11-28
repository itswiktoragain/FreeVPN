#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="${1:-$(pwd)/freevpn_1.0_all.deb}"
root=$(mktemp -d)
chmod 755 "$root"
trap 'rm -rf "$root"' EXIT
install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/freevpn/ui" "$root/usr/share/applications" "$root/usr/share/icons/hicolor/scalable/apps" "$root/usr/lib/systemd/user" "$root/usr/share/doc/freevpn"
install -m 644 packaging/control "$root/DEBIAN/control"
install -m 755 packaging/freevpn "$root/usr/bin/freevpn"
install -m 755 freevpn-helper "$root/usr/lib/freevpn/freevpn-helper"
install -m 644 app.py core.py "$root/usr/lib/freevpn/"
install -m 644 ui/index.html ui/style.css ui/app.js "$root/usr/lib/freevpn/ui/"
install -m 644 packaging/freevpn.desktop "$root/usr/share/applications/freevpn.desktop"
install -m 644 packaging/freevpn.svg "$root/usr/share/icons/hicolor/scalable/apps/freevpn.svg"
install -m 644 packaging/freevpn-watch.service packaging/freevpn-watch.timer "$root/usr/lib/systemd/user/"
install -m 644 README.md "$root/usr/share/doc/freevpn/README.md"
dpkg-deb --root-owner-group --build "$root" "$out"
