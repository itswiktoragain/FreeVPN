#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
stage="$root/build/engine-linux"
mkdir -p "$stage" "$root/release"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
apt-get download openvpn
packages=(openvpn_*.deb)
test "${#packages[@]}" = 1
pkg="${packages[0]}"
dpkg-deb -x "$pkg" extracted
ver=$(dpkg-deb -f "$pkg" Version)
arch=$(dpkg-deb -f "$pkg" Architecture)
case "$ver" in 2.6.*|2.7.*|2.8.*|2.9.*|2.[1-9][0-9].*) ;; *) echo "Unsupported OpenVPN version: $ver"; exit 1;; esac
install -m 755 extracted/usr/sbin/openvpn "$stage/openvpn"
install -m 644 extracted/usr/share/doc/openvpn/copyright "$stage/copyright"
printf '%s\n' "$ver" > "$stage/version.txt"
printf '%s\n' "$arch" > "$stage/architecture.txt"
dpkg-deb -f "$pkg" Depends > "$stage/depends.txt"
! grep -Eq '(^|[ ,])openvpn([ ,(]|$)' "$stage/depends.txt"
# Preserve the exact corresponding Ubuntu source package for redistribution.
mkdir source
cd source
apt-get source --download-only "openvpn=$ver"
tar -czf "$root/release/FreeVPN-OpenVPN-Linux-source.tar.gz" .
"$stage/openvpn" --version
if ldd "$stage/openvpn" | grep 'not found'; then exit 1; fi
