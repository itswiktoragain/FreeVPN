# FreeVPN 1.1

The bundled-engine update, by Wiktor Laskowski. No separate OpenVPN installation is required on supported operating systems. Windows packaging uses the exact official OpenVPN 2.7.9 source release, with its published SHA-256 digest, and tests signed driver provisioning in CI. The elevated Windows helper now uses native Authenticode trust verification, TAP adapter enumeration, process inspection and route lookup instead of depending on PowerShell modules. Frozen-app DLL search paths are isolated from external programs. The redesigned local HTML interface uses the same accent (#1d6982) and separate networking engine on Linux, Windows and macOS.

## Downloads
- Windows x64: Setup EXE (recommended), or portable ZIP. The official signed OpenVPN Community engine/TAP-Windows6 MSI is bundled and automatically installed by Setup or on first connection. WebView2 Runtime is still needed if absent. The native WFP firewall is experimental.
- macOS Apple Silicon (`arm64`) and Intel (`x64`): DMG or app ZIP. OpenVPN and its non-system libraries are bundled; no separate installation or Homebrew required. Uses the system WKWebView. Native PF/DNS changes are experimental. The application is ad-hoc signed, not Apple-notarized.
- Ubuntu 24.04/Linux Mint 22.x compatible x86-64: DEB package with a private OpenVPN executable, imported WireGuard profiles and the existing nftables guard; no external OpenVPN package dependency.
- Source, engine provenance/source archives and SHA-256 checksums are included. Windows driver provisioning, macOS engine bundling and Linux runtime tests run in CI; live tunnels and real-device firewall behavior remain experimental.

Modern OpenVPN encryption defaults to AEAD/TLS 1.2+, with no automatic downgrade; some VPN Gate relays may reject it. Password Watch uses Pwned Passwords without an API key, saves the full SHA-1 fingerprint only in the OS credential vault, and can schedule checks while logged in. Neither VPN relay availability nor password database completeness is guaranteed.

**Security preview:** No independent audit or real-device validation of the Windows/macOS firewall, DNS, IPv6, keyring, scheduler or VPN connections has been performed. Test on a disposable device before relying on network guards. Windows WFP can leave persistent filters after a crash/reboot; macOS PF can interrupt existing connections and changes DNS while connected. Explicitly disconnect/unlock before upgrading or uninstalling. Follow recovery instructions in README. WireGuard profile import is Linux-only in this release. Volunteer VPN Gate relay operators can inspect unencrypted traffic after it leaves their relay.

Version identifiers: release `v1.1`, Debian package `freevpn`, Windows installer AppId `FreeVPN` (unchanged from 1.0), macOS bundle identifier `com.freevpn.desktop`.
