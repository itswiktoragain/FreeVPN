# FreeVPN 1.0

The first public release, by Wiktor Laskowski. The redesigned local HTML interface uses the same accent (#1d6982) and separate networking engine on Linux, Windows and macOS.

## Downloads
- Windows x64: Setup EXE (recommended), or portable ZIP. Install OpenVPN Community 2.6+ including TAP-Windows6, and the Microsoft Edge WebView2 Runtime if it is absent. The native WFP firewall is experimental.
- macOS Apple Silicon (`arm64`) and Intel (`x64`): DMG or app ZIP. Install OpenVPN 2.6+ (for example via Homebrew). Uses the system WKWebView. Native PF/DNS changes are experimental. The application is ad-hoc signed, not Apple-notarized.
- Debian/Ubuntu/Linux Mint: DEB package. Linux offers OpenVPN, imported WireGuard profiles and the existing nftables guard.
- Source and SHA-256 checksums are included.

Modern OpenVPN encryption defaults to AEAD/TLS 1.2+, with no automatic downgrade; some VPN Gate relays may reject it. Password Watch uses Pwned Passwords without an API key, saves the full SHA-1 fingerprint only in the OS credential vault, and can schedule checks while logged in. Neither VPN relay availability nor password database completeness is guaranteed.

**Security preview:** No independent audit or real-device validation of the Windows/macOS firewall, DNS, IPv6, keyring, scheduler or VPN connections has been performed. Test on a disposable device before relying on network guards. Windows WFP can leave persistent filters after a crash/reboot; macOS PF can interrupt existing connections and changes DNS while connected. Explicitly disconnect/unlock before upgrading or uninstalling. Follow recovery instructions in README. WireGuard profile import is Linux-only in this release. Volunteer VPN Gate relay operators can inspect unencrypted traffic after it leaves their relay.

Version identifiers: release `v1.0`, Debian package `freevpn`, Windows installer AppId `FreeVPN` (first installer, no previous MSI upgrade GUID), macOS bundle identifier `com.freevpn.desktop`.
