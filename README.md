# netviz

A native network-status visualizer for Arch Linux / KDE. It shows WiFi, real
throughput, IPv4/IPv6, DNS (with DoT/DNSSEC), VPN, firewall, and DNS-level ad
blocking in a single window. Everything is read straight from native APIs —
**no external commands** (`ip` / `nmcli` / `iw` / `resolvectl`) are spawned to
gather data, so it stays fast and locale-independent.

![screenshot](docs/screenshot.png)

## Features

- **Connection** — SSID, signal strength, negotiated link rate (via NetworkManager)
- **Throughput** — live down/up with a sparkline (kernel byte counters)
- **IP** — local IPv4/IPv6, and optional public IPv4/IPv6
- **DNS** — servers in use, current server, DoT / DNSSEC, local-resolver hint
- **VPN** — active tunnels (tun/wg/tailscale/… and NetworkManager VPNs)
- **Firewall** — firewalld / ufw / nftables / iptables service state
- **Ad blocking** — DNS-level probe against known ad domains
- **Click to verify** — clicking a card opens a terminal running the equivalent
  CLI check, so you can confirm the GUI against the real thing

## How it works

Each card reads from the layer that actually owns the information:

| Card         | Source |
|--------------|--------|
| WiFi         | NetworkManagerQt (libnm) |
| VPN          | NetworkManagerQt + QNetworkInterface (interface-name match) |
| Local IP     | QNetworkInterface |
| Throughput   | `/sys/class/net/<if>/statistics` (counter deltas) |
| DNS          | systemd-resolved D-Bus (`org.freedesktop.resolve1`) |
| Firewall     | systemd D-Bus (unit `ActiveState`) |
| Ad blocking  | `getaddrinfo()` (same path apps use) |
| Public IP    | QtNetwork (`ipv4/ipv6.icanhazip.com`) |

## Requirements

- An Arch-based system using **NetworkManager** and **systemd-resolved**
- `qt6-base`, `networkmanager-qt`
- Build: `cmake`, `extra-cmake-modules`, `gcc`
- Optional at runtime: `iw` (WiFi link details), `nftables` (ruleset view),
  a terminal emulator such as `konsole` (click-to-verify), and a DNS-level
  blocker like AdGuard Home or Pi-hole

## Build

```bash
sudo pacman -S --needed qt6-base networkmanager-qt cmake extra-cmake-modules gcc
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
./build/netviz
```

Install system-wide:

```bash
sudo cmake --install build
```

## Install (AUR)

A VCS `PKGBUILD` is included. Once the repo is public:

```bash
makepkg -si          # from a checkout containing the PKGBUILD
# or publish it to the AUR as `netviz-git` and: yay -S netviz-git
```

## Usage

- Run `netviz`. Cards refresh on the interval set in the toolbar (default 2s).
- Toggle **Public IP** to fetch your external IPv4/IPv6 (off by default).
- **Click any card** (except Throughput) to open a terminal running the matching
  check — e.g. the DNS card runs `resolvectl status`, the ad-block card runs
  `getent hosts …`, the exact path the app itself uses.

## Limitations

- **Ad blocking** is detected at the DNS level only. Browser extensions such as
  uBlock Origin cannot be detected this way.
- **Firewall** detection is based on systemd service state. Rules loaded manually
  (without a managing service) can't be seen here, because reading the nftables
  ruleset over netlink requires root.
- **DoT/DNSSEC** reflects the *systemd-resolved* level. If you run a local
  resolver (AdGuard Home, dnscrypt-proxy, Pi-hole), the encryption to the real
  upstream happens inside that resolver and is invisible to the OS, so the badge
  will read off even though your traffic is still encrypted upstream.
- Targets the **NetworkManager + systemd-resolved** stack. On other setups
  (systemd-networkd, plain resolvconf) some cards degrade to "N/A" or fall back
  to `/etc/resolv.conf`.

## License

MIT — see [LICENSE](LICENSE).
