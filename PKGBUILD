# Maintainer: gloomydog <you@example.com>
# A VCS package that builds netviz from the GitHub main branch.
# Replace the url/source with your repository, then publish to the AUR as `netviz-git`.
pkgname=netviz-git
pkgver=r1
pkgrel=1
pkgdesc="Native network status visualizer (WiFi, throughput, IP, DNS, VPN, firewall, ad blocking)"
arch=('x86_64')
url="https://github.com/gloomydog/netviz"
license=('MIT')
depends=('qt6-base' 'networkmanager-qt' 'networkmanager' 'systemd')
makedepends=('cmake' 'extra-cmake-modules' 'git')
optdepends=('konsole: terminal used by the click-to-verify feature'
            'iw: detailed WiFi link info (bitrate/signal)'
            'nftables: firewall ruleset inspection'
            'adguardhome: DNS-level ad blocking upstream')
provides=('netviz')
conflicts=('netviz')
source=("git+https://github.com/gloomydog/netviz.git")
sha256sums=('SKIP')

pkgver() {
  cd "$srcdir/netviz"
  printf "r%s.%s" "$(git rev-list --count HEAD)" "$(git rev-parse --short HEAD)"
}

build() {
  cmake -B build -S "$srcdir/netviz" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr
  cmake --build build
}

package() {
  DESTDIR="$pkgdir" cmake --install build
  install -Dm644 "$srcdir/netviz/LICENSE" \
    "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
