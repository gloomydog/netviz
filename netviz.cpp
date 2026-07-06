// netviz.cpp — Network status visualizer for Arch Linux (C++/Qt6, native APIs)
//
// All data is obtained through native APIs; no external commands
// (ip / nmcli / iw / resolvectl) are invoked to gather data.
//   WiFi (SSID / BSSID / band / channel / signal / link rate) ... NetworkManagerQt (libnm)
//   Device state, VPN                                          ... NetworkManagerQt + QNetworkInterface
//   Local IPv4 / IPv6                                          ... QNetworkInterface
//   Throughput                                                ... /sys/class/net/*/statistics
//   Reachability / latency                                    ... POSIX non-blocking TCP connect
//   DNS servers / DoT / DNSSEC                                 ... systemd-resolved D-Bus (resolve1)
//   Firewall                                                  ... systemd D-Bus (unit ActiveState)
//   Ad blocking (DNS-level)                                   ... getaddrinfo()
//   Public IP                                                 ... QtNetwork (ipv4/ipv6.icanhazip.com)
//
// Build: see CMakeLists.txt
//   sudo pacman -S --needed qt6-base networkmanager-qt cmake extra-cmake-modules gcc
//   cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build && ./build/netviz

#include <QApplication>
#include <QWidget>
#include <QFrame>
#include <QLabel>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QFormLayout>
#include <QProgressBar>
#include <QPushButton>
#include <QCheckBox>
#include <QDoubleSpinBox>
#include <QScrollArea>
#include <QSizePolicy>
#include <QTimer>
#include <QElapsedTimer>
#include <QPainter>
#include <QPolygonF>
#include <QPointF>
#include <QNetworkInterface>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>
#include <QFile>
#include <QRegularExpression>
#include <QHostAddress>
#include <QtEndian>
#include <QDateTime>
#include <QDBusInterface>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusReply>
#include <QDBusObjectPath>
#include <QDBusMetaType>
#include <QVariant>
#include <QVariantMap>
#include <QFutureWatcher>
#include <QtConcurrent>
#include <QStringList>
#include <QProcess>
#include <QStandardPaths>
#include <QMouseEvent>

#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/Device>
#include <NetworkManagerQt/WirelessDevice>
#include <NetworkManagerQt/AccessPoint>
#include <NetworkManagerQt/ActiveConnection>

#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstring>
#include <deque>

// ---------------------------------------------------------------------------
// Palette / style
// ---------------------------------------------------------------------------
static const QString GREEN = "#4ade80", AMBER = "#fbbf24", RED = "#f87171",
GRAY = "#6b7280", ACCENT = "#7dd3fc";

static const char *STYLE = R"(
QWidget { background:#1a1b26; color:#e6e6ef; font-size:13px; }
#card { background:#24263a; border:1px solid #2f3350; border-radius:12px; }
#card:hover { border-color:#3a3f63; }
#cardTitle { font-size:14px; font-weight:600; }
#caption { color:#8b90a8; }
#big { font-size:20px; font-weight:600; }
#note { color:#8b90a8; font-size:11px; }
#hdr { font-size:18px; font-weight:700; }
QProgressBar { background:#1a1b26; border:none; border-radius:5px; height:12px;
               text-align:center; color:#cfd3e6; font-size:10px; }
QProgressBar::chunk { border-radius:5px; }
QPushButton { background:#2f3350; border:none; border-radius:8px; padding:6px 14px; }
QPushButton:hover { background:#3a3f63; }
QDoubleSpinBox { background:#1a1b26; border:1px solid #2f3350; border-radius:6px; padding:2px 6px; }
QCheckBox { color:#cfd3e6; }
QScrollArea { border:none; }
)";

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------
struct WifiInfo { bool connected=false; QString iface, ssid, bssid; int signal=-1; int bitrateKbps=0; uint freqMhz=0; };
struct EthInfo  { bool connected=false; QString iface; };
struct DnsInfo  { QStringList servers; QString current, source; bool dot=false, dnssec=false; bool localResolver=false; };
struct VpnInfo  { bool active=false; QStringList ifaces, names; };
struct FwInfo   { bool known=true; bool active=false; QString name; };
struct Probes   { QString gw; int gwMs=-1, netMs=-1, dnsMs=-1; };

struct NetInfo {
    WifiInfo wifi; EthInfo eth; DnsInfo dns; VpnInfo vpn; FwInfo fw; Probes probes;
    QStringList v4local, v6local;
    QString pubV4, pubV6, gw;
    QString primary;
    double down=0.0, up=0.0;     // bytes/s
    int blocked=0, total=3;      // ad blocking
    qint64 ts=0;
};

struct AdblockRes { int blocked=0; int total=3; };

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------
static QString humanBytesRate(double bps) {
    static const char *u[] = {"B/s","KB/s","MB/s","GB/s","TB/s"};
    double v = bps; int i = 0;
    while (v >= 1024.0 && i < 4) { v /= 1024.0; ++i; }
    return QString::number(v, 'f', 1) + " " + u[i];
}

static quint64 readCounter(const QString &iface, const char *which) {
    if (iface.isEmpty()) return 0;
    QFile f(QString("/sys/class/net/%1/statistics/%2").arg(iface, which));
    if (!f.open(QIODevice::ReadOnly)) return 0;
    return f.readAll().trimmed().toULongLong();
}

// Derive a "2.4 GHz · ch 6" style label from an AP frequency in MHz.
static QString wifiBandChannel(uint mhz) {
    if (mhz == 0) return {};
    QString band; int ch;
    if (mhz < 2500)        { band = "2.4 GHz"; ch = (mhz == 2484) ? 14 : (int(mhz) - 2407) / 5; }
    else if (mhz >= 5925)  { band = "6 GHz";   ch = (int(mhz) - 5950) / 5; }
    else                   { band = "5 GHz";   ch = (int(mhz) - 5000) / 5; }
    return QString("%1 · ch %2").arg(band).arg(ch);
}

// Default IPv4 gateway from /proc/net/route (Gateway field is little-endian hex).
static QString defaultGateway4() {
    QFile f("/proc/net/route");
    if (!f.open(QIODevice::ReadOnly)) return {};
    const QList<QByteArray> lines = f.readAll().split('\n');
    for (int i = 1; i < lines.size(); ++i) {
        const QList<QByteArray> c = QByteArray(lines[i]).simplified().split(' ');
        if (c.size() < 3) continue;
        if (c[1] == "00000000") {                 // destination 0.0.0.0 == default route
            bool ok = false;
            quint32 g = c[2].toUInt(&ok, 16);
            if (!ok || g == 0) continue;
            return QString("%1.%2.%3.%4")
            .arg(g & 0xff).arg((g >> 8) & 0xff).arg((g >> 16) & 0xff).arg((g >> 24) & 0xff);
        }
    }
    return {};
}

// Non-blocking TCP connect timing (unprivileged). A refused connection (RST)
// still proves the host is reachable, so it counts as a successful probe.
static int tcpPingMs(const QString &host, int port, int timeoutMs = 1000) {
    struct addrinfo hints; memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    const QByteArray portStr = QByteArray::number(port);
    struct addrinfo *res = nullptr;
    if (getaddrinfo(host.toUtf8().constData(), portStr.constData(), &hints, &res) != 0)
        return -1;
    int result = -1;
    for (auto *p = res; p; p = p->ai_next) {
        int fd = ::socket(p->ai_family, p->ai_socktype | SOCK_NONBLOCK, p->ai_protocol);
        if (fd < 0) continue;
        QElapsedTimer t; t.start();
        int rc = ::connect(fd, p->ai_addr, p->ai_addrlen);
        if (rc == 0) { result = int(t.elapsed()); ::close(fd); break; }
        if (errno == EINPROGRESS) {
            struct pollfd pfd; pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
            if (::poll(&pfd, 1, timeoutMs) > 0) {
                int err = 0; socklen_t len = sizeof(err);
                ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len);
                if (err == 0 || err == ECONNREFUSED) { result = int(t.elapsed()); ::close(fd); break; }
            }
        } else if (errno == ECONNREFUSED) {
            result = int(t.elapsed()); ::close(fd); break;
        }
        ::close(fd);
    }
    freeaddrinfo(res);
    return result;
}

// Time a system name resolution (reflects the resolver / cache / path).
static int dnsResolveMs() {
    struct addrinfo hints; memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    QElapsedTimer t; t.start();
    int rc = getaddrinfo("cloudflare.com", nullptr, &hints, &res);
    int ms = int(t.elapsed());
    if (res) freeaddrinfo(res);
    return rc == 0 ? ms : -1;
}

// Runs on a worker thread: gateway + internet reachability and DNS latency.
static Probes runProbes() {
    Probes p;
    p.gw = defaultGateway4();
    if (!p.gw.isEmpty()) p.gwMs = tcpPingMs(p.gw, 80, 800);
    p.netMs = tcpPingMs("1.1.1.1", 443, 1000);
    p.dnsMs = dnsResolveMs();
    return p;
}

// Convert systemd-resolved's (family, addr bytes) into a printable string.
static QString addrToString(int family, const QByteArray &addr) {
    if (family == AF_INET && addr.size() == 4) {
        quint32 v; memcpy(&v, addr.constData(), 4);
        return QHostAddress(qFromBigEndian(v)).toString();
    }
    if (family == AF_INET6 && addr.size() == 16) {
        Q_IPV6ADDR a6; memcpy(a6.c, addr.constData(), 16);
        return QHostAddress(a6).toString();
    }
    return {};
}

// systemd-resolved address tuple (iiay) = [ifindex, family, addr bytes].
// Let QtDBus map the inner ay to QByteArray to avoid manual boundary bugs.
struct ResolvedAddress { int ifindex = 0; int family = 0; QByteArray address; };
Q_DECLARE_METATYPE(ResolvedAddress)

QDBusArgument &operator<<(QDBusArgument &arg, const ResolvedAddress &a) {
    arg.beginStructure();
    arg << a.ifindex << a.family << a.address;
    arg.endStructure();
    return arg;
}
const QDBusArgument &operator>>(const QDBusArgument &arg, ResolvedAddress &a) {
    arg.beginStructure();
    arg >> a.ifindex >> a.family >> a.address;
    arg.endStructure();
    return arg;
}

static QStringList parseResolvedAddrs(const QVariant &v) {
    QStringList out;
    if (!v.canConvert<QDBusArgument>()) return out;
    QDBusArgument arg = v.value<QDBusArgument>();
    QList<ResolvedAddress> list;
    arg >> list;
    for (const ResolvedAddress &a : list) {
        const QString s = addrToString(a.family, a.address);
        if (!s.isEmpty()) out << s;
    }
    return out;
}

static QString parseResolvedOne(const QVariant &v) {
    if (!v.canConvert<QDBusArgument>()) return {};
    QDBusArgument arg = v.value<QDBusArgument>();
    ResolvedAddress a;
    arg >> a;
    return addrToString(a.family, a.address);
}

static DnsInfo collectDnsResolved() {
    DnsInfo d;
    QDBusInterface props("org.freedesktop.resolve1", "/org/freedesktop/resolve1",
                         "org.freedesktop.DBus.Properties",
                         QDBusConnection::systemBus());
    if (props.isValid()) {
        QDBusReply<QVariantMap> reply =
        props.call("GetAll", "org.freedesktop.resolve1.Manager");
        if (reply.isValid()) {
            const QVariantMap m = reply.value();
            d.servers = parseResolvedAddrs(m.value("DNS"));
            d.current = parseResolvedOne(m.value("CurrentDNSServer"));
            const QString dot = m.value("DNSOverTLS").toString();
            const QString sec = m.value("DNSSEC").toString();
            // Note: this reflects the *global* resolved setting.
            d.dot = (dot == "yes" || dot == "opportunistic");
            d.dnssec = (sec == "yes" || sec == "allow-downgrade");
            d.source = "systemd-resolved";
        }
    }
    if (d.servers.isEmpty()) {  // fallback: /etc/resolv.conf
        QFile f("/etc/resolv.conf");
        if (f.open(QIODevice::ReadOnly)) {
            for (const QByteArray &raw : f.readAll().split('\n')) {
                const QString line = QString::fromUtf8(raw).trimmed();
                if (line.startsWith("nameserver")) {
                    const QStringList p = line.split(QRegularExpression("\\s+"));
                    if (p.size() >= 2) d.servers << p[1];
                }
            }
        }
        if (d.source.isEmpty()) d.source = "/etc/resolv.conf";
    }
    // De-duplicate while preserving order.
    QStringList uniq;
    for (const QString &s : d.servers)
        if (!uniq.contains(s)) uniq << s;
        d.servers = uniq;
    for (const QString &s : d.servers) {
        if ((s.startsWith("127.") && s != "127.0.0.53") || s == "::1")
            d.localResolver = true;
    }
    return d;
}

// Firewall detection via systemd unit ActiveState (unprivileged, no shelling out).
// Limitation: rules loaded manually (without a managing service) can't be seen
// here because reading the nftables ruleset over netlink needs root.
static FwInfo collectFirewall() {
    FwInfo fw;
    QDBusInterface sysd("org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                        "org.freedesktop.systemd1.Manager",
                        QDBusConnection::systemBus());
    if (!sysd.isValid()) { fw.known = false; return fw; }

    struct Cand { const char *unit; const char *label; };
    static const Cand cands[] = {
        {"firewalld.service", "firewalld"},
        {"ufw.service",       "ufw"},
        {"nftables.service",  "nftables"},
        {"iptables.service",  "iptables"},
    };
    for (const Cand &c : cands) {
        QDBusReply<QDBusObjectPath> unit = sysd.call("GetUnit", QString(c.unit));
        if (!unit.isValid()) continue;
        QDBusInterface u("org.freedesktop.systemd1", unit.value().path(),
                         "org.freedesktop.systemd1.Unit",
                         QDBusConnection::systemBus());
        if (u.property("ActiveState").toString() == "active") {
            fw.active = true; fw.name = c.label; break;
        }
    }
    return fw;
}

// DNS-level ad blocking probe. Runs on a worker thread.
static AdblockRes checkAdblock() {
    static const char *domains[] = {"doubleclick.net", "googleadservices.com", "track.adform.net"};
    AdblockRes r; r.total = 3;
    for (const char *dom : domains) {
        struct addrinfo hints; memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *res = nullptr;
        int rc = getaddrinfo(dom, nullptr, &hints, &res);
        if (rc != 0) { r.blocked++; continue; }
        bool nulled = false;
        for (auto *p = res; p; p = p->ai_next) {
            char buf[INET6_ADDRSTRLEN] = {0};
            if (p->ai_family == AF_INET)
                inet_ntop(AF_INET, &((sockaddr_in*)p->ai_addr)->sin_addr, buf, sizeof(buf));
            else if (p->ai_family == AF_INET6)
                inet_ntop(AF_INET6, &((sockaddr_in6*)p->ai_addr)->sin6_addr, buf, sizeof(buf));
            else continue;
            const QString ip = QString::fromLatin1(buf);
            if (ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::" || ip == "::1") nulled = true;
        }
        freeaddrinfo(res);
        if (nulled) r.blocked++;
    }
    return r;
}

// ---------------------------------------------------------------------------
// Sparkline
// ---------------------------------------------------------------------------
class Sparkline : public QWidget {
public:
    explicit Sparkline(int n = 64, QWidget *parent = nullptr)
    : QWidget(parent), data(n, 0.0) {
        setMinimumHeight(46);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    }
    void push(double v) {
        data.push_back(v);
        while ((int)data.size() > cap) data.pop_front();
        update();
    }
protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const int w = width(), h = height();
        const int n = (int)data.size();
        if (n < 2) return;
        double peak = 1.0;
        for (double v : data) peak = std::max(peak, v);
        const double step = double(w) / (n - 1);
        QVector<QPointF> pts;
        pts.reserve(n);
        for (int i = 0; i < n; ++i)
            pts.append(QPointF(i * step, h - (data[i] / peak) * (h - 6) - 3));
        QColor fill(ACCENT); fill.setAlpha(40);
        QVector<QPointF> poly = pts;
        poly.prepend(QPointF(0, h));
        poly.append(QPointF(w, h));
        p.setPen(Qt::NoPen);
        p.setBrush(fill);
        p.drawPolygon(QPolygonF(poly));
        QPen pen{QColor(ACCENT)}; pen.setWidth(2);
        p.setPen(pen);
        for (int i = 1; i < pts.size(); ++i)
            p.drawLine(pts[i - 1], pts[i]);
    }
private:
    std::deque<double> data;
    int cap = 64;
};

// ---------------------------------------------------------------------------
// Collector (runs on the main thread; ad blocking, probes and public IP async)
// ---------------------------------------------------------------------------
class Collector : public QObject {
    Q_OBJECT
public:
    bool checkPublic = false;

    explicit Collector(QObject *parent = nullptr) : QObject(parent) {
        nam = new QNetworkAccessManager(this);
        connect(&adblockWatcher, &QFutureWatcher<AdblockRes>::finished, this, [this] {
            adCache = adblockWatcher.result();
        });
        connect(&probesWatcher, &QFutureWatcher<Probes>::finished, this, [this] {
            probesCache = probesWatcher.result();
        });
    }

    NetInfo gather() {
        NetInfo n;
        collectFromNM(n);
        collectLocalAddrs(n);
        n.dns = collectDnsResolved();
        n.fw = fwCache;
        n.gw = defaultGateway4();
        n.probes = probesCache;
        n.primary = n.wifi.connected ? n.wifi.iface
        : (n.eth.connected ? n.eth.iface : QString());
        computeThroughput(n);
        n.blocked = adCache.blocked;
        n.total   = adCache.total;
        n.pubV4 = checkPublic ? pubV4 : QString();
        n.pubV6 = checkPublic ? pubV6 : QString();
        n.ts = QDateTime::currentSecsSinceEpoch();
        return n;
    }

    void refreshHeavy() {
        fwCache = collectFirewall();
        if (!adblockWatcher.isRunning())
            adblockWatcher.setFuture(QtConcurrent::run(&checkAdblock));
        if (!probesWatcher.isRunning())
            probesWatcher.setFuture(QtConcurrent::run(&runProbes));
        if (checkPublic) fetchPublicIp();
    }

private:
    void collectFromNM(NetInfo &n) {
        for (const NetworkManager::Device::Ptr &dev : NetworkManager::networkInterfaces()) {
            if (dev->state() != NetworkManager::Device::Activated) continue;
            if (dev->type() == NetworkManager::Device::Wifi) {
                auto *w = qobject_cast<NetworkManager::WirelessDevice*>(dev.data());
                if (w) {
                    n.wifi.connected = true;
                    n.wifi.iface = dev->interfaceName();
                    n.wifi.bitrateKbps = w->bitRate();
                    NetworkManager::AccessPoint::Ptr ap = w->activeAccessPoint();
                    if (ap) {
                        n.wifi.ssid = ap->ssid();
                        n.wifi.signal = ap->signalStrength();
                        n.wifi.bssid = ap->hardwareAddress();
                        n.wifi.freqMhz = ap->frequency();
                    }
                }
            } else if (dev->type() == NetworkManager::Device::Ethernet) {
                n.eth.connected = true;
                n.eth.iface = dev->interfaceName();
            }
        }
        for (const NetworkManager::ActiveConnection::Ptr &ac :
            NetworkManager::activeConnections()) {
            if (ac && ac->vpn()) { n.vpn.active = true; n.vpn.names << ac->id(); }
            }
    }

    void collectLocalAddrs(NetInfo &n) {
        static const QRegularExpression vpnRe(
            "^(tun|tap|wg|proton|nordlynx|mullvad|tailscale|zt|utun|pia|nord)");
        for (const QNetworkInterface &ni : QNetworkInterface::allInterfaces()) {
            const QString name = ni.name();
            if (name == "lo") continue;
            const bool up = ni.flags().testFlag(QNetworkInterface::IsUp);
            if (up && vpnRe.match(name).hasMatch()) {
                n.vpn.active = true;
                if (!n.vpn.ifaces.contains(name)) n.vpn.ifaces << name;
            }
            for (const QNetworkAddressEntry &e : ni.addressEntries()) {
                const QHostAddress a = e.ip();
                if (a.isLoopback() || a.isLinkLocal()) continue;
                if (a.protocol() == QAbstractSocket::IPv4Protocol) n.v4local << a.toString();
                else if (a.protocol() == QAbstractSocket::IPv6Protocol) n.v6local << a.toString();
            }
        }
    }

    void computeThroughput(NetInfo &n) {
        if (n.primary.isEmpty()) { prevIface.clear(); return; }
        const quint64 rx = readCounter(n.primary, "rx_bytes");
        const quint64 tx = readCounter(n.primary, "tx_bytes");
        const qint64 now = QDateTime::currentMSecsSinceEpoch();
        if (prevIface == n.primary && prevMs > 0) {
            const double dt = (now - prevMs) / 1000.0;
            if (dt > 0) {
                n.down = std::max(0.0, double(rx - prevRx) / dt);
                n.up   = std::max(0.0, double(tx - prevTx) / dt);
            }
        }
        prevIface = n.primary; prevRx = rx; prevTx = tx; prevMs = now;
    }

    void fetchPublicIp() {
        auto go = [this](const QString &url, bool v4) {
            QNetworkRequest req{QUrl(url)};
            req.setTransferTimeout(4000);
            QNetworkReply *r = nam->get(req);
            connect(r, &QNetworkReply::finished, this, [this, r, v4] {
                QString ip;
                if (r->error() == QNetworkReply::NoError)
                    ip = QString::fromUtf8(r->readAll()).trimmed();
                if (v4) pubV4 = ip; else pubV6 = ip;
                r->deleteLater();
            });
        };
        go("https://ipv4.icanhazip.com", true);
        go("https://ipv6.icanhazip.com", false);
    }

    QNetworkAccessManager *nam = nullptr;
    QFutureWatcher<AdblockRes> adblockWatcher;
    QFutureWatcher<Probes> probesWatcher;
    AdblockRes adCache;
    Probes probesCache;
    FwInfo fwCache;
    QString pubV4, pubV6;
    QString prevIface; quint64 prevRx = 0, prevTx = 0; qint64 prevMs = 0;
};

// ---------------------------------------------------------------------------
// Card
// ---------------------------------------------------------------------------
static QLabel *caption(const QString &t) {
    auto *l = new QLabel(t); l->setObjectName("caption"); return l;
}

// Launch a command in a terminal emulator and keep the window open afterwards.
static void launchInTerminal(const QString &command) {
    const QString script = command + "; echo; read -rp 'Press Enter to close... ' _";
    struct Term { const char *bin; QStringList pre; };
    static const QList<Term> terms = {
        {"konsole",        {"-e", "bash", "-c"}},
        {"kitty",          {"bash", "-c"}},
        {"alacritty",      {"-e", "bash", "-c"}},
        {"foot",           {"bash", "-c"}},
        {"wezterm",        {"start", "--", "bash", "-c"}},
        {"gnome-terminal", {"--", "bash", "-c"}},
        {"xterm",          {"-e", "bash", "-c"}},
    };
    for (const Term &t : terms) {
        const QString path = QStandardPaths::findExecutable(t.bin);
        if (path.isEmpty()) continue;
        QStringList args = t.pre;
        args << script;
        QProcess::startDetached(path, args);
        return;
    }
}

class Card : public QFrame {
public:
    explicit Card(const QString &title, QWidget *parent = nullptr) : QFrame(parent) {
        setObjectName("card");
        auto *root = new QVBoxLayout(this);
        root->setContentsMargins(16, 14, 16, 14);
        root->setSpacing(10);
        auto *head = new QHBoxLayout();
        dot = new QLabel("\u25CF");
        dot->setStyleSheet(QString("color:%1;font-size:13px;").arg(GRAY));
        auto *t = new QLabel(title); t->setObjectName("cardTitle");
        badge = new QLabel(""); badge->setVisible(false);
        head->addWidget(dot); head->addWidget(t); head->addStretch(); head->addWidget(badge);
        root->addLayout(head);
        body = new QVBoxLayout(); body->setSpacing(6);
        root->addLayout(body);
    }
    void setDot(const QString &c) { dot->setStyleSheet(QString("color:%1;font-size:13px;").arg(c)); }
    void setBadge(const QString &text, const QString &c = ACCENT) {
        if (text.isEmpty()) { badge->setVisible(false); return; }
        badge->setText(text);
        badge->setStyleSheet(QString("color:#0f1117;background:%1;border-radius:8px;"
        "padding:1px 8px;font-size:11px;font-weight:600;").arg(c));
        badge->setVisible(true);
    }
    void setCommand(const QString &c) {
        cmd = c;
        setCursor(Qt::PointingHandCursor);
        setToolTip("Click to run:\n" + c);
    }
    QVBoxLayout *body = nullptr;
protected:
    void mousePressEvent(QMouseEvent *e) override {
        if (!cmd.isEmpty() && e->button() == Qt::LeftButton)
            launchInTerminal(cmd);
        QFrame::mousePressEvent(e);
    }
private:
    QLabel *dot = nullptr, *badge = nullptr;
    QString cmd;
};

// ---------------------------------------------------------------------------
// Main window
// ---------------------------------------------------------------------------
class MainWindow : public QWidget {
    Q_OBJECT
public:
    MainWindow() {
        setWindowTitle("netviz — Network Status");
        setStyleSheet(STYLE);
        resize(760, 860);
        collector = new Collector(this);
        buildUi();

        timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, &MainWindow::tick);
        collector->refreshHeavy();
        tick();
        timer->start(int(spin->value() * 1000));
    }

private slots:
    void tick() {
        if (++cycle % 6 == 0) collector->refreshHeavy();
        apply(collector->gather());
    }

private:
    // Mask personally-identifying values when "Hide private" is on.
    QString mask(const QString &s) const {
        if (!hidePriv) return s;
        if (s.isEmpty() || s == "—" || s == "off") return s;
        return QString(6, QChar(0x2022));   // ••••••
    }

    void buildUi() {
        auto *outer = new QVBoxLayout(this);
        outer->setContentsMargins(16, 16, 16, 12);
        outer->setSpacing(12);

        auto *bar = new QHBoxLayout();
        auto *title = new QLabel("Network Status"); title->setObjectName("hdr");
        bar->addWidget(title); bar->addStretch();
        bar->addWidget(caption("Refresh"));
        spin = new QDoubleSpinBox();
        spin->setRange(1.0, 30.0); spin->setSingleStep(1.0); spin->setValue(2.0); spin->setSuffix(" s");
        connect(spin, &QDoubleSpinBox::valueChanged, this,
                [this](double v){ timer->start(int(v * 1000)); });
        bar->addWidget(spin);
        hide = new QCheckBox("Hide private");
        connect(hide, &QCheckBox::toggled, this, [this](bool on){ hidePriv = on; tick(); });
        bar->addWidget(hide);
        pub = new QCheckBox("Public IP");
        connect(pub, &QCheckBox::toggled, this, [this](bool on){
            collector->checkPublic = on;
            if (on) collector->refreshHeavy();
        });
            bar->addWidget(pub);
            auto *refresh = new QPushButton("Refresh now");
            connect(refresh, &QPushButton::clicked, this, [this]{ collector->refreshHeavy(); tick(); });
            bar->addWidget(refresh);
            outer->addLayout(bar);

            status = caption("Collecting…");
            outer->addWidget(status);
            auto *hint = new QLabel("Tip: click a card to run its check in a terminal");
            hint->setObjectName("note");
            outer->addWidget(hint);

            auto *scroll = new QScrollArea(); scroll->setWidgetResizable(true);
            auto *container = new QWidget();
            auto *grid = new QGridLayout(container);
            grid->setSpacing(12); grid->setContentsMargins(0, 0, 0, 0);
            scroll->setWidget(container);
            outer->addWidget(scroll, 1);

            buildCards(grid);
    }

    void buildCards(QGridLayout *grid) {
        // Connection
        cConn = new Card("Connection (WiFi / Wired)");
        auto *f1 = new QFormLayout(); f1->setSpacing(6);
        lConn = new QLabel("—"); lConn->setObjectName("big");
        lIface = new QLabel("—");
        lBssid = new QLabel("—");
        lBand = new QLabel("—");
        barSig = new QProgressBar(); barSig->setRange(0, 100);
        lRate = new QLabel("—");
        f1->addRow(lConn);
        f1->addRow(caption("Interface"), lIface);
        f1->addRow(caption("BSSID"), lBssid);
        f1->addRow(caption("Band"), lBand);
        f1->addRow(caption("Signal"), barSig);
        f1->addRow(caption("Link rate"), lRate);
        cConn->body->addLayout(f1);
        grid->addWidget(cConn, 0, 0);

        // Throughput
        cThr = new Card("Throughput");
        auto *row = new QHBoxLayout();
        lDown = new QLabel("↓ —"); lDown->setObjectName("big");
        lUp = new QLabel("↑ —"); lUp->setObjectName("big");
        row->addWidget(lDown); row->addStretch(); row->addWidget(lUp);
        cThr->body->addLayout(row);
        spark = new Sparkline();
        cThr->body->addWidget(spark);
        auto *note = new QLabel("↓ download"); note->setObjectName("note");
        cThr->body->addWidget(note);
        grid->addWidget(cThr, 0, 1);

        // IP
        cIp = new Card("IP Addresses");
        auto *f2 = new QFormLayout(); f2->setSpacing(6);
        lV4 = new QLabel("—"); lV4->setWordWrap(true);
        lV4p = new QLabel("—");
        lV6 = new QLabel("—"); lV6->setWordWrap(true);
        lV6p = new QLabel("—");
        f2->addRow(caption("IPv4 local"), lV4);
        f2->addRow(caption("IPv4 public"), lV4p);
        f2->addRow(caption("IPv6 local"), lV6);
        f2->addRow(caption("IPv6 public"), lV6p);
        cIp->body->addLayout(f2);
        grid->addWidget(cIp, 1, 0);

        // DNS
        cDns = new Card("DNS");
        auto *f3 = new QFormLayout(); f3->setSpacing(6);
        lDns = new QLabel("—"); lDns->setWordWrap(true);
        lDnsCur = new QLabel("—");
        lDnsSrc = new QLabel("—");
        f3->addRow(caption("Servers"), lDns);
        f3->addRow(caption("In use"), lDnsCur);
        f3->addRow(caption("Source"), lDnsSrc);
        cDns->body->addLayout(f3);
        lDnsNote = new QLabel(""); lDnsNote->setObjectName("note"); lDnsNote->setWordWrap(true);
        cDns->body->addWidget(lDnsNote);
        grid->addWidget(cDns, 1, 1);

        // VPN
        cVpn = new Card("VPN");
        lVpn = new QLabel("—"); lVpn->setObjectName("big");
        lVpnD = new QLabel(""); lVpnD->setObjectName("note"); lVpnD->setWordWrap(true);
        cVpn->body->addWidget(lVpn); cVpn->body->addWidget(lVpnD);
        grid->addWidget(cVpn, 2, 0);

        // Firewall
        cFw = new Card("Firewall");
        lFw = new QLabel("—"); lFw->setObjectName("big");
        lFwD = new QLabel(""); lFwD->setObjectName("note"); lFwD->setWordWrap(true);
        cFw->body->addWidget(lFw); cFw->body->addWidget(lFwD);
        grid->addWidget(cFw, 2, 1);

        // Ad blocking
        cAb = new Card("Ad blocking (DNS-level)");
        lAb = new QLabel("—"); lAb->setObjectName("big");
        barAb = new QProgressBar(); barAb->setRange(0, 3);
        lAbNote = new QLabel("DNS-level only. Browser extensions (uBlock Origin, etc.) can't be detected.");
        lAbNote->setObjectName("note"); lAbNote->setWordWrap(true);
        cAb->body->addWidget(lAb); cAb->body->addWidget(barAb); cAb->body->addWidget(lAbNote);
        grid->addWidget(cAb, 3, 0);

        // Reachability & latency
        cReach = new Card("Reachability & latency");
        auto *f4 = new QFormLayout(); f4->setSpacing(6);
        lGw = new QLabel("—");
        lNet = new QLabel("—");
        lDnsMs = new QLabel("—");
        f4->addRow(caption("Gateway"), lGw);
        f4->addRow(caption("Internet"), lNet);
        f4->addRow(caption("DNS resolve"), lDnsMs);
        cReach->body->addLayout(f4);
        grid->addWidget(cReach, 3, 1);

        grid->setColumnStretch(0, 1);
        grid->setColumnStretch(1, 1);
        grid->setRowStretch(4, 1);

        cConn->setCommand("nmcli device status; echo; iw dev 2>/dev/null");
        cIp->setCommand("ip -br addr; echo; ip -br link");
        cDns->setCommand("resolvectl status");
        cVpn->setCommand("ip -br link; echo; ip route get 1.1.1.1; echo; "
        "nmcli connection show --active");
        cFw->setCommand("systemctl is-active firewalld ufw nftables iptables 2>/dev/null; "
        "echo '--- ruleset (needs sudo) ---'; sudo nft list ruleset");
        cAb->setCommand("for d in doubleclick.net googleadservices.com track.adform.net; do "
        "printf '%s -> ' \"$d\"; getent hosts \"$d\" || echo blocked; done; "
        "echo; resolvectl query ad.doubleclick.net");
        cReach->setCommand("ip -4 route show default; echo; ping -c 4 1.1.1.1; echo; "
        "getent hosts cloudflare.com");
    }

    void setBarColor(QProgressBar *b, const QString &c) {
        b->setStyleSheet(
            "QProgressBar{background:#1a1b26;border:none;border-radius:5px;height:12px;"
            "text-align:center;color:#cfd3e6;font-size:10px;}"
            "QProgressBar::chunk{background:" + c + ";border-radius:5px;}");
    }

    static QString msText(int ms) { return ms >= 0 ? QString::number(ms) + " ms" : "—"; }

    void apply(const NetInfo &n) {
        status->setText("Updated " +
        QDateTime::fromSecsSinceEpoch(n.ts).toString("HH:mm:ss"));

        // Connection
        if (n.wifi.connected) {
            lConn->setText(mask(n.wifi.ssid.isEmpty() ? "(unknown SSID)" : n.wifi.ssid));
            lIface->setText(n.wifi.iface);
            lBssid->setText(mask(n.wifi.bssid.isEmpty() ? "—" : n.wifi.bssid));
            lBand->setText(n.wifi.freqMhz ? wifiBandChannel(n.wifi.freqMhz) : "—");
            const int pct = std::max(0, n.wifi.signal);
            barSig->setValue(pct);
            barSig->setFormat(QString("%1%").arg(pct));
            setBarColor(barSig, pct >= 60 ? GREEN : pct >= 35 ? AMBER : RED);
            lRate->setText(n.wifi.bitrateKbps > 0
            ? QString::number(n.wifi.bitrateKbps / 1000.0, 'f', 1) + " Mbit/s" : "—");
            cConn->setDot(GREEN); cConn->setBadge("WiFi", ACCENT);
        } else if (n.eth.connected) {
            lConn->setText("Wired");
            lIface->setText(n.eth.iface);
            lBssid->setText("—"); lBand->setText("—");
            barSig->setValue(100); barSig->setFormat("wired");
            setBarColor(barSig, GREEN);
            lRate->setText("—");
            cConn->setDot(GREEN); cConn->setBadge("Wired", ACCENT);
        } else {
            lConn->setText("Not connected"); lIface->setText("—");
            lBssid->setText("—"); lBand->setText("—");
            barSig->setValue(0); barSig->setFormat("—");
            setBarColor(barSig, GRAY);
            lRate->setText("—");
            cConn->setDot(GRAY); cConn->setBadge("");
        }

        // Throughput
        lDown->setText("↓ " + humanBytesRate(n.down));
        lUp->setText("↑ " + humanBytesRate(n.up));
        spark->push(n.down);
        cThr->setDot(n.primary.isEmpty() ? GRAY : ACCENT);

        // IP
        lV4->setText(n.v4local.isEmpty() ? "—" : mask(n.v4local.join(", ")));
        lV6->setText(n.v6local.isEmpty() ? "—" : mask(n.v6local.join("\n")));
        const QString off = pub->isChecked() ? "—" : "off";
        lV4p->setText(n.pubV4.isEmpty() ? off : mask(n.pubV4));
        lV6p->setText(n.pubV6.isEmpty() ? off : mask(n.pubV6));
        cIp->setDot((!n.v4local.isEmpty() || !n.v6local.isEmpty()) ? GREEN : GRAY);
        const bool v6ok = !n.v6local.isEmpty();
        cIp->setBadge(v6ok ? "v4+v6" : "v4", v6ok ? ACCENT : GRAY);

        // DNS
        lDns->setText(n.dns.servers.isEmpty() ? "—" : mask(n.dns.servers.join("\n")));
        lDnsCur->setText(n.dns.current.isEmpty() ? "—" : mask(n.dns.current));
        lDnsSrc->setText(n.dns.source.isEmpty() ? "—" : n.dns.source);
        QStringList flags;
        if (n.dns.dot) flags << "DoT";
        if (n.dns.dnssec) flags << "DNSSEC";
        cDns->setBadge(flags.join(" / "), flags.isEmpty() ? GRAY : GREEN);
        cDns->setDot(n.dns.servers.isEmpty() ? AMBER : GREEN);
        lDnsNote->setText(n.dns.localResolver
        ? "Local resolver detected (dnscrypt-proxy / Pi-hole / AdGuard Home, etc.)" : "");

        // VPN
        if (n.vpn.active) {
            QStringList d = n.vpn.ifaces + n.vpn.names;
            lVpn->setText("Active");
            lVpnD->setText(mask(d.join(", ")));
            cVpn->setDot(GREEN); cVpn->setBadge("ON", GREEN);
        } else {
            lVpn->setText("Not detected"); lVpnD->setText("");
            cVpn->setDot(GRAY); cVpn->setBadge("OFF", GRAY);
        }

        // Firewall
        if (!n.fw.known) {
            lFw->setText("Unknown");
            lFwD->setText("systemd not reachable");
            cFw->setDot(GRAY); cFw->setBadge("");
        } else if (n.fw.active) {
            lFw->setText("Active");
            lFwD->setText(n.fw.name + " service active");
            cFw->setDot(GREEN); cFw->setBadge("ON", GREEN);
        } else {
            lFw->setText("Not detected");
            lFwD->setText("No firewalld/ufw/nftables/iptables service active "
            "(manually-loaded rules need root to detect)");
            cFw->setDot(GRAY); cFw->setBadge("OFF", GRAY);
        }

        // Ad blocking
        barAb->setRange(0, n.total > 0 ? n.total : 3);
        barAb->setValue(n.blocked);
        barAb->setFormat(QString("%1/%2 blocked").arg(n.blocked).arg(n.total));
        if (n.total > 0 && n.blocked >= n.total) {
            lAb->setText("Active"); setBarColor(barAb, GREEN);
            cAb->setDot(GREEN); cAb->setBadge("ON", GREEN);
        } else if (n.blocked > 0) {
            lAb->setText("Partial"); setBarColor(barAb, AMBER);
            cAb->setDot(AMBER); cAb->setBadge("PARTIAL", AMBER);
        } else {
            lAb->setText("Not detected"); setBarColor(barAb, GRAY);
            cAb->setDot(GRAY); cAb->setBadge("OFF", GRAY);
        }

        // Reachability & latency
        const QString gw = n.gw.isEmpty() ? "—" : mask(n.gw);
        lGw->setText(gw + (n.probes.gwMs >= 0 ? "  (" + msText(n.probes.gwMs) + ")" : ""));
        lNet->setText(n.probes.netMs >= 0 ? "1.1.1.1  (" + msText(n.probes.netMs) + ")"
        : "unreachable");
        lDnsMs->setText(msText(n.probes.dnsMs));
        if (n.probes.netMs >= 0)      { cReach->setDot(GREEN); cReach->setBadge("OK", GREEN); }
        else if (n.probes.gwMs >= 0)  { cReach->setDot(AMBER); cReach->setBadge("LAN", AMBER); }
        else                          { cReach->setDot(GRAY);  cReach->setBadge(""); }
    }

    Collector *collector = nullptr;
    QTimer *timer = nullptr;
    int cycle = 0;
    bool hidePriv = false;

    QDoubleSpinBox *spin = nullptr;
    QCheckBox *pub = nullptr, *hide = nullptr;
    QLabel *status = nullptr;

    Card *cConn=nullptr, *cThr=nullptr, *cIp=nullptr, *cDns=nullptr,
    *cVpn=nullptr, *cFw=nullptr, *cAb=nullptr, *cReach=nullptr;
    QLabel *lConn=nullptr, *lIface=nullptr, *lBssid=nullptr, *lBand=nullptr, *lRate=nullptr;
    QProgressBar *barSig=nullptr;
    QLabel *lDown=nullptr, *lUp=nullptr; Sparkline *spark=nullptr;
    QLabel *lV4=nullptr, *lV4p=nullptr, *lV6=nullptr, *lV6p=nullptr;
    QLabel *lDns=nullptr, *lDnsCur=nullptr, *lDnsSrc=nullptr, *lDnsNote=nullptr;
    QLabel *lVpn=nullptr, *lVpnD=nullptr;
    QLabel *lFw=nullptr, *lFwD=nullptr;
    QLabel *lAb=nullptr, *lAbNote=nullptr; QProgressBar *barAb=nullptr;
    QLabel *lGw=nullptr, *lNet=nullptr, *lDnsMs=nullptr;
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    qDBusRegisterMetaType<ResolvedAddress>();
    MainWindow w;
    w.show();
    return app.exec();
}

#include "netviz.moc"
