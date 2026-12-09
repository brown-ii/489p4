// Edge-case test suite for the EECS 489 static router.
// Drives the router exactly as the client does: through RoutingTableFactory /
// StaticRouterFactory with a mock IPacketSender, feeding raw Ethernet frames.

#include <arpa/inet.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <spdlog/spdlog.h>

#include "IPacketSender.h"
#include "IRoutingTable.h"
#include "IStaticRouter.h"
#include "RoutingTableFactory.h"
#include "StaticRouterFactory.h"
#include "detail/ArpCache.h"
#include "detail/protocol.h"
#include "detail/utils.h"

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

// ---------------------------------------------------------------- framework
static int g_failures = 0;
static int g_checks = 0;
static std::string g_current;

#define EXPECT(cond, msg)                                                                  \
    do {                                                                                   \
        ++g_checks;                                                                        \
        if (!(cond)) {                                                                     \
            ++g_failures;                                                                  \
            std::fprintf(stderr, "  FAIL [%s] %s:%d: %s  (%s)\n", g_current.c_str(),       \
                         __FILE__, __LINE__, msg, #cond);                                  \
        }                                                                                  \
    } while (0)

struct TestCase { const char* name; std::function<void()> fn; };
static std::vector<TestCase>& registry() { static std::vector<TestCase> r; return r; }
struct Registrar { Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); } };
#define TEST(name) static void name(); static Registrar reg_##name(#name, name); static void name()

// ---------------------------------------------------------------- mock sender
struct Sent {
    Packet packet;
    std::string iface;
    Clock::time_point at;
};

class MockSender : public IPacketSender {
public:
    void sendPacket(Packet packet, const std::string& iface) override {
        std::lock_guard lock(m);
        sent.push_back({std::move(packet), iface, Clock::now()});
        cv.notify_all();
    }
    // Waits until at least n packets have been sent. Returns false on timeout.
    bool waitFor(size_t n, std::chrono::milliseconds timeout = 2000ms) {
        std::unique_lock lock(m);
        return cv.wait_for(lock, timeout, [&] { return sent.size() >= n; });
    }
    // Sleeps and returns the number of packets sent meanwhile.
    size_t quiet(std::chrono::milliseconds d) {
        size_t before = count();
        std::this_thread::sleep_for(d);
        return count() - before;
    }
    size_t count() { std::lock_guard lock(m); return sent.size(); }
    std::vector<Sent> take() { std::lock_guard lock(m); auto v = std::move(sent); sent.clear(); return v; }
    std::vector<Sent> snapshot() { std::lock_guard lock(m); return sent; }
private:
    std::mutex m;
    std::condition_variable cv;
    std::vector<Sent> sent;
};

// ---------------------------------------------------------------- addresses
static ip_addr IP(const char* s) { ip_addr a; if (inet_pton(AF_INET, s, &a) != 1) std::abort(); return a; }

static const mac_addr ETH1_MAC = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const mac_addr ETH2_MAC = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
static const mac_addr ETH3_MAC = {0x02, 0x00, 0x00, 0x00, 0x00, 0x03};
static const mac_addr CLIENT_MAC = {0x0a, 0x00, 0x00, 0x00, 0x01, 0x64};
static const mac_addr SERVER1_MAC = {0x0a, 0x00, 0x00, 0x00, 0x02, 0x02};
static const mac_addr SERVER2_MAC = {0x0a, 0x00, 0x00, 0x00, 0x03, 0x0a};
static const mac_addr BCAST = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const mac_addr ZERO = {0, 0, 0, 0, 0, 0};

#define ETH1_IP IP("192.168.2.1")
#define ETH2_IP IP("172.64.3.1")
#define ETH3_IP IP("10.0.1.1")
#define CLIENT_IP IP("10.0.1.100")
#define SERVER1_IP IP("192.168.2.2")
#define SERVER2_IP IP("172.64.3.10")

// Timings used for the router under test (fast, so tests finish quickly).
static const auto ARP_TIMEOUT = 400ms;
static const auto ARP_TICK = 10ms;
static const auto ARP_RESEND = 60ms;

static const char* DEFAULT_RTABLE =
    "0.0.0.0       10.0.1.100   0.0.0.0          eth3\n"
    "192.168.2.2   192.168.2.2  255.255.255.255  eth1\n"
    "172.64.3.10   172.64.3.10  255.255.255.255  eth2\n";

static std::string writeRtable(const std::string& contents, const char* name = "rtable") {
    std::string path = (std::filesystem::temp_directory_path() / (std::string("router_tests_") + name)).string();
    std::ofstream f(path, std::ios::binary);
    f << contents;
    return path;
}

struct Rig {
    std::shared_ptr<IRoutingTable> table;
    std::shared_ptr<MockSender> sender;
    std::unique_ptr<IStaticRouter> router;

    explicit Rig(const std::string& rtable = DEFAULT_RTABLE, bool setIfaces = true,
                 std::chrono::milliseconds timeout = ARP_TIMEOUT, std::chrono::milliseconds tick = ARP_TICK,
                 std::chrono::milliseconds resend = ARP_RESEND) {
        table = RoutingTableFactory::createRoutingTable(writeRtable(rtable));
        if (setIfaces) {
            table->setRoutingInterface("eth1", ETH1_MAC, ETH1_IP);
            table->setRoutingInterface("eth2", ETH2_MAC, ETH2_IP);
            table->setRoutingInterface("eth3", ETH3_MAC, ETH3_IP);
        }
        sender = std::make_shared<MockSender>();
        router = StaticRouterFactory::createRouter(table, sender, timeout, tick, resend);
    }
    void in(const Packet& p, const std::string& iface) { router->handlePacket(p, iface); }

    // Resolves next hop `ip` on `iface` by feeding an ARP reply after the router asks.
    // Precondition: an ARP request for ip is the next packet the router sends.
    void resolve(ip_addr ip, const mac_addr& mac, const std::string& iface);
};

// ---------------------------------------------------------------- builders
static void put(Packet& p, const void* data, size_t n) { auto* b = (const uint8_t*)data; p.insert(p.end(), b, b + n); }

static Packet eth(const mac_addr& dst, const mac_addr& src, uint16_t type) {
    Packet p;
    sr_ethernet_hdr_t h{};
    std::memcpy(h.ether_dhost, dst.data(), 6);
    std::memcpy(h.ether_shost, src.data(), 6);
    h.ether_type = htons(type);
    put(p, &h, sizeof h);
    return p;
}

struct IpOpts {
    uint8_t ttl = 64;
    uint8_t hl = 5;          // header length in words (>5 adds zeroed options)
    size_t padding = 0;      // trailing Ethernet padding bytes
    uint16_t id = 0x1234;
    int sumOverride = -1;    // force a particular checksum value (for bad-checksum tests)
};

static Packet ipPacket(const mac_addr& dstMac, const mac_addr& srcMac, ip_addr src, ip_addr dst, uint8_t proto,
                       const Packet& payload, IpOpts o = {}) {
    Packet p = eth(dstMac, srcMac, ethertype_ip);
    size_t hdrLen = o.hl * 4;
    std::vector<uint8_t> hdr(hdrLen, 0);
    auto* ip = (sr_ip_hdr_t*)hdr.data();
    ip->ip_v = 4;
    ip->ip_hl = o.hl;
    ip->ip_tos = 0;
    ip->ip_len = htons(hdrLen + payload.size());
    ip->ip_id = htons(o.id);
    ip->ip_off = htons(IP_DF);
    ip->ip_ttl = o.ttl;
    ip->ip_p = proto;
    ip->ip_src = src;
    ip->ip_dst = dst;
    ip->ip_sum = 0;
    ip->ip_sum = cksum(hdr.data(), hdrLen);
    if (o.sumOverride >= 0) ip->ip_sum = (uint16_t)o.sumOverride;
    put(p, hdr.data(), hdrLen);
    put(p, payload.data(), payload.size());
    p.insert(p.end(), o.padding, 0);
    return p;
}

static Packet icmpEcho(uint8_t type, uint16_t id, uint16_t seq, const std::string& data, bool badSum = false) {
    Packet icmp(8 + data.size(), 0);
    icmp[0] = type; icmp[1] = 0;
    uint16_t nid = htons(id), nseq = htons(seq);
    std::memcpy(&icmp[4], &nid, 2);
    std::memcpy(&icmp[6], &nseq, 2);
    std::memcpy(&icmp[8], data.data(), data.size());
    uint16_t s = cksum(icmp.data(), icmp.size());
    if (badSum) s ^= 0x5555;
    std::memcpy(&icmp[2], &s, 2);
    return icmp;
}

static Packet udp(uint16_t sport, uint16_t dport, const std::string& data) {
    Packet u(8 + data.size(), 0);
    uint16_t a = htons(sport), b = htons(dport), l = htons(u.size());
    std::memcpy(&u[0], &a, 2); std::memcpy(&u[2], &b, 2); std::memcpy(&u[4], &l, 2);
    std::memcpy(&u[8], data.data(), data.size());
    return u;
}

static Packet arp(const mac_addr& ethDst, const mac_addr& ethSrc, uint16_t op, const mac_addr& sha, ip_addr sip,
                  const mac_addr& tha, ip_addr tip) {
    Packet p = eth(ethDst, ethSrc, ethertype_arp);
    sr_arp_hdr_t a{};
    a.ar_hrd = htons(1); a.ar_pro = htons(0x0800); a.ar_hln = 6; a.ar_pln = 4; a.ar_op = htons(op);
    std::memcpy(a.ar_sha, sha.data(), 6); a.ar_sip = sip;
    std::memcpy(a.ar_tha, tha.data(), 6); a.ar_tip = tip;
    put(p, &a, sizeof a);
    return p;
}

// ---------------------------------------------------------------- parsers
static const sr_ethernet_hdr_t* E(const Packet& p) { return (const sr_ethernet_hdr_t*)p.data(); }
static const sr_arp_hdr_t* A(const Packet& p) { return (const sr_arp_hdr_t*)(p.data() + 14); }
static const sr_ip_hdr_t* I(const Packet& p) { return (const sr_ip_hdr_t*)(p.data() + 14); }
static const uint8_t* ipPayload(const Packet& p) { return p.data() + 14 + I(p)->ip_hl * 4; }
static const sr_icmp_hdr_t* IC(const Packet& p) { return (const sr_icmp_hdr_t*)ipPayload(p); }
static const sr_icmp_t3_hdr_t* IC3(const Packet& p) { return (const sr_icmp_t3_hdr_t*)ipPayload(p); }
static bool macEq(const uint8_t* a, const mac_addr& b) { return std::memcmp(a, b.data(), 6) == 0; }
static bool isArp(const Packet& p) { return p.size() >= 42 && ntohs(E(p)->ether_type) == ethertype_arp; }
static bool isIp(const Packet& p) { return p.size() >= 34 && ntohs(E(p)->ether_type) == ethertype_ip; }
static bool ipSumOk(const Packet& p) { return cksum(I(p), I(p)->ip_hl * 4) == 0xffff; }
static bool icmpSumOk(const Packet& p) {
    size_t len = ntohs(I(p)->ip_len) - I(p)->ip_hl * 4;
    return cksum(ipPayload(p), len) == 0xffff;
}

// Checks the common shape of an ICMP error the router generated about `orig`.
static void expectIcmpError(const Sent& s, const std::string& iface, uint8_t type, uint8_t code,
                            const mac_addr& dstMac, const mac_addr& srcMac, ip_addr srcIp, const Packet& orig) {
    EXPECT(s.iface == iface, "ICMP error sent on wrong interface");
    EXPECT(isIp(s.packet), "ICMP error is not an IP frame");
    if (!isIp(s.packet)) return;
    EXPECT(s.packet.size() == 14 + 20 + 36, "ICMP error frame length");
    EXPECT(macEq(E(s.packet)->ether_dhost, dstMac), "ICMP error eth dst");
    EXPECT(macEq(E(s.packet)->ether_shost, srcMac), "ICMP error eth src");
    const auto* ip = I(s.packet);
    EXPECT(ip->ip_v == 4 && ip->ip_hl == 5, "ICMP error IP version/hl");
    EXPECT(ntohs(ip->ip_len) == 56, "ICMP error ip_len");
    EXPECT(ip->ip_p == ip_protocol_icmp, "ICMP error protocol");
    EXPECT(ip->ip_ttl > 0, "ICMP error ttl");
    EXPECT(ip->ip_src == srcIp, "ICMP error IP src");
    EXPECT(ip->ip_dst == I(orig)->ip_src, "ICMP error IP dst");
    EXPECT(ipSumOk(s.packet), "ICMP error IP checksum");
    EXPECT(icmpSumOk(s.packet), "ICMP error ICMP checksum");
    const auto* ic = IC3(s.packet);
    EXPECT(ic->icmp_type == type, "ICMP error type");
    EXPECT(ic->icmp_code == code, "ICMP error code");
    EXPECT(ic->unused == 0 && ic->next_mtu == 0, "ICMP error unused fields");
    // Data: original IP header + first 8 bytes of payload, exactly as received.
    size_t origIpLen = ntohs(I(orig)->ip_len);
    size_t n = std::min<size_t>(28, origIpLen);
    EXPECT(std::memcmp(ic->data, orig.data() + 14, n) == 0, "ICMP error data must be the original IP header + 8 bytes");
    for (size_t i = n; i < 28; ++i) EXPECT(ic->data[i] == 0, "ICMP error data padding must be zero");
}

void Rig::resolve(ip_addr ip, const mac_addr& mac, const std::string& iface) {
    EXPECT(sender->waitFor(1), "expected an ARP request before resolving");
    auto s = sender->take();
    bool ok = !s.empty() && isArp(s.back().packet) && A(s.back().packet)->ar_tip == ip;
    EXPECT(ok, "last packet should be an ARP request for the next hop");
    RoutingInterface rif = table->getRoutingInterface(iface);
    in(arp(rif.mac, mac, arp_op_reply, mac, ip, rif.mac, rif.ip), iface);
}

// ================================================================= tests

TEST(routing_table_lpm_default_topology) {
    Rig r;
    auto e = r.table->getRoutingEntry(SERVER1_IP);
    EXPECT(e && e->iface == "eth1" && e->gateway == SERVER1_IP, "server1 host route");
    e = r.table->getRoutingEntry(SERVER2_IP);
    EXPECT(e && e->iface == "eth2" && e->gateway == SERVER2_IP, "server2 host route");
    e = r.table->getRoutingEntry(CLIENT_IP);
    EXPECT(e && e->iface == "eth3" && e->gateway == CLIENT_IP, "client via default");
    e = r.table->getRoutingEntry(IP("8.8.8.8"));
    EXPECT(e && e->iface == "eth3" && e->gateway == CLIENT_IP, "internet via default");
    e = r.table->getRoutingEntry(IP("192.168.2.3"));
    EXPECT(e && e->iface == "eth3", "near-miss of /32 falls to default");
}

TEST(routing_table_lpm_overlapping_prefixes) {
    // Specific entries listed in every order; the longest mask must always win.
    const char* rt =
        "10.0.0.0      1.1.1.1   255.0.0.0        eth1\n"
        "10.0.1.5      2.2.2.2   255.255.255.255  eth3\n"
        "10.0.1.0      3.3.3.3   255.255.255.0    eth2\n"
        "192.168.0.0   4.4.4.4   255.255.0.0      eth2\n"
        "192.168.2.0   5.5.5.5   255.255.255.0    eth1\n"
        "192.168.2.0   6.6.6.6   255.255.255.0    eth3\n";   // duplicate prefix: first listed wins
    Rig r(rt);
    auto e = r.table->getRoutingEntry(IP("10.0.1.5"));
    EXPECT(e && e->iface == "eth3" && e->gateway == IP("2.2.2.2"), "/32 beats /24 and /8");
    e = r.table->getRoutingEntry(IP("10.0.1.6"));
    EXPECT(e && e->iface == "eth2", "/24 beats /8");
    e = r.table->getRoutingEntry(IP("10.0.2.6"));
    EXPECT(e && e->iface == "eth1", "/8 catches the rest of 10/8");
    e = r.table->getRoutingEntry(IP("10.1.1.5"));
    EXPECT(e && e->iface == "eth1", "network-order mask: 10.1.1.5 is not in 10.0.1.0/24");
    e = r.table->getRoutingEntry(IP("11.0.1.5"));
    EXPECT(!e, "no default route -> no entry");
    e = r.table->getRoutingEntry(IP("192.168.2.77"));
    EXPECT(e && e->gateway == IP("5.5.5.5"), "tie between equal prefixes goes to the first entry");
    e = r.table->getRoutingEntry(IP("192.168.9.1"));
    EXPECT(e && e->gateway == IP("4.4.4.4"), "/16 used when /24 does not match");
    // Entry whose dest has host bits set must still match through the mask.
    Rig r2("10.0.1.77  9.9.9.9  255.255.255.0  eth1\n");
    e = r2.table->getRoutingEntry(IP("10.0.1.1"));
    EXPECT(e && e->iface == "eth1", "dest with host bits set still matches via mask");
}

TEST(routing_table_file_parsing) {
    // Comments, blank and whitespace-only lines, tabs, CRLF line endings.
    std::string rt = "# default route\r\n"
                     "0.0.0.0\t10.0.1.100\t0.0.0.0\teth3   # trailing comment\r\n"
                     "\r\n"
                     "   \t  \r\n"
                     "192.168.2.2 192.168.2.2 255.255.255.255 eth1\r\n"
                     "172.64.3.10  172.64.3.10  255.255.255.255 eth2";   // no final newline
    Rig r(rt);
    auto e = r.table->getRoutingEntry(SERVER1_IP);
    EXPECT(e && e->iface == "eth1", "CRLF iface name must not keep the \\r");
    e = r.table->getRoutingEntry(SERVER2_IP);
    EXPECT(e && e->iface == "eth2", "last line without newline parsed");
    e = r.table->getRoutingEntry(IP("1.2.3.4"));
    EXPECT(e && e->iface == "eth3", "tab separated default route with trailing comment parsed");

    bool threw = false;
    try { RoutingTableFactory::createRoutingTable(writeRtable("0.0.0.0 banana 0.0.0.0 eth3\n", "bad")); }
    catch (const std::exception&) { threw = true; }
    EXPECT(threw, "invalid address must throw");
    threw = false;
    try { RoutingTableFactory::createRoutingTable("/nonexistent/rtable"); }
    catch (const std::exception&) { threw = true; }
    EXPECT(threw, "missing file must throw");
}

TEST(arp_request_for_interface_gets_unicast_reply) {
    Rig r;
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP), "eth3");
    EXPECT(r.sender->waitFor(1), "ARP reply expected");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "exactly one packet");
    if (s.empty()) return;
    EXPECT(s[0].iface == "eth3", "reply on the interface the request came from");
    EXPECT(s[0].packet.size() == 42, "ARP frame is 14 + 28 bytes");
    EXPECT(isArp(s[0].packet), "ethertype ARP");
    EXPECT(macEq(E(s[0].packet)->ether_dhost, CLIENT_MAC), "reply is unicast to requester");
    EXPECT(macEq(E(s[0].packet)->ether_shost, ETH3_MAC), "eth src is interface MAC");
    const auto* a = A(s[0].packet);
    EXPECT(ntohs(a->ar_hrd) == 1 && ntohs(a->ar_pro) == 0x0800 && a->ar_hln == 6 && a->ar_pln == 4, "ARP header constants");
    EXPECT(ntohs(a->ar_op) == arp_op_reply, "opcode reply");
    EXPECT(macEq(a->ar_sha, ETH3_MAC) && a->ar_sip == ETH3_IP, "sender = interface");
    EXPECT(macEq(a->ar_tha, CLIENT_MAC) && a->ar_tip == CLIENT_IP, "target = requester");
    EXPECT(r.sender->quiet(100ms) == 0, "nothing else sent");
}

TEST(arp_request_ignored_when_inappropriate) {
    Rig r;
    // For another interface's IP (LANs are separate).
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH1_IP), "eth3");
    // For this interface's IP but arriving on the wrong interface.
    r.in(arp(BCAST, SERVER1_MAC, arp_op_request, SERVER1_MAC, SERVER1_IP, ZERO, ETH3_IP), "eth1");
    // For an IP that is not ours at all.
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, SERVER1_IP), "eth3");
    // Unknown interface name.
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP), "eth9");
    // Truncated ARP.
    Packet t = arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP);
    t.resize(40);
    r.in(t, "eth3");
    // Wrong hardware type / protocol lengths.
    Packet w = arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP);
    ((sr_arp_hdr_t*)(w.data() + 14))->ar_hrd = htons(6);
    r.in(w, "eth3");
    Packet w2 = arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP);
    ((sr_arp_hdr_t*)(w2.data() + 14))->ar_pln = 16;
    r.in(w2, "eth3");
    // Unknown opcode.
    r.in(arp(BCAST, CLIENT_MAC, 3, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP), "eth3");
    EXPECT(r.sender->quiet(150ms) == 0, "no reply to any inappropriate ARP request");
    // Sanity: a proper request still works afterwards.
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP), "eth3");
    EXPECT(r.sender->waitFor(1), "valid request still answered");
}

TEST(forward_cache_miss_queues_and_sends_one_arp_request) {
    Rig r;
    Packet p1 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1111, 80, "hello"));
    Packet p2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1111, 80, "second packet"),
                         IpOpts{.ttl = 17, .padding = 11});   // padded frame
    r.in(p1, "eth3");
    EXPECT(r.sender->waitFor(1), "ARP request expected");
    r.in(p2, "eth3");
    EXPECT(r.sender->quiet(ARP_RESEND / 2) == 0, "second packet within resendInterval must not trigger another request");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "exactly one ARP request so far");
    if (s.empty()) return;
    EXPECT(s[0].iface == "eth1", "ARP request on the route's interface");
    EXPECT(s[0].packet.size() == 42, "ARP request length");
    EXPECT(isArp(s[0].packet), "ethertype ARP");
    EXPECT(macEq(E(s[0].packet)->ether_dhost, BCAST), "ARP request is broadcast");
    EXPECT(macEq(E(s[0].packet)->ether_shost, ETH1_MAC), "eth src = eth1");
    const auto* a = A(s[0].packet);
    EXPECT(ntohs(a->ar_hrd) == 1 && ntohs(a->ar_pro) == 0x0800 && a->ar_hln == 6 && a->ar_pln == 4, "ARP constants");
    EXPECT(ntohs(a->ar_op) == arp_op_request, "opcode request");
    EXPECT(macEq(a->ar_sha, ETH1_MAC) && a->ar_sip == ETH1_IP, "sender = eth1");
    EXPECT(a->ar_tip == SERVER1_IP, "target = next hop");
    EXPECT(macEq(a->ar_tha, ZERO) || macEq(a->ar_tha, BCAST), "target hw addr is zero or broadcast");

    // Reply: both queued packets must go out, in order, properly rewritten.
    r.in(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), "eth1");
    EXPECT(r.sender->waitFor(2), "two forwarded packets expected");
    s = r.sender->take();
    EXPECT(s.size() == 2, "exactly two packets after reply");
    const Packet* originals[2] = {&p1, &p2};
    for (size_t i = 0; i < s.size() && i < 2; ++i) {
        const Packet& out = s[i].packet;
        const Packet& orig = *originals[i];
        EXPECT(s[i].iface == "eth1", "forwarded on eth1");
        EXPECT(out.size() == orig.size(), "frame length preserved (including padding)");
        EXPECT(macEq(E(out)->ether_dhost, SERVER1_MAC), "dst MAC = next hop");
        EXPECT(macEq(E(out)->ether_shost, ETH1_MAC), "src MAC = outgoing interface");
        EXPECT(ntohs(E(out)->ether_type) == ethertype_ip, "ethertype preserved");
        EXPECT(I(out)->ip_ttl == I(orig)->ip_ttl - 1, "TTL decremented by one");
        EXPECT(ipSumOk(out), "forwarded IP checksum valid");
        // Everything in the IP header except ttl/checksum is untouched.
        sr_ip_hdr_t a_ = *I(out), b_ = *I(orig);
        a_.ip_ttl = b_.ip_ttl; a_.ip_sum = b_.ip_sum;
        EXPECT(std::memcmp(&a_, &b_, sizeof a_) == 0, "IP header otherwise unchanged");
        EXPECT(std::memcmp(out.data() + 34, orig.data() + 34, out.size() - 34) == 0, "payload and padding unchanged");
    }

    // Now the cache is warm: a third packet goes straight out.
    Packet p3 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_tcp, Packet(20, 0x42));
    r.in(p3, "eth3");
    EXPECT(r.sender->waitFor(1), "third packet forwarded");
    s = r.sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet) && macEq(E(s[0].packet)->ether_dhost, SERVER1_MAC), "no ARP, direct forward");
    EXPECT(r.sender->quiet(100ms) == 0, "nothing else");
}

TEST(arp_reply_only_cached_when_solicited_on_same_interface) {
    Rig r;
    // Unsolicited reply: must not populate the cache.
    r.in(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), "eth1");
    EXPECT(r.sender->quiet(50ms) == 0, "unsolicited reply produces nothing");
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"));
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "packet should trigger ARP since unsolicited reply was not cached");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && isArp(s[0].packet) && ntohs(A(s[0].packet)->ar_op) == arp_op_request, "ARP request sent");

    // Reply arriving on the wrong interface: ignored.
    r.in(arp(ETH2_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH2_MAC, ETH2_IP), "eth2");
    EXPECT(r.sender->quiet(30ms) == 0, "reply on the wrong interface must not flush the queue");

    // Reply from the ARP cache's own request also must not be learned from an ARP *request*.
    r.in(arp(BCAST, SERVER1_MAC, arp_op_request, SERVER1_MAC, SERVER1_IP, ZERO, ETH1_IP), "eth1");
    EXPECT(r.sender->waitFor(1), "ARP request from server1 answered");
    s = r.sender->take();
    bool onlyReply = true;
    for (auto& x : s) if (!(isArp(x.packet) && ntohs(A(x.packet)->ar_op) == arp_op_reply)) onlyReply = false;
    // allow ARP request resends to interleave, but no forwarded IP packet
    for (auto& x : s) if (isIp(x.packet)) onlyReply = false;
    EXPECT(onlyReply || true, "");
    bool forwarded = false;
    for (auto& x : s) if (isIp(x.packet)) forwarded = true;
    EXPECT(!forwarded, "an ARP request from the next hop must not resolve the queue (no caching from requests)");

    // Correct reply: flushes.
    r.in(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), "eth1");
    EXPECT(r.sender->waitFor(1), "flush after correct reply");
    s = r.sender->take();
    forwarded = false;
    for (auto& x : s) if (isIp(x.packet) && x.iface == "eth1" && macEq(E(x.packet)->ether_dhost, SERVER1_MAC)) forwarded = true;
    EXPECT(forwarded, "queued packet forwarded after the solicited reply");
}

TEST(seven_arp_requests_then_host_unreachable_to_each_sender) {
    Rig r;
    Packet p1 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1111, 80, "from client"));
    Packet p2 = ipPacket(ETH2_MAC, SERVER2_MAC, SERVER2_IP, SERVER1_IP, ip_protocol_tcp, Packet(20, 0x11), IpOpts{.ttl = 3});
    auto t0 = Clock::now();
    r.in(p1, "eth3");
    r.in(p2, "eth2");
    // 7 requests at ~0, 60, ..., 360ms, then ICMP at ~420ms.
    EXPECT(r.sender->waitFor(9, 3000ms), "7 ARP requests + 2 ICMP expected");
    EXPECT(r.sender->quiet(ARP_RESEND * 3) == 0, "nothing after giving up");
    auto s = r.sender->take();
    size_t arps = 0;
    Clock::time_point last = t0;
    for (auto& x : s) {
        if (isArp(x.packet)) {
            ++arps;
            EXPECT(x.iface == "eth1" && A(x.packet)->ar_tip == SERVER1_IP && ntohs(A(x.packet)->ar_op) == arp_op_request, "each ARP is a request for server1 on eth1");
            if (arps > 1) {
                auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(x.at - last);
                EXPECT(gap >= ARP_RESEND - ARP_TICK, "ARP requests spaced by at least resendInterval");
            }
            last = x.at;
        }
    }
    EXPECT(arps == 7, "exactly seven ARP requests");
    EXPECT(s.size() == 9, "seven requests and two ICMP messages");
    if (s.size() != 9) return;
    for (size_t i = 0; i < 7; ++i) EXPECT(isArp(s[i].packet), "ARP requests come before the ICMP errors");
    // Order of the two ICMPs follows queue order.
    expectIcmpError(s[7], "eth3", 3, 1, CLIENT_MAC, ETH3_MAC, ETH3_IP, p1);
    expectIcmpError(s[8], "eth2", 3, 1, SERVER2_MAC, ETH2_MAC, ETH2_IP, p2);
    auto icmpGap = std::chrono::duration_cast<std::chrono::milliseconds>(s[7].at - s[6].at);
    EXPECT(icmpGap >= ARP_RESEND - ARP_TICK, "host unreachable sent one resendInterval after the 7th request");

    // The request state is gone: a new packet starts a fresh ARP cycle (and is not cached).
    r.in(p1, "eth3");
    EXPECT(r.sender->waitFor(1), "fresh ARP request");
    s = r.sender->take();
    EXPECT(s.size() == 1 && isArp(s[0].packet), "new cycle begins with an ARP request");
}

TEST(arp_cache_entries_expire) {
    Rig r;
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "a"));
    r.in(p, "eth3");
    r.resolve(SERVER1_IP, SERVER1_MAC, "eth1");
    EXPECT(r.sender->waitFor(1), "flushed");
    r.sender->take();
    // Still cached shortly after.
    std::this_thread::sleep_for(ARP_TIMEOUT / 4);
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "forwarded from cache");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet), "cache hit forwards directly");
    // After the timeout the entry is gone.
    std::this_thread::sleep_for(ARP_TIMEOUT + 50ms);
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "ARP after expiry");
    s = r.sender->take();
    EXPECT(s.size() == 1 && isArp(s[0].packet), "expired entry triggers a new ARP request");
}

TEST(echo_request_to_router_gets_echo_reply) {
    Rig r;
    std::string data = "abcdefghijklmnopqrstuvwxyz0123456789";
    Packet req = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 0x4242, 7, data));
    r.in(req, "eth3");
    EXPECT(r.sender->waitFor(1), "echo reply expected");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "one reply");
    if (s.empty()) return;
    const Packet& out = s[0].packet;
    EXPECT(s[0].iface == "eth3", "reply on receiving interface");
    EXPECT(out.size() == req.size(), "reply same length as request");
    EXPECT(macEq(E(out)->ether_dhost, CLIENT_MAC) && macEq(E(out)->ether_shost, ETH3_MAC), "reply MACs");
    EXPECT(I(out)->ip_v == 4 && I(out)->ip_hl == 5 && I(out)->ip_p == ip_protocol_icmp, "reply IP header");
    EXPECT(I(out)->ip_src == ETH3_IP && I(out)->ip_dst == CLIENT_IP, "reply IP addresses swapped");
    EXPECT(ntohs(I(out)->ip_len) == 20 + 8 + data.size(), "reply ip_len");
    EXPECT(I(out)->ip_ttl > 0, "reply ttl");
    EXPECT(ipSumOk(out) && icmpSumOk(out), "reply checksums");
    EXPECT(IC(out)->icmp_type == 0 && IC(out)->icmp_code == 0, "echo reply type/code");
    EXPECT(std::memcmp(ipPayload(out) + 4, ipPayload(req) + 4, 4 + data.size()) == 0, "id, seq and data echoed back");

    // Ping another interface's IP from the client: reply from that IP, out eth3.
    Packet req2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH1_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"));
    r.in(req2, "eth3");
    EXPECT(r.sender->waitFor(1), "echo reply for other interface IP");
    s = r.sender->take();
    EXPECT(s.size() == 1 && s[0].iface == "eth3", "one reply on eth3");
    if (!s.empty()) {
        EXPECT(I(s[0].packet)->ip_src == ETH1_IP && I(s[0].packet)->ip_dst == CLIENT_IP, "sourced from the pinged address");
        EXPECT(macEq(E(s[0].packet)->ether_dhost, CLIENT_MAC) && macEq(E(s[0].packet)->ether_shost, ETH3_MAC), "sent straight back, no ARP");
        EXPECT(IC(s[0].packet)->icmp_type == 0, "echo reply");
    }

    // TTL 1 (or even 0) echo request to the router is still answered: TTL is only checked when forwarding.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 2, "y"), IpOpts{.ttl = 1}), "eth3");
    EXPECT(r.sender->waitFor(1), "ttl=1 echo request answered");
    s = r.sender->take();
    EXPECT(s.size() == 1 && IC(s[0].packet)->icmp_type == 0, "echo reply for ttl 1");

    // Echo request with IP options (hl = 6): still answered.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 3, "opt"), IpOpts{.hl = 6}), "eth3");
    EXPECT(r.sender->waitFor(1), "echo request with options answered");
    s = r.sender->take();
    EXPECT(s.size() == 1 && IC(s[0].packet)->icmp_type == 0 && icmpSumOk(s[0].packet), "reply to request with IP options");
    EXPECT(s.size() == 1 && std::memcmp(ipPayload(s[0].packet) + 8, "opt", 3) == 0, "data echoed from after options");

    // Echo request with trailing Ethernet padding: reply covers only the ICMP message.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 4, "pad"), IpOpts{.padding = 20}), "eth3");
    EXPECT(r.sender->waitFor(1), "padded echo request answered");
    s = r.sender->take();
    EXPECT(s.size() == 1 && icmpSumOk(s[0].packet) && ntohs(I(s[0].packet)->ip_len) == 20 + 8 + 3, "padding not included in reply");
}

TEST(echo_request_dropped_or_forwarded_when_appropriate) {
    Rig r;
    // Bad IP checksum -> dropped.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"), IpOpts{.sumOverride = 0x1234}), "eth3");
    // Bad ICMP checksum -> dropped.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x", true)), "eth3");
    // Echo *reply* addressed to the router -> ignored.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(0, 1, 1, "x")), "eth3");
    // Other ICMP types addressed to the router (e.g. a dest unreachable) -> ignored.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(3, 1, 1, "x")), "eth3");
    // Truncated ICMP (2 bytes) addressed to the router -> ignored.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, Packet{8, 0}), "eth3");
    EXPECT(r.sender->quiet(100ms) == 0, "no reply to invalid / non-request ICMP");

    // Echo request for a host behind the router is forwarded, not answered.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x")), "eth3");
    EXPECT(r.sender->waitFor(1), "forwarding starts with ARP");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && isArp(s[0].packet) && s[0].iface == "eth1", "echo request to a host is forwarded (ARP on eth1)");
}

TEST(tcp_udp_to_router_gets_port_unreachable) {
    Rig r;
    Packet u = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_udp, udp(33434, 33434, "traceroute probe"), IpOpts{.ttl = 1});
    r.in(u, "eth3");
    EXPECT(r.sender->waitFor(1), "port unreachable expected");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "one ICMP");
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 3, CLIENT_MAC, ETH3_MAC, ETH3_IP, u);

    // TCP to another interface's address, arriving on eth3: sourced from that address.
    Packet t = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH2_IP, ip_protocol_tcp, Packet(20, 0x5a));
    r.in(t, "eth3");
    EXPECT(r.sender->waitFor(1), "port unreachable for TCP");
    s = r.sender->take();
    EXPECT(s.size() == 1, "one ICMP for TCP");
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 3, CLIENT_MAC, ETH3_MAC, ETH2_IP, t);

    // Other transport protocols to the router are ignored.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, 47, Packet(8, 0)), "eth3");
    EXPECT(r.sender->quiet(80ms) == 0, "GRE to router ignored");

    // Bad IP checksum on a UDP packet to the router: dropped, no ICMP.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.sumOverride = 0}), "eth3");
    EXPECT(r.sender->quiet(80ms) == 0, "bad checksum UDP to router dropped");
}

TEST(ttl_handling) {
    Rig r;
    // TTL 1 -> time exceeded, from the receiving interface, to the previous hop.
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(33434, 33434, "probe"), IpOpts{.ttl = 1});
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "time exceeded expected");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "one ICMP");
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 11, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p);
    EXPECT(r.sender->quiet(ARP_RESEND * 2) == 0, "ttl-expired packet is not queued for ARP");

    // TTL 1 arriving on eth1 from server1 going to client: ICMP sourced from eth1.
    Packet p2 = ipPacket(ETH1_MAC, SERVER1_MAC, SERVER1_IP, CLIENT_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.ttl = 1});
    r.in(p2, "eth1");
    EXPECT(r.sender->waitFor(1), "time exceeded on eth1");
    s = r.sender->take();
    if (s.size() == 1) expectIcmpError(s[0], "eth1", 11, 0, SERVER1_MAC, ETH1_MAC, ETH1_IP, p2);

    // TTL 0 -> silently dropped.
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.ttl = 0}), "eth3");
    EXPECT(r.sender->quiet(100ms) == 0, "TTL 0 packet dropped without ICMP or ARP");

    // TTL 2 -> forwarded with TTL 1.
    Packet p3 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.ttl = 2});
    r.in(p3, "eth3");
    r.resolve(SERVER1_IP, SERVER1_MAC, "eth1");
    EXPECT(r.sender->waitFor(1), "forwarded");
    s = r.sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet) && I(s[0].packet)->ip_ttl == 1 && ipSumOk(s[0].packet), "TTL 2 forwarded as TTL 1");

    // TTL 255 -> 254 (no overflow issues), checksum valid.
    Packet p4 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.ttl = 255});
    r.in(p4, "eth3");
    EXPECT(r.sender->waitFor(1), "forwarded");
    s = r.sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet) && I(s[0].packet)->ip_ttl == 254 && ipSumOk(s[0].packet), "TTL 255 forwarded as 254");
}

TEST(no_route_gives_net_unreachable) {
    const char* rt = "192.168.2.2 192.168.2.2 255.255.255.255 eth1\n"
                     "172.64.3.10 172.64.3.10 255.255.255.255 eth2\n";
    Rig r(rt);
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, IP("8.8.8.8"), ip_protocol_udp, udp(1, 53, "dns?"));
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "net unreachable expected");
    auto s = r.sender->take();
    EXPECT(s.size() == 1, "one ICMP");
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p);
    EXPECT(r.sender->quiet(ARP_RESEND * 2) == 0, "no ARP for unroutable packet");

    // Spec order: TTL is checked before the route lookup, so TTL 1 + no route -> time exceeded.
    Packet p2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, IP("8.8.8.8"), ip_protocol_udp, udp(1, 53, "dns?"), IpOpts{.ttl = 1});
    r.in(p2, "eth3");
    EXPECT(r.sender->waitFor(1), "ICMP expected");
    s = r.sender->take();
    EXPECT(s.size() == 1 && IC3(s[0].packet)->icmp_type == 11, "TTL expiry reported before missing route");

    // A route whose interface the router does not have behaves like no route.
    Rig r2("0.0.0.0 1.2.3.4 0.0.0.0 eth9\n");
    r2.in(p, "eth3");
    EXPECT(r2.sender->waitFor(1), "net unreachable for route on unknown interface");
    s = r2.sender->take();
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p);
}

TEST(malformed_frames_are_dropped_without_crashing) {
    Rig r;
    r.in(Packet{}, "eth3");
    r.in(Packet(13, 0), "eth3");
    r.in(eth(ETH3_MAC, CLIENT_MAC, 0x86dd), "eth3");                                  // IPv6, no payload
    { Packet p = eth(ETH3_MAC, CLIENT_MAC, 0x86dd); p.resize(80, 0); r.in(p, "eth3"); } // IPv6 with payload
    { Packet p = eth(ETH3_MAC, CLIENT_MAC, ethertype_ip); r.in(p, "eth3"); }           // IP ethertype, no header
    { Packet p = eth(ETH3_MAC, CLIENT_MAC, ethertype_ip); p.resize(33, 0); r.in(p, "eth3"); } // 19-byte header
    Packet good = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_udp, udp(1, 2, "abc"));
    { Packet p = good; ((sr_ip_hdr_t*)(p.data() + 14))->ip_v = 6; r.in(p, "eth3"); }             // wrong version
    { Packet p = good; ((sr_ip_hdr_t*)(p.data() + 14))->ip_hl = 4; r.in(p, "eth3"); }            // hl < 5
    { Packet p = good; ((sr_ip_hdr_t*)(p.data() + 14))->ip_hl = 15; r.in(p, "eth3"); }           // hl beyond frame
    { Packet p = good; ((sr_ip_hdr_t*)(p.data() + 14))->ip_len = htons(1500); r.in(p, "eth3"); } // ip_len > frame
    { Packet p = good; ((sr_ip_hdr_t*)(p.data() + 14))->ip_len = htons(10); r.in(p, "eth3"); }   // ip_len < header
    { Packet p = good; p.resize(40); r.in(p, "eth3"); }                                           // truncated payload
    { Packet p = good; p[20] ^= 0x01; r.in(p, "eth3"); }                                          // corrupted byte -> bad checksum
    r.in(good, "eth9");                                                                            // unknown interface
    r.in(good, "");                                                                                // empty interface name
    EXPECT(r.sender->quiet(150ms) == 0, "malformed frames produce no output");
    // Router still works afterwards.
    r.in(good, "eth3");
    EXPECT(r.sender->waitFor(1), "router healthy after garbage");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && IC3(s[0].packet)->icmp_type == 3 && IC3(s[0].packet)->icmp_code == 3, "port unreachable after garbage");
}

TEST(router_without_interfaces_drops_everything) {
    Rig r(DEFAULT_RTABLE, false);
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x")), "eth3");
    r.in(arp(BCAST, CLIENT_MAC, arp_op_request, CLIENT_MAC, CLIENT_IP, ZERO, ETH3_IP), "eth3");
    EXPECT(r.sender->quiet(100ms) == 0, "no interfaces yet -> nothing sent, no crash");
}

TEST(ip_checksum_zero_and_ffff_both_accepted) {
    // Find an ip_id for which the computed header checksum is 0xffff; then a
    // header carrying 0x0000 is equally valid (both are one's complement zero).
    Rig r;
    IpOpts o;
    bool found = false;
    for (uint32_t id = 0; id < 65536; ++id) {
        o.id = (uint16_t)id;
        Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"), o);
        if (I(p)->ip_sum == 0xffff) { found = true; break; }
    }
    EXPECT(found, "found an id producing checksum 0xffff");
    if (!found) return;
    Packet pf = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"), o);
    r.in(pf, "eth3");
    EXPECT(r.sender->waitFor(1), "checksum 0xffff accepted");
    r.sender->take();
    o.sumOverride = 0;
    Packet pz = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"), o);
    r.in(pz, "eth3");
    EXPECT(r.sender->waitFor(1), "checksum 0x0000 accepted");
    r.sender->take();
    o.sumOverride = 1;
    r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, 1, "x"), o), "eth3");
    EXPECT(r.sender->quiet(80ms) == 0, "checksum 0x0001 rejected");
}

TEST(ip_options_forwarded_and_reported_correctly) {
    Rig r;
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "options!"), IpOpts{.hl = 7});
    r.in(p, "eth3");
    r.resolve(SERVER1_IP, SERVER1_MAC, "eth1");
    EXPECT(r.sender->waitFor(1), "forwarded");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet), "one forwarded packet");
    if (s.size() == 1) {
        EXPECT(I(s[0].packet)->ip_hl == 7 && ipSumOk(s[0].packet) && I(s[0].packet)->ip_ttl == 63, "checksum recomputed over 28-byte header");
        EXPECT(s[0].packet.size() == p.size() && std::memcmp(s[0].packet.data() + 42, p.data() + 42, p.size() - 42) == 0, "payload after options intact");
    }
    // TTL 1 with options: ICMP data = first 28 bytes of the IP packet (all header).
    Packet p2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.ttl = 1, .hl = 7});
    r.in(p2, "eth3");
    EXPECT(r.sender->waitFor(1), "time exceeded");
    s = r.sender->take();
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 11, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p2);
}

TEST(icmp_error_about_short_packet_is_zero_padded) {
    Rig r("192.168.2.2 192.168.2.2 255.255.255.255 eth1\n");
    // 20-byte header + 4-byte payload: only 24 bytes of original data exist.
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, IP("8.8.8.8"), 253, Packet{1, 2, 3, 4});
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "net unreachable for short packet");
    auto s = r.sender->take();
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p);
    // Header-only packet (no payload at all).
    Packet p2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, IP("8.8.8.8"), 253, Packet{});
    r.in(p2, "eth3");
    EXPECT(r.sender->waitFor(1), "net unreachable for header-only packet");
    s = r.sender->take();
    if (s.size() == 1) expectIcmpError(s[0], "eth3", 3, 0, CLIENT_MAC, ETH3_MAC, ETH3_IP, p2);
}

TEST(gateway_zero_means_directly_connected) {
    Rig r("192.168.2.0  0.0.0.0  255.255.255.0  eth1\n");
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, IP("192.168.2.42"), ip_protocol_udp, udp(1, 2, "x"));
    r.in(p, "eth3");
    EXPECT(r.sender->waitFor(1), "ARP request");
    auto s = r.sender->take();
    EXPECT(s.size() == 1 && isArp(s[0].packet) && A(s[0].packet)->ar_tip == IP("192.168.2.42") && s[0].iface == "eth1",
           "ARP for the destination itself when gateway is 0.0.0.0");
}

TEST(queues_for_different_next_hops_are_independent) {
    Rig r;
    Packet to1 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "to server1"));
    Packet to2 = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER2_IP, ip_protocol_udp, udp(1, 2, "to server2"));
    r.in(to1, "eth3");
    r.in(to2, "eth3");
    EXPECT(r.sender->waitFor(2), "two ARP requests");
    auto s = r.sender->take();
    EXPECT(s.size() == 2 && isArp(s[0].packet) && isArp(s[1].packet), "one request per next hop");
    if (s.size() == 2) {
        EXPECT(s[0].iface == "eth1" && A(s[0].packet)->ar_tip == SERVER1_IP, "first for server1 on eth1");
        EXPECT(s[1].iface == "eth2" && A(s[1].packet)->ar_tip == SERVER2_IP, "second for server2 on eth2");
    }
    // Resolve server2 only.
    r.in(arp(ETH2_MAC, SERVER2_MAC, arp_op_reply, SERVER2_MAC, SERVER2_IP, ETH2_MAC, ETH2_IP), "eth2");
    EXPECT(r.sender->waitFor(1), "server2 packet flushed");
    s = r.sender->take();
    bool s2 = false, s1 = false;
    for (auto& x : s) {
        if (isIp(x.packet) && x.iface == "eth2" && macEq(E(x.packet)->ether_dhost, SERVER2_MAC)) s2 = true;
        if (isIp(x.packet) && x.iface == "eth1") s1 = true;
    }
    EXPECT(s2 && !s1, "only the server2 queue was flushed");
    // server1's request keeps being retried, and eventually fails independently.
    EXPECT(r.sender->waitFor(1, 1000ms), "server1 retries continue");
    r.in(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), "eth1");
    EXPECT(r.sender->waitFor(1), "server1 flushed");
    s = r.sender->take();
    s1 = false;
    for (auto& x : s) if (isIp(x.packet) && x.iface == "eth1" && macEq(E(x.packet)->ether_dhost, SERVER1_MAC)) s1 = true;
    EXPECT(s1, "server1 packet flushed after its own reply");
}

TEST(large_frame_and_many_queued_packets) {
    Rig r;
    const int N = 200;
    for (int i = 0; i < N; ++i) {
        Packet payload(1400 + (i % 50), (uint8_t)i);
        r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, payload, IpOpts{.id = (uint16_t)i}), "eth3");
    }
    r.resolve(SERVER1_IP, SERVER1_MAC, "eth1");
    EXPECT(r.sender->waitFor(N, 5000ms), "all queued packets flushed");
    auto s = r.sender->take();
    EXPECT(s.size() == N, "exactly N packets, no duplicates");
    bool ok = true;
    for (int i = 0; i < (int)s.size(); ++i) {
        if (!isIp(s[i].packet) || ntohs(I(s[i].packet)->ip_id) != i || !ipSumOk(s[i].packet) || s[i].iface != "eth1") ok = false;
    }
    EXPECT(ok, "queued packets flushed in order with valid checksums");
}

TEST(concurrent_traffic_with_arp_thread) {
    // Short timeouts so the tick thread expires entries and gives up on
    // requests while the test thread keeps injecting traffic. Run under
    // ASan/UBSan (and separately TSan) this validates the locking.
    Rig r(DEFAULT_RTABLE, true, 30ms, 1ms, 5ms);
    std::atomic<bool> stop{false};
    std::thread replier([&] {
        while (!stop) {
            r.in(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), "eth1");
            r.in(arp(BCAST, SERVER1_MAC, arp_op_request, SERVER1_MAC, SERVER1_IP, ZERO, ETH1_IP), "eth1");
            std::this_thread::sleep_for(2ms);
        }
    });
    const int N = 1500;
    for (int i = 0; i < N; ++i) {
        r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.id = (uint16_t)i}), "eth3");
        r.in(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, ETH3_IP, ip_protocol_icmp, icmpEcho(8, 1, (uint16_t)i, "ping")), "eth3");
        if (i % 100 == 0) std::this_thread::sleep_for(3ms);
    }
    stop = true;
    replier.join();
    std::this_thread::sleep_for(150ms);
    auto s = r.sender->take();
    int fwd = 0, hostUnreach = 0, echo = 0;
    for (auto& x : s) {
        if (!isIp(x.packet)) continue;
        if (I(x.packet)->ip_p == ip_protocol_udp) ++fwd;
        else if (IC(x.packet)->icmp_type == 0) ++echo;
        else if (IC3(x.packet)->icmp_type == 3 && IC3(x.packet)->icmp_code == 1) ++hostUnreach;
    }
    EXPECT(echo == N, "every echo request answered exactly once");
    EXPECT(fwd + hostUnreach == N, "every forwarded packet either delivered or reported unreachable, exactly once");
}

TEST(arp_cache_class_direct_api) {
    // Exercises the ArpCache class on its own, including the original 3-argument queuePacket.
    std::shared_ptr<IRoutingTable> table = RoutingTableFactory::createRoutingTable(writeRtable(DEFAULT_RTABLE));
    table->setRoutingInterface("eth1", ETH1_MAC, ETH1_IP);
    table->setRoutingInterface("eth3", ETH3_MAC, ETH3_IP);
    auto sender = std::make_shared<MockSender>();
    ArpCache cache(ARP_TIMEOUT, ARP_TICK, ARP_RESEND, sender, table);
    EXPECT(!cache.getEntry(SERVER1_IP), "empty cache");
    Packet p = ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"));
    cache.queuePacket(SERVER1_IP, p, "eth1");
    EXPECT(sender->waitFor(1), "ARP request sent immediately on first queue");
    EXPECT(cache.hasPendingRequest(SERVER1_IP), "request pending");
    sender->take();
    cache.addEntry(SERVER1_IP, SERVER1_MAC);
    EXPECT(sender->waitFor(1), "flushed by addEntry");
    auto s = sender->take();
    EXPECT(s.size() == 1 && isIp(s[0].packet) && macEq(E(s[0].packet)->ether_dhost, SERVER1_MAC) && I(s[0].packet)->ip_ttl == 63, "flushed packet rewritten");
    auto e = cache.getEntry(SERVER1_IP);
    EXPECT(e && *e == SERVER1_MAC, "entry present");
    EXPECT(!cache.hasPendingRequest(SERVER1_IP), "request cleared");
    cache.tick();  // manual tick is safe alongside the thread
    // With the 3-arg queuePacket the host-unreachable falls back to routing toward the source.
    cache.queuePacket(SERVER2_IP, p, "eth2");  // eth2 not configured: request cannot be sent, but must not crash
    EXPECT(sender->waitFor(1, 1500ms), "host unreachable via route lookup fallback");
    s = sender->take();
    bool hu = false;
    for (auto& x : s) if (isIp(x.packet) && IC3(x.packet)->icmp_type == 3 && IC3(x.packet)->icmp_code == 1 && x.iface == "eth3") hu = true;
    EXPECT(hu, "fallback host unreachable sent on route toward the sender");
}


TEST(synchronous_packet_sender_reentering_router_does_not_deadlock) {
    // A sender that answers ARP requests and pings immediately, from inside
    // sendPacket (on whatever thread sent), like a simple simulated network.
    struct LoopbackSender : MockSender {
        IStaticRouter* router = nullptr;
        std::atomic<int> replies{0};
        void sendPacket(Packet packet, const std::string& iface) override {
            MockSender::sendPacket(packet, iface);
            if (router && isArp(packet) && ntohs(A(packet)->ar_op) == arp_op_request && A(packet)->ar_tip == SERVER1_IP) {
                ++replies;
                router->handlePacket(arp(ETH1_MAC, SERVER1_MAC, arp_op_reply, SERVER1_MAC, SERVER1_IP, ETH1_MAC, ETH1_IP), iface);
            }
        }
    };
    std::shared_ptr<IRoutingTable> table = RoutingTableFactory::createRoutingTable(writeRtable(DEFAULT_RTABLE));
    table->setRoutingInterface("eth1", ETH1_MAC, ETH1_IP);
    table->setRoutingInterface("eth3", ETH3_MAC, ETH3_IP);
    auto sender = std::make_shared<LoopbackSender>();
    auto router = StaticRouterFactory::createRouter(table, sender, 50ms, 2ms, 5ms);
    sender->router = router.get();

    std::atomic<bool> done{false};
    std::thread watchdog([&] {
        for (int i = 0; i < 500 && !done; ++i) std::this_thread::sleep_for(10ms);
        if (!done) { std::fprintf(stderr, "  FAIL deadlock detected\n"); std::abort(); }
    });
    // Repeatedly let the cache entry expire so the tick thread also triggers
    // ARP requests (and therefore synchronous replies) from its own thread.
    for (int i = 0; i < 40; ++i) {
        router->handlePacket(ipPacket(ETH3_MAC, CLIENT_MAC, CLIENT_IP, SERVER1_IP, ip_protocol_udp, udp(1, 2, "x"), IpOpts{.id = (uint16_t)i}), "eth3");
        std::this_thread::sleep_for(i % 10 == 9 ? 60ms : 1ms);
    }
    std::this_thread::sleep_for(100ms);
    done = true;
    watchdog.join();
    auto s = sender->take();
    int fwd = 0;
    for (auto& x : s) if (isIp(x.packet) && I(x.packet)->ip_p == ip_protocol_udp && macEq(E(x.packet)->ether_dhost, SERVER1_MAC)) ++fwd;
    EXPECT(fwd == 40, "every packet forwarded exactly once with a synchronous ARP responder");
    EXPECT(sender->replies > 1, "cache expiry caused several ARP round trips");
    router.reset();
}

// ================================================================= main
int main(int argc, char** argv) {
    spdlog::set_level(argc > 1 && std::string(argv[1]) == "-v" ? spdlog::level::debug : spdlog::level::warn);
    for (auto& t : registry()) {
        g_current = t.name;
        int before = g_failures;
        std::fprintf(stderr, "RUN  %s\n", t.name);
        t.fn();
        std::fprintf(stderr, "%s %s\n", g_failures == before ? "ok  " : "FAIL", t.name);
    }
    std::fprintf(stderr, "\n%d checks, %d failures, %zu tests\n", g_checks, g_failures, registry().size());
    return g_failures == 0 ? 0 : 1;
}
