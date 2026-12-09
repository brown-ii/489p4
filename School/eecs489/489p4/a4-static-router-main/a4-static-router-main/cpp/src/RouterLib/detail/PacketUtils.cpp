#include "PacketUtils.h"

#include <algorithm>
#include <cstring>

#include <spdlog/fmt/fmt.h>

#include "utils.h"

namespace pkt {

namespace {

/** Fills in a fresh 20-byte IPv4 header (no options) and computes its checksum. */
void fillIpHeader(sr_ip_hdr_t* ip, std::size_t totalLen, uint8_t protocol, ip_addr src, ip_addr dst) {
    std::memset(ip, 0, sizeof(sr_ip_hdr_t));
    ip->ip_v = 4;
    ip->ip_hl = sizeof(sr_ip_hdr_t) / 4;
    ip->ip_tos = 0;
    ip->ip_len = htons(static_cast<uint16_t>(totalLen));
    ip->ip_id = 0;
    ip->ip_off = 0;
    ip->ip_ttl = INIT_TTL;
    ip->ip_p = protocol;
    ip->ip_src = src;
    ip->ip_dst = dst;
    ip->ip_sum = 0;
    ip->ip_sum = cksum(ip, sizeof(sr_ip_hdr_t));
}

void fillEthHeader(sr_ethernet_hdr_t* eth, const mac_addr& dst, const mac_addr& src, uint16_t type) {
    std::memcpy(eth->ether_dhost, dst.data(), ETHER_ADDR_LEN);
    std::memcpy(eth->ether_shost, src.data(), ETHER_ADDR_LEN);
    eth->ether_type = htons(type);
}

Packet buildArp(const RoutingInterface& out, uint16_t opcode, const mac_addr& ethDst,
                const mac_addr& targetMac, ip_addr targetIp) {
    Packet frame(ETH_HDR_LEN + ARP_HDR_LEN, 0);
    fillEthHeader(reinterpret_cast<sr_ethernet_hdr_t*>(frame.data()), ethDst, out.mac, ethertype_arp);

    auto* arp = reinterpret_cast<sr_arp_hdr_t*>(frame.data() + ETH_HDR_LEN);
    arp->ar_hrd = htons(arp_hrd_ethernet);
    arp->ar_pro = htons(ethertype_ip);
    arp->ar_hln = ETHER_ADDR_LEN;
    arp->ar_pln = sizeof(ip_addr);
    arp->ar_op = htons(opcode);
    std::memcpy(arp->ar_sha, out.mac.data(), ETHER_ADDR_LEN);
    arp->ar_sip = out.ip;
    std::memcpy(arp->ar_tha, targetMac.data(), ETHER_ADDR_LEN);
    arp->ar_tip = targetIp;
    return frame;
}

}  // namespace

std::optional<IpView> parseIp(const Packet& frame) {
    if (frame.size() < ETH_HDR_LEN + IP_MIN_HDR_LEN) {
        return std::nullopt;
    }

    IpView view;
    view.hdr = reinterpret_cast<const sr_ip_hdr_t*>(frame.data() + ETH_HDR_LEN);
    const std::size_t available = frame.size() - ETH_HDR_LEN;

    if (view.hdr->ip_v != 4) {
        return std::nullopt;
    }
    view.hdrLen = static_cast<std::size_t>(view.hdr->ip_hl) * 4;
    if (view.hdrLen < IP_MIN_HDR_LEN || view.hdrLen > available) {
        return std::nullopt;
    }
    view.totalLen = ntohs(view.hdr->ip_len);
    if (view.totalLen < view.hdrLen || view.totalLen > available) {
        return std::nullopt;
    }
    view.payload = frame.data() + ETH_HDR_LEN + view.hdrLen;
    view.payloadLen = view.totalLen - view.hdrLen;
    return view;
}

bool verifyIpChecksum(const IpView& ip) {
    // Summing the header including its checksum field yields 0xffff for a
    // valid header (cksum returns the complement, mapping 0 to 0xffff).
    return cksum(ip.hdr, static_cast<int>(ip.hdrLen)) == 0xffff;
}

bool verifyIcmpChecksum(const IpView& ip) {
    if (ip.payloadLen < ICMP_HDR_LEN) {
        return false;
    }
    return cksum(ip.payload, static_cast<int>(ip.payloadLen)) == 0xffff;
}

std::optional<RoutingInterface> findInterface(IRoutingTable& table, const std::string& name) {
    const auto& interfaces = table.getRoutingInterfaces();
    auto it = interfaces.find(name);
    if (it == interfaces.end()) {
        return std::nullopt;
    }
    return it->second;
}

bool isRouterIp(IRoutingTable& table, ip_addr ip) {
    for (const auto& [name, iface] : table.getRoutingInterfaces()) {
        if (iface.ip == ip) {
            return true;
        }
    }
    return false;
}

mac_addr ethSrc(const Packet& frame) {
    const auto* eth = reinterpret_cast<const sr_ethernet_hdr_t*>(frame.data());
    return make_mac_addr(const_cast<uint8_t*>(eth->ether_shost));
}

mac_addr ethDst(const Packet& frame) {
    const auto* eth = reinterpret_cast<const sr_ethernet_hdr_t*>(frame.data());
    return make_mac_addr(const_cast<uint8_t*>(eth->ether_dhost));
}

Packet buildArpRequest(const RoutingInterface& out, ip_addr targetIp) {
    return buildArp(out, arp_op_request, BROADCAST_MAC, ZERO_MAC, targetIp);
}

Packet buildArpReply(const RoutingInterface& out, const mac_addr& targetMac, ip_addr targetIp) {
    return buildArp(out, arp_op_reply, targetMac, targetMac, targetIp);
}

Packet buildEchoReply(const RoutingInterface& out, const mac_addr& dstMac, const IpView& request) {
    const std::size_t icmpLen = request.payloadLen;
    const std::size_t totalLen = IP_MIN_HDR_LEN + icmpLen;
    Packet frame(ETH_HDR_LEN + totalLen, 0);

    fillEthHeader(reinterpret_cast<sr_ethernet_hdr_t*>(frame.data()), dstMac, out.mac, ethertype_ip);
    // The reply simply swaps the request's addresses: it is sourced from the
    // router address that was pinged, whichever interface it arrived on.
    fillIpHeader(reinterpret_cast<sr_ip_hdr_t*>(frame.data() + ETH_HDR_LEN), totalLen, ip_protocol_icmp,
                 request.dst(), request.src());

    uint8_t* icmp = frame.data() + ETH_HDR_LEN + IP_MIN_HDR_LEN;
    std::memcpy(icmp, request.payload, icmpLen);
    auto* icmpHdr = reinterpret_cast<sr_icmp_hdr_t*>(icmp);
    icmpHdr->icmp_type = icmp_echo_reply;
    icmpHdr->icmp_code = 0;
    icmpHdr->icmp_sum = 0;
    icmpHdr->icmp_sum = cksum(icmp, static_cast<int>(icmpLen));
    return frame;
}

Packet buildIcmpError(uint8_t type, uint8_t code, const RoutingInterface& out, ip_addr srcIp,
                      const mac_addr& dstMac, const IpView& original) {
    const std::size_t totalLen = IP_MIN_HDR_LEN + ICMP_T3_HDR_LEN;
    Packet frame(ETH_HDR_LEN + totalLen, 0);

    fillEthHeader(reinterpret_cast<sr_ethernet_hdr_t*>(frame.data()), dstMac, out.mac, ethertype_ip);
    fillIpHeader(reinterpret_cast<sr_ip_hdr_t*>(frame.data() + ETH_HDR_LEN), totalLen, ip_protocol_icmp,
                 srcIp, original.src());

    auto* icmp = reinterpret_cast<sr_icmp_t3_hdr_t*>(frame.data() + ETH_HDR_LEN + IP_MIN_HDR_LEN);
    icmp->icmp_type = type;
    icmp->icmp_code = code;
    icmp->icmp_sum = 0;
    icmp->unused = 0;
    icmp->next_mtu = 0;
    // Data: the original IP header plus the first 8 bytes of its payload. If
    // the original packet is shorter than that, the remainder stays zero.
    const std::size_t copyLen = std::min<std::size_t>(ICMP_DATA_SIZE, original.totalLen);
    std::memcpy(icmp->data, original.hdr, copyLen);
    icmp->icmp_sum = cksum(icmp, static_cast<int>(ICMP_T3_HDR_LEN));
    return frame;
}

Packet makeForwardedFrame(const Packet& original, const mac_addr& srcMac, const mac_addr& dstMac) {
    Packet frame = original;
    auto* eth = reinterpret_cast<sr_ethernet_hdr_t*>(frame.data());
    std::memcpy(eth->ether_dhost, dstMac.data(), ETHER_ADDR_LEN);
    std::memcpy(eth->ether_shost, srcMac.data(), ETHER_ADDR_LEN);

    auto* ip = reinterpret_cast<sr_ip_hdr_t*>(frame.data() + ETH_HDR_LEN);
    ip->ip_ttl -= 1;
    ip->ip_sum = 0;
    ip->ip_sum = cksum(ip, static_cast<int>(ip->ip_hl) * 4);
    return frame;
}

std::string ipToString(ip_addr ip) {
    const uint32_t host = ntohl(ip);
    return fmt::format("{}.{}.{}.{}", (host >> 24) & 0xff, (host >> 16) & 0xff, (host >> 8) & 0xff, host & 0xff);
}

std::string macToString(const mac_addr& mac) {
    return fmt::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

}  // namespace pkt
