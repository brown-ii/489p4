#include "StaticRouter.h"

#include <spdlog/spdlog.h>
#include <cstring>

#include "PacketUtils.h"
#include "protocol.h"
#include "utils.h"

StaticRouter::StaticRouter(
    std::unique_ptr<ArpCache> arpCache, 
    std::shared_ptr<IRoutingTable> routingTable,
    std::shared_ptr<IPacketSender> packetSender)
    : routingTable(routingTable)
    , packetSender(packetSender)
    , arpCache(std::move(arpCache))
{
}

void StaticRouter::handlePacket(std::vector<uint8_t> packet, std::string iface)
{
    std::unique_lock lock(mutex);

    if (packet.size() < sizeof(sr_ethernet_hdr_t))
    {
        spdlog::error("Packet is too small to contain an Ethernet header.");
        return;
    }

    auto inIface = pkt::findInterface(*routingTable, iface);
    if (!inIface) {
        spdlog::warn("Dropping packet received on unknown interface {}", iface);
        return;
    }

    const auto* eth = reinterpret_cast<const sr_ethernet_hdr_t*>(packet.data());
    const uint16_t type = ntohs(eth->ether_type);

    switch (type) {
        case ethertype_arp:
            handleArp(packet, *inIface);
            break;
        case ethertype_ip:
            handleIp(packet, *inIface);
            break;
        default:
            spdlog::debug("Ignoring frame with unsupported ethertype 0x{:04x} on {}", type, iface);
            break;
    }
}

void StaticRouter::handleArp(const Packet& packet, const RoutingInterface& inIface)
{
    if (packet.size() < pkt::ETH_HDR_LEN + pkt::ARP_HDR_LEN) {
        spdlog::warn("Dropping truncated ARP packet on {}", inIface.name);
        return;
    }

    const auto* arp = reinterpret_cast<const sr_arp_hdr_t*>(packet.data() + pkt::ETH_HDR_LEN);
    if (ntohs(arp->ar_hrd) != arp_hrd_ethernet || ntohs(arp->ar_pro) != ethertype_ip ||
        arp->ar_hln != ETHER_ADDR_LEN || arp->ar_pln != sizeof(ip_addr)) {
        spdlog::debug("Ignoring ARP packet for an unsupported hardware/protocol type on {}", inIface.name);
        return;
    }

    const mac_addr senderMac = make_mac_addr(const_cast<unsigned char*>(arp->ar_sha));

    switch (ntohs(arp->ar_op)) {
        case arp_op_request:
            // Only answer requests for the address of the interface the
            // request arrived on: each interface sits on its own LAN.
            if (arp->ar_tip != inIface.ip) {
                spdlog::debug("Ignoring ARP request for {} on {}", pkt::ipToString(arp->ar_tip), inIface.name);
                return;
            }
            spdlog::info("Replying to ARP request from {} for {} on {}", pkt::ipToString(arp->ar_sip),
                         pkt::ipToString(arp->ar_tip), inIface.name);
            packetSender->sendPacket(pkt::buildArpReply(inIface, senderMac, arp->ar_sip), inIface.name);
            break;

        case arp_op_reply:
            // Only replies to requests the router itself sent are cached.
            if (!arpCache->handleReply(arp->ar_sip, senderMac, inIface.name)) {
                spdlog::debug("Ignoring unsolicited ARP reply from {} on {}", pkt::ipToString(arp->ar_sip),
                              inIface.name);
            }
            break;

        default:
            spdlog::debug("Ignoring ARP packet with opcode {} on {}", ntohs(arp->ar_op), inIface.name);
            break;
    }
}

void StaticRouter::handleIp(const Packet& packet, const RoutingInterface& inIface)
{
    auto ip = pkt::parseIp(packet);
    if (!ip) {
        spdlog::warn("Dropping malformed IP packet on {}", inIface.name);
        return;
    }
    if (!pkt::verifyIpChecksum(*ip)) {
        spdlog::warn("Dropping IP packet with bad header checksum on {}", inIface.name);
        return;
    }

    if (pkt::isRouterIp(*routingTable, ip->dst())) {
        handleLocalIp(packet, *ip, inIface);
    } else {
        forwardIp(packet, *ip, inIface);
    }
}

void StaticRouter::handleLocalIp(const Packet& packet, const pkt::IpView& ip, const RoutingInterface& inIface)
{
    switch (ip.protocol()) {
        case ip_protocol_icmp: {
            if (ip.payloadLen < pkt::ICMP_HDR_LEN) {
                spdlog::warn("Dropping truncated ICMP packet on {}", inIface.name);
                return;
            }
            const auto* icmp = reinterpret_cast<const sr_icmp_hdr_t*>(ip.payload);
            if (icmp->icmp_type != pkt::icmp_echo_request) {
                spdlog::debug("Ignoring ICMP type {} addressed to the router", icmp->icmp_type);
                return;
            }
            if (!pkt::verifyIcmpChecksum(ip)) {
                spdlog::warn("Dropping echo request with bad ICMP checksum on {}", inIface.name);
                return;
            }
            spdlog::info("Echo request from {} for {}; sending echo reply on {}", pkt::ipToString(ip.src()),
                         pkt::ipToString(ip.dst()), inIface.name);
            // The requester's MAC is right there in the frame: no ARP needed.
            packetSender->sendPacket(pkt::buildEchoReply(inIface, pkt::ethSrc(packet), ip), inIface.name);
            return;
        }

        case ip_protocol_tcp:
        case ip_protocol_udp:
            spdlog::info("{} packet from {} for router address {}; sending port unreachable",
                         ip.protocol() == ip_protocol_tcp ? "TCP" : "UDP", pkt::ipToString(ip.src()),
                         pkt::ipToString(ip.dst()));
            // Sourced from the router address that was contacted, so
            // traceroute to an interface reports that interface.
            sendIcmpError(pkt::icmp_dest_unreachable, pkt::icmp_code_port_unreachable, ip.dst(), packet, ip,
                          inIface);
            return;

        default:
            spdlog::debug("Ignoring IP protocol {} addressed to the router", ip.protocol());
            return;
    }
}

void StaticRouter::forwardIp(const Packet& packet, const pkt::IpView& ip, const RoutingInterface& inIface)
{
    // TTL: a packet that arrives with TTL 0 is simply dropped; one whose TTL
    // reaches 0 after decrementing gets a time exceeded message.
    if (ip.ttl() == 0) {
        spdlog::warn("Dropping packet from {} with TTL 0", pkt::ipToString(ip.src()));
        return;
    }
    if (ip.ttl() == 1) {
        spdlog::info("TTL expired for packet from {} to {}; sending time exceeded", pkt::ipToString(ip.src()),
                     pkt::ipToString(ip.dst()));
        sendIcmpError(pkt::icmp_time_exceeded, pkt::icmp_code_ttl_exceeded, inIface.ip, packet, ip, inIface);
        return;
    }

    auto route = routingTable->getRoutingEntry(ip.dst());
    std::optional<RoutingInterface> outIface;
    if (route) {
        outIface = pkt::findInterface(*routingTable, route->iface);
        if (!outIface) {
            spdlog::error("Route for {} names unknown interface {}", pkt::ipToString(ip.dst()), route->iface);
        }
    }
    if (!route || !outIface) {
        spdlog::info("No route to {}; sending net unreachable", pkt::ipToString(ip.dst()));
        sendIcmpError(pkt::icmp_dest_unreachable, pkt::icmp_code_net_unreachable, inIface.ip, packet, ip,
                      inIface);
        return;
    }

    // A gateway of 0.0.0.0 means the destination is directly attached.
    const ip_addr nextHop = route->gateway != 0 ? route->gateway : ip.dst();

    auto mac = arpCache->getEntry(nextHop);
    if (mac) {
        spdlog::debug("Forwarding packet to {} via {} on {}", pkt::ipToString(ip.dst()), pkt::ipToString(nextHop),
                      outIface->name);
        packetSender->sendPacket(pkt::makeForwardedFrame(packet, outIface->mac, *mac), outIface->name);
    } else {
        spdlog::debug("Queueing packet to {} until {} resolves on {}", pkt::ipToString(ip.dst()),
                      pkt::ipToString(nextHop), outIface->name);
        arpCache->queuePacket(nextHop, packet, outIface->name, inIface.name);
    }
}

void StaticRouter::sendIcmpError(uint8_t type, uint8_t code, ip_addr srcIp, const Packet& packet,
                                 const pkt::IpView& ip, const RoutingInterface& inIface)
{
    // Errors go straight back to the previous hop: out the interface the
    // packet arrived on, to the MAC it came from. No ARP is needed.
    packetSender->sendPacket(pkt::buildIcmpError(type, code, inIface, srcIp, pkt::ethSrc(packet), ip),
                             inIface.name);
}
