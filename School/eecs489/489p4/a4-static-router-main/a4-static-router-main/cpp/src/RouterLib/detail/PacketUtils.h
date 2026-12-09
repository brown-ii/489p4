#ifndef PACKETUTILS_H
#define PACKETUTILS_H

/*
 * Helpers shared by StaticRouter and ArpCache for parsing and building the
 * raw Ethernet / ARP / IPv4 / ICMP frames the router deals with.
 *
 * Conventions:
 *  - All multi-byte header fields inside packets are in network byte order.
 *  - ip_addr values are kept in network byte order (as the routing table and
 *    interface update deliver them).
 */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

#include "IRoutingTable.h"
#include "RouterTypes.h"
#include "protocol.h"

namespace pkt {

constexpr std::size_t ETH_HDR_LEN = sizeof(sr_ethernet_hdr_t);      // 14
constexpr std::size_t ARP_HDR_LEN = sizeof(sr_arp_hdr_t);           // 28
constexpr std::size_t IP_MIN_HDR_LEN = sizeof(sr_ip_hdr_t);         // 20
constexpr std::size_t ICMP_HDR_LEN = sizeof(sr_icmp_hdr_t);         // 4
constexpr std::size_t ICMP_T3_HDR_LEN = sizeof(sr_icmp_t3_hdr_t);   // 36

constexpr mac_addr BROADCAST_MAC = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr mac_addr ZERO_MAC = {0, 0, 0, 0, 0, 0};

/** Number of ARP requests sent before giving up on a next hop. */
constexpr int ARP_MAX_REQUESTS = 7;

enum IcmpType : uint8_t {
    icmp_echo_reply = 0,
    icmp_dest_unreachable = 3,
    icmp_echo_request = 8,
    icmp_time_exceeded = 11,
};

enum IcmpCode : uint8_t {
    icmp_code_net_unreachable = 0,
    icmp_code_host_unreachable = 1,
    icmp_code_port_unreachable = 3,
    icmp_code_ttl_exceeded = 0,
};

/**
 * A validated, read-only view of the IPv4 packet carried by an Ethernet frame.
 * Pointers reference the frame the view was created from; the frame must
 * outlive the view.
 */
struct IpView {
    const sr_ip_hdr_t* hdr = nullptr;   /**< IPv4 header (starts at frame + 14). */
    std::size_t hdrLen = 0;             /**< Header length in bytes (ip_hl * 4). */
    std::size_t totalLen = 0;           /**< Total IP packet length (ip_len). */
    const uint8_t* payload = nullptr;   /**< First byte after the IP header. */
    std::size_t payloadLen = 0;         /**< totalLen - hdrLen. */

    ip_addr src() const { return hdr->ip_src; }
    ip_addr dst() const { return hdr->ip_dst; }
    uint8_t protocol() const { return hdr->ip_p; }
    uint8_t ttl() const { return hdr->ip_ttl; }
};

/**
 * Parses the IPv4 packet inside an Ethernet frame, checking that every length
 * field is consistent with the amount of data available. The frame may carry
 * trailing padding after the IP packet; that is allowed and ignored.
 * Does NOT verify the checksum.
 */
std::optional<IpView> parseIp(const Packet& frame);

/** Returns true if the IPv4 header checksum is valid. */
bool verifyIpChecksum(const IpView& ip);

/** Returns true if the ICMP checksum over the whole IP payload is valid. */
bool verifyIcmpChecksum(const IpView& ip);

/** Looks up an interface by name without throwing. */
std::optional<RoutingInterface> findInterface(IRoutingTable& table, const std::string& name);

/** Returns true if ip is the address of any of the router's interfaces. */
bool isRouterIp(IRoutingTable& table, ip_addr ip);

/** Reads the source / destination MAC of an Ethernet frame (frame must hold a header). */
mac_addr ethSrc(const Packet& frame);
mac_addr ethDst(const Packet& frame);

/** Broadcast ARP request for targetIp, sent from interface out. */
Packet buildArpRequest(const RoutingInterface& out, ip_addr targetIp);

/** Unicast ARP reply from interface out to the requester (targetMac / targetIp). */
Packet buildArpReply(const RoutingInterface& out, const mac_addr& targetMac, ip_addr targetIp);

/**
 * ICMP echo reply answering the echo request described by request. The reply
 * is addressed to the request's source, from the request's destination
 * address, and carries the request's ICMP payload (identifier, sequence, data).
 */
Packet buildEchoReply(const RoutingInterface& out, const mac_addr& dstMac, const IpView& request);

/**
 * ICMP error (type 3 or type 11) about the packet original. The ICMP data
 * field holds the start of the original IP packet (header + 8 bytes).
 * srcIp is the IP source address to use for the ICMP packet.
 */
Packet buildIcmpError(uint8_t type, uint8_t code, const RoutingInterface& out, ip_addr srcIp,
                      const mac_addr& dstMac, const IpView& original);

/**
 * Builds the frame to forward for original: a copy with the TTL decremented,
 * the IP checksum recomputed and the Ethernet addresses rewritten. Any padding
 * after the IP packet is preserved. original must have passed parseIp.
 */
Packet makeForwardedFrame(const Packet& original, const mac_addr& srcMac, const mac_addr& dstMac);

/** Dotted-quad text for a network-order IP address (for logging). */
std::string ipToString(ip_addr ip);

/** Colon-separated hex text for a MAC address (for logging). */
std::string macToString(const mac_addr& mac);

}  // namespace pkt

#endif  // PACKETUTILS_H
