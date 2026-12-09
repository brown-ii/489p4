#ifndef STATICROUTER_H
#define STATICROUTER_H
#include <vector>
#include <memory>
#include <mutex>
#include <string>

#include "ArpCache.h"
#include "IPacketSender.h"
#include "IRoutingTable.h"
#include "IStaticRouter.h"
#include "PacketUtils.h"

class StaticRouter : public IStaticRouter {
public:
    StaticRouter(
        std::unique_ptr<ArpCache> arpCache, 
        std::shared_ptr<IRoutingTable> routingTable,
        std::shared_ptr<IPacketSender> packetSender);

    virtual void handlePacket(std::vector<uint8_t> packet, std::string iface) override;

private:
    /** Processes an ARP packet received on inIface. */
    void handleArp(const Packet& packet, const RoutingInterface& inIface);

    /** Processes an IPv4 packet received on inIface. */
    void handleIp(const Packet& packet, const RoutingInterface& inIface);

    /** Processes an IPv4 packet addressed to one of the router's own IPs. */
    void handleLocalIp(const Packet& packet, const pkt::IpView& ip, const RoutingInterface& inIface);

    /** Forwards an IPv4 packet addressed elsewhere. */
    void forwardIp(const Packet& packet, const pkt::IpView& ip, const RoutingInterface& inIface);

    /** Sends an ICMP error about packet back to its sender on the interface it arrived on. */
    void sendIcmpError(uint8_t type, uint8_t code, ip_addr srcIp, const Packet& packet,
                       const pkt::IpView& ip, const RoutingInterface& inIface);

    // Recursive so a packet sender that hands packets straight back to
    // handlePacket from inside sendPacket does not deadlock.
    std::recursive_mutex mutex;

    std::shared_ptr<IRoutingTable> routingTable;
    std::shared_ptr<IPacketSender> packetSender;

    std::unique_ptr<ArpCache> arpCache;
};


#endif //STATICROUTER_H
