#ifndef ARPCACHE_H
#define ARPCACHE_H

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "IPacketSender.h"
#include "IRoutingTable.h"
#include "RouterTypes.h"

/** A resolved IP -> MAC mapping learned from an ARP reply. */
struct ArpEntry {
    std::chrono::steady_clock::time_point timeAdded;
    mac_addr mac{};
};

/** A frame waiting for the MAC address of its next hop. */
struct PendingPacket {
    Packet frame;           /**< The frame exactly as received (TTL not yet decremented). */
    std::string outIface;   /**< Interface the frame will be forwarded on. */
    std::string inIface;    /**< Interface the frame arrived on (may be empty if unknown). */
};

/** An outstanding ARP request together with the packets waiting on it. */
struct ArpRequest {
    ip_addr ip = 0;                                   /**< Next-hop IP being resolved. */
    std::string iface;                                /**< Interface the requests are sent on. */
    std::chrono::steady_clock::time_point lastSent;   /**< When the last request went out. */
    int timesSent = 0;                                /**< Number of requests sent so far. */
    std::vector<PendingPacket> packets;
};

/**
 * ARP cache plus ARP request queue.
 *
 * Entries expire entryTimeout after being added. A background thread calls
 * tick() every tickInterval, which resends outstanding ARP requests every
 * resendInterval and gives up (sending ICMP host unreachable to the sender of
 * every queued packet) after pkt::ARP_MAX_REQUESTS requests went unanswered.
 */
class ArpCache {
public:
    ArpCache(
        std::chrono::milliseconds entryTimeout,
        std::chrono::milliseconds tickInterval,
        std::chrono::milliseconds resendInterval,
        std::shared_ptr<IPacketSender> packetSender, 
        std::shared_ptr<IRoutingTable> routingTable);

    ~ArpCache();

    /** Resends / expires outstanding ARP requests and drops stale cache entries. */
    void tick();

    /**
     * Records ip -> mac and forwards every packet that was waiting on ip.
     * Unconditional: callers that must only accept solicited replies use
     * handleReply() instead.
     */
    void addEntry(uint32_t ip, const mac_addr& mac);

    /**
     * Handles an ARP reply received on iface. The mapping is only cached (and
     * waiting packets only forwarded) if the router itself has an outstanding
     * request for ip on that interface.
     * @return true if the reply was accepted.
     */
    bool handleReply(uint32_t ip, const mac_addr& mac, const std::string& iface);

    /** Returns the cached, unexpired MAC for ip, if any. */
    std::optional<mac_addr> getEntry(uint32_t ip);

    /**
     * Queues a frame (as received) for forwarding on iface once ip resolves,
     * sending an ARP request immediately if none is outstanding for ip.
     * inIface is the interface the frame arrived on; it is used to return an
     * ICMP host unreachable to the sender if resolution fails.
     */
    void queuePacket(uint32_t ip, const Packet& packet, const std::string& iface,
                     const std::string& inIface = "");

    /** True if an ARP request for ip is currently outstanding. */
    bool hasPendingRequest(uint32_t ip);

private:
    void loop();

    /** Frames produced while holding `mutex`; they are sent after it is released. */
    using Outbox = std::vector<std::pair<Packet, std::string>>;

    // The helpers below expect the caller to hold `mutex`. They never send
    // directly: sending happens through flush() once the lock is dropped, so a
    // packet sender that re-enters the router synchronously cannot deadlock.
    void prepareArpRequest(ArpRequest& request, std::chrono::steady_clock::time_point now, Outbox& out);
    void prepareFlush(ArpRequest& request, const mac_addr& mac, Outbox& out);
    void prepareHostUnreachable(const PendingPacket& pending, Outbox& out);
    void flush(Outbox& out);

    std::chrono::milliseconds entryTimeout;
    std::chrono::milliseconds tickInterval;
    std::chrono::milliseconds resendInterval;

    std::unique_ptr<std::thread> thread;
    std::atomic<bool> shutdown = false;

    std::mutex mutex;
    std::shared_ptr<IPacketSender> packetSender;
    std::shared_ptr<IRoutingTable> routingTable;

    std::unordered_map<ip_addr, ArpEntry> entries;
    std::unordered_map<ip_addr, ArpRequest> requests;
};



#endif //ARPCACHE_H
