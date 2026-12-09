#include "ArpCache.h"

#include <thread>
#include <cstring>
#include <spdlog/spdlog.h>

#include "PacketUtils.h"
#include "protocol.h"
#include "utils.h"


ArpCache::ArpCache(
    std::chrono::milliseconds entryTimeout, 
    std::chrono::milliseconds tickInterval, 
    std::chrono::milliseconds resendInterval,
    std::shared_ptr<IPacketSender> packetSender, 
    std::shared_ptr<IRoutingTable> routingTable)
: entryTimeout(entryTimeout)
, tickInterval(tickInterval)
, resendInterval(resendInterval)
, packetSender(std::move(packetSender))
, routingTable(std::move(routingTable)) {
    thread = std::make_unique<std::thread>(&ArpCache::loop, this);
}

ArpCache::~ArpCache() {
    shutdown = true;
    if (thread && thread->joinable()) {
        thread->join();
    }
}

void ArpCache::loop() {
    while (!shutdown) {
        tick();
        std::this_thread::sleep_for(tickInterval);
    }
}

void ArpCache::tick() {
    Outbox out;
    {
        std::unique_lock lock(mutex);

        const auto now = std::chrono::steady_clock::now();

        for (auto it = requests.begin(); it != requests.end();) {
            ArpRequest& request = it->second;
            if (now - request.lastSent < resendInterval) {
                ++it;
                continue;
            }

            if (request.timesSent >= pkt::ARP_MAX_REQUESTS) {
                spdlog::warn("No ARP reply for {} after {} requests; sending host unreachable for {} packet(s)",
                             pkt::ipToString(request.ip), request.timesSent, request.packets.size());
                for (const auto& pending : request.packets) {
                    prepareHostUnreachable(pending, out);
                }
                it = requests.erase(it);
                continue;
            }

            prepareArpRequest(request, now, out);
            ++it;
        }

        // Remove entries that have been in the cache for too long
        std::erase_if(entries, [this](const auto& entry) {
            return std::chrono::steady_clock::now() - entry.second.timeAdded >= entryTimeout;
        });
    }
    flush(out);
}

void ArpCache::addEntry(uint32_t ip, const mac_addr& mac) {
    Outbox out;
    {
        std::unique_lock lock(mutex);

        entries[ip] = ArpEntry{std::chrono::steady_clock::now(), mac};
        spdlog::info("ARP cache: {} is at {}", pkt::ipToString(ip), pkt::macToString(mac));

        auto it = requests.find(ip);
        if (it != requests.end()) {
            prepareFlush(it->second, mac, out);
            requests.erase(it);
        }
    }
    flush(out);
}

bool ArpCache::handleReply(uint32_t ip, const mac_addr& mac, const std::string& iface) {
    Outbox out;
    {
        std::unique_lock lock(mutex);

        auto it = requests.find(ip);
        if (it == requests.end()) {
            spdlog::debug("Ignoring ARP reply for {}: no outstanding request", pkt::ipToString(ip));
            return false;
        }
        if (it->second.iface != iface) {
            spdlog::debug("Ignoring ARP reply for {} on {}: request was sent on {}",
                          pkt::ipToString(ip), iface, it->second.iface);
            return false;
        }

        entries[ip] = ArpEntry{std::chrono::steady_clock::now(), mac};
        spdlog::info("ARP cache: {} is at {}", pkt::ipToString(ip), pkt::macToString(mac));
        prepareFlush(it->second, mac, out);
        requests.erase(it);
    }
    flush(out);
    return true;
}

std::optional<mac_addr> ArpCache::getEntry(uint32_t ip) {
    std::unique_lock lock(mutex);

    auto it = entries.find(ip);
    if (it == entries.end()) {
        return std::nullopt;
    }
    if (std::chrono::steady_clock::now() - it->second.timeAdded >= entryTimeout) {
        entries.erase(it);
        return std::nullopt;
    }
    return it->second.mac;
}

void ArpCache::queuePacket(uint32_t ip, const Packet& packet, const std::string& iface,
                           const std::string& inIface) {
    Outbox out;
    {
        std::unique_lock lock(mutex);

        auto it = requests.find(ip);
        if (it == requests.end()) {
            ArpRequest request;
            request.ip = ip;
            request.iface = iface;
            it = requests.emplace(ip, std::move(request)).first;
            it->second.packets.push_back({packet, iface, inIface});
            // No request has gone out for this IP yet: send one right away.
            prepareArpRequest(it->second, std::chrono::steady_clock::now(), out);
        } else {
            // A request was sent within the last resendInterval; just wait on it.
            it->second.packets.push_back({packet, iface, inIface});
        }
    }
    flush(out);
}

bool ArpCache::hasPendingRequest(uint32_t ip) {
    std::unique_lock lock(mutex);
    return requests.contains(ip);
}

void ArpCache::prepareArpRequest(ArpRequest& request, std::chrono::steady_clock::time_point now, Outbox& out) {
    request.lastSent = now;
    request.timesSent += 1;

    auto iface = pkt::findInterface(*routingTable, request.iface);
    if (!iface) {
        spdlog::error("Cannot send ARP request for {}: unknown interface {}",
                      pkt::ipToString(request.ip), request.iface);
        return;
    }

    spdlog::info("Sending ARP request {}/{} for {} on {}", request.timesSent, pkt::ARP_MAX_REQUESTS,
                 pkt::ipToString(request.ip), request.iface);
    out.emplace_back(pkt::buildArpRequest(*iface, request.ip), request.iface);
}

void ArpCache::prepareFlush(ArpRequest& request, const mac_addr& mac, Outbox& out) {
    for (const auto& pending : request.packets) {
        auto iface = pkt::findInterface(*routingTable, pending.outIface);
        if (!iface) {
            spdlog::error("Dropping queued packet: unknown interface {}", pending.outIface);
            continue;
        }
        spdlog::info("Forwarding queued packet to {} on {}", pkt::ipToString(request.ip), pending.outIface);
        out.emplace_back(pkt::makeForwardedFrame(pending.frame, iface->mac, mac), pending.outIface);
    }
    request.packets.clear();
}

void ArpCache::prepareHostUnreachable(const PendingPacket& pending, Outbox& out) {
    auto original = pkt::parseIp(pending.frame);
    if (!original) {
        spdlog::error("Cannot send host unreachable: queued frame is not a valid IP packet");
        return;
    }

    // Reply on the interface the packet came in on, to the MAC it came from.
    // If that is unknown, fall back to routing toward the original sender.
    std::string replyIface = pending.inIface;
    if (replyIface.empty()) {
        auto route = routingTable->getRoutingEntry(original->src());
        if (!route) {
            spdlog::error("Cannot send host unreachable to {}: no route", pkt::ipToString(original->src()));
            return;
        }
        replyIface = route->iface;
    }

    auto iface = pkt::findInterface(*routingTable, replyIface);
    if (!iface) {
        spdlog::error("Cannot send host unreachable: unknown interface {}", replyIface);
        return;
    }

    spdlog::info("Sending ICMP host unreachable to {} on {}", pkt::ipToString(original->src()), replyIface);
    out.emplace_back(pkt::buildIcmpError(pkt::icmp_dest_unreachable, pkt::icmp_code_host_unreachable, *iface,
                                         iface->ip, pkt::ethSrc(pending.frame), *original),
                     replyIface);
}

void ArpCache::flush(Outbox& out) {
    for (auto& [packet, iface] : out) {
        packetSender->sendPacket(std::move(packet), iface);
    }
    out.clear();
}
