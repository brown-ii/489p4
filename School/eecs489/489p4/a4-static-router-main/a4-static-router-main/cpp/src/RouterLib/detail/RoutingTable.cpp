#include "RoutingTable.h"

#include <arpa/inet.h>
#include <bit>
#include <fstream>
#include <sstream>
#include <spdlog/spdlog.h>

namespace {

/** Strips a trailing comment and surrounding whitespace (handles CRLF files). */
std::string cleanLine(std::string line) {
    const auto hash = line.find('#');
    if (hash != std::string::npos) {
        line.erase(hash);
    }
    const char* ws = " \t\r\n\v\f";
    const auto first = line.find_first_not_of(ws);
    if (first == std::string::npos) {
        return "";
    }
    const auto last = line.find_last_not_of(ws);
    return line.substr(first, last - first + 1);
}

/** Prefix length of a mask; for a contiguous mask this is the number of leading ones. */
int prefixLength(uint32_t mask) {
    return std::popcount(mask);
}

}  // namespace

RoutingTable::RoutingTable(const std::filesystem::path& routingTablePath) {
    if (!std::filesystem::exists(routingTablePath)) {
        throw std::runtime_error("Routing table file does not exist");
    }

    std::ifstream file(routingTablePath);
    if (!file.is_open()) {
        throw std::runtime_error("Failed to open routing table file");
    }

    std::string rawLine;
    while (std::getline(file, rawLine)) {
        const std::string line = cleanLine(rawLine);
        if (line.empty()) {
            continue;  // blank or comment-only line
        }

        std::istringstream iss(line);
        std::string dest, gateway, mask, iface;
        iss >> dest >> gateway >> mask >> iface;

        uint32_t dest_ip, gateway_ip, subnet_mask;

        if (inet_pton(AF_INET, dest.c_str(), &dest_ip) != 1 ||
            inet_pton(AF_INET, gateway.c_str(), &gateway_ip) != 1 ||
            inet_pton(AF_INET, mask.c_str(), &subnet_mask) != 1) {
            spdlog::error("Invalid IP address format in routing table file: {}", line);
            throw std::runtime_error("Invalid IP address format in routing table file");
        }
        if (iface.empty()) {
            spdlog::error("Missing interface name in routing table file: {}", line);
            throw std::runtime_error("Missing interface name in routing table file");
        }

        routingEntries.push_back({dest_ip, gateway_ip, subnet_mask, iface});
    }

    spdlog::info("Loaded {} routing entries from {}", routingEntries.size(), routingTablePath.string());
}

std::optional<RoutingEntry> RoutingTable::getRoutingEntry(ip_addr ip) {
    // Longest prefix match. All values (ip, dest, mask) are in network byte
    // order, which does not matter for the bitwise comparison. Among entries
    // with the same prefix length the first one listed wins.
    std::optional<RoutingEntry> best;
    int bestLength = -1;

    for (const auto& entry : routingEntries) {
        if ((ip & entry.mask) != (entry.dest & entry.mask)) {
            continue;
        }
        const int length = prefixLength(entry.mask);
        if (length > bestLength) {
            bestLength = length;
            best = entry;
        }
    }

    return best;
}

RoutingInterface RoutingTable::getRoutingInterface(const std::string& iface) {
    return routingInterfaces.at(iface);
}

void RoutingTable::setRoutingInterface(const std::string& iface, const mac_addr& mac, const ip_addr& ip) {
    routingInterfaces[iface] = {iface, mac, ip};
}

const std::unordered_map<std::string, RoutingInterface>& RoutingTable::getRoutingInterfaces() const
{
    return routingInterfaces;
}
