#pragma once

#include <unordered_map>
#include <map>
#include <vector>
#include <mutex>
#include <string>
#include "parser.h"

struct IcmpEchoKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t id;
    uint16_t seq;

    bool operator==(const IcmpEchoKey& other) const {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               id == other.id &&
               seq == other.seq;
    }
};

struct IcmpEchoKeyHash {
    std::size_t operator()(const IcmpEchoKey& key) const {
        std::hash<uint32_t> hash_u32;
        std::hash<uint16_t> hash_u16;
        
        size_t h1 = hash_u32(key.src_ip);
        size_t h2 = hash_u32(key.dst_ip);
        size_t h3 = hash_u16(key.id);
        size_t h4 = hash_u16(key.seq);
        
        size_t seed = 0;
        seed ^= h1 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h2 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h3 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h4 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        return seed;
    }
};

class IcmpAnalyzer {
public:
    IcmpAnalyzer();
    ~IcmpAnalyzer() = default;

    // Process parsed ICMP packet
    void process_packet(const ParsedPacket& pkt);

    // Get stats
    double get_min_rtt() const;
    double get_max_rtt() const;
    double get_avg_rtt() const;
    double get_p95_rtt() const;
    uint64_t get_rtt_count() const;

    // Type/Code breakdown: returns map of "Type X Code Y" -> count
    std::map<std::string, uint64_t> get_type_code_breakdown() const;

    // Get the actual list of RTTs (useful for Prometheus histogram generation)
    std::vector<double> get_rtt_samples() const;

private:
    mutable std::mutex icmp_mutex_;

    // Map of outgoing requests: (src, dst, id, seq) -> timestamp
    std::unordered_map<IcmpEchoKey, double, IcmpEchoKeyHash> outstanding_requests_;

    // RTT samples
    std::vector<double> rtt_samples_;
    double min_rtt_ = 0.0;
    double max_rtt_ = 0.0;
    double sum_rtt_ = 0.0;

    // Type/Code breakdown: (type, code) -> count
    std::map<std::pair<uint8_t, uint8_t>, uint64_t> type_code_counts_;
};
