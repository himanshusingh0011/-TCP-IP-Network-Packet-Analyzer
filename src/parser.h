#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <unordered_map>
#include <mutex>
#include "utils.h"

// Parsed protocol structures

struct ParsedEthernet {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t ether_type;
};

struct ParsedIPv4 {
    uint8_t ihl;
    uint8_t version;
    uint16_t total_len;
    uint16_t id;
    uint16_t fragment_offset; // in bytes
    bool flags_df;
    bool flags_mf;
    uint8_t ttl;
    uint8_t protocol;
    uint32_t src_ip; // host order
    uint32_t dst_ip; // host order
};

struct ParsedTCP {
    uint16_t src_port; // host order
    uint16_t dst_port; // host order
    uint32_t seq;      // host order
    uint32_t ack;      // host order
    uint8_t data_offset;
    uint8_t flags;     // raw flags byte
    bool flag_fin;
    bool flag_syn;
    bool flag_rst;
    bool flag_psh;
    bool flag_ack;
    bool flag_urg;
    uint16_t window_size;
    
    // TCP Options
    bool has_timestamps = false;
    uint32_t ts_val = 0;
    uint32_t ts_ecr = 0;
    bool has_mss = false;
    uint16_t mss = 0;
    bool has_ws = false;
    uint8_t ws = 0;
};

struct ParsedUDP {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t len;
};

struct ParsedICMP {
    uint8_t type;
    uint8_t code;
    bool is_echo = false;
    uint16_t echo_id = 0;
    uint16_t echo_seq = 0;
};

// Represents a fully parsed packet
struct ParsedPacket {
    double timestamp; // seconds since epoch
    uint32_t raw_len;
    bool is_valid = false;
    std::string malformed_reason;

    ParsedEthernet eth;
    ParsedIPv4 ip;
    
    bool has_tcp = false;
    ParsedTCP tcp;
    
    bool has_udp = false;
    ParsedUDP udp;
    
    bool has_icmp = false;
    ParsedICMP icmp;

    // Payload start and length
    const uint8_t* payload = nullptr;
    uint32_t payload_len = 0;
};

// IP Fragment Reassembly structures
struct Fragment {
    uint16_t offset;
    std::vector<uint8_t> data;
};

struct ReassemblyBuffer {
    double last_updated;
    uint16_t total_len; // 0 if last fragment (MF=0) not seen yet
    bool last_seen;
    std::vector<Fragment> fragments;
};

// Hash for IP reassembly key: (src_ip, dst_ip, id, protocol)
struct ReassemblyKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t id;
    uint8_t protocol;

    bool operator==(const ReassemblyKey& other) const {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               id == other.id &&
               protocol == other.protocol;
    }
};

struct ReassemblyKeyHash {
    std::size_t operator()(const ReassemblyKey& key) const {
        std::hash<uint32_t> hash_u32;
        std::hash<uint16_t> hash_u16;
        std::hash<uint8_t> hash_u8;
        
        size_t h1 = hash_u32(key.src_ip);
        size_t h2 = hash_u32(key.dst_ip);
        size_t h3 = hash_u16(key.id);
        size_t h4 = hash_u8(key.protocol);
        
        size_t seed = 0;
        seed ^= h1 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h2 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h3 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h4 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        return seed;
    }
};

class PacketParser {
public:
    PacketParser();
    ~PacketParser() = default;

    // Parses a raw packet captured by libpcap
    // link_type is DLT_EN10MB, DLT_NULL, or DLT_RAW from libpcap
    ParsedPacket parse_packet(const struct pcap_pkthdr* header, const uint8_t* packet_bytes, int link_type);

private:
    // Evicts stale fragments (>30 seconds)
    void evict_stale_fragments(double current_time);

    // Processes IP fragments and returns reassembled payload if complete
    std::vector<uint8_t> process_fragment(const ParsedIPv4& ip, const uint8_t* payload, uint32_t payload_len, double current_time);

    std::unordered_map<ReassemblyKey, ReassemblyBuffer, ReassemblyKeyHash> fragment_map_;
    std::mutex fragment_mutex_;
    double last_cleanup_time_ = 0.0;
};
