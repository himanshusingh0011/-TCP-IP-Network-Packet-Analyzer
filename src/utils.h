#pragma once

#include <string>
#include <cstdint>
#include <functional>

// 5-tuple representing a TCP/UDP connection
struct FlowKey {
    uint32_t ip_src;   // Host byte order
    uint32_t ip_dst;   // Host byte order
    uint16_t port_src; // Host byte order
    uint16_t port_dst; // Host byte order
    uint8_t protocol;

    bool operator==(const FlowKey& other) const {
        return ip_src == other.ip_src &&
               ip_dst == other.ip_dst &&
               port_src == other.port_src &&
               port_dst == other.port_dst &&
               protocol == other.protocol;
    }
};

// Custom hash for FlowKey
struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const {
        std::hash<uint32_t> hash_u32;
        std::hash<uint16_t> hash_u16;
        std::hash<uint8_t> hash_u8;
        
        size_t h1 = hash_u32(key.ip_src);
        size_t h2 = hash_u32(key.ip_dst);
        size_t h3 = hash_u16(key.port_src);
        size_t h4 = hash_u16(key.port_dst);
        size_t h5 = hash_u8(key.protocol);
        
        // Combine hashes (boost hash_combine style)
        size_t seed = 0;
        seed ^= h1 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h2 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h3 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h4 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        seed ^= h5 + 0x9e3779b9 + (seed << 6) + (seed >> 2);
        return seed;
    }
};

// Returns a canonically ordered FlowKey (independent of packet direction)
FlowKey get_canonical_key(uint32_t ip_a, uint32_t ip_b, uint16_t port_a, uint16_t port_b, uint8_t protocol);

// Formats IP address in host byte order to dotted decimal string
std::string ip_to_string(uint32_t ip_host_order);

// Formats protocol byte to string name
std::string protocol_to_string(uint8_t protocol);

// High-precision clock time in seconds since epoch
double get_current_time_seconds();
