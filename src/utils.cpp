#include "utils.h"
#include <chrono>
#include <sstream>
#include <iomanip>

FlowKey get_canonical_key(uint32_t ip_a, uint32_t ip_b, uint16_t port_a, uint16_t port_b, uint8_t protocol) {
    if (ip_a < ip_b) {
        return {ip_a, ip_b, port_a, port_b, protocol};
    } else if (ip_a > ip_b) {
        return {ip_b, ip_a, port_b, port_a, protocol};
    } else {
        if (port_a <= port_b) {
            return {ip_a, ip_b, port_a, port_b, protocol};
        } else {
            return {ip_b, ip_a, port_b, port_a, protocol};
        }
    }
}

std::string ip_to_string(uint32_t ip_host_order) {
    std::ostringstream oss;
    oss << ((ip_host_order >> 24) & 0xFF) << "."
        << ((ip_host_order >> 16) & 0xFF) << "."
        << ((ip_host_order >> 8) & 0xFF) << "."
        << (ip_host_order & 0xFF);
    return oss.str();
}

std::string protocol_to_string(uint8_t protocol) {
    switch (protocol) {
        case 6:  return "TCP";
        case 17: return "UDP";
        case 1:  return "ICMP";
        default: return "Protocol-" + std::to_string(protocol);
    }
}

double get_current_time_seconds() {
    auto now = std::chrono::high_resolution_clock::now();
    auto duration = now.time_since_epoch();
    return std::chrono::duration<double>(duration).count();
}

#ifdef _WIN32
#include <cstdio>
#include <cstring>

extern "C" int inet_pton(int af, const char* src, void* dst) {
    if (af == 2) { // AF_INET
        unsigned int a, b, c, d;
        if (std::sscanf(src, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
            if (a <= 255 && b <= 255 && c <= 255 && d <= 255) {
                unsigned char* out = (unsigned char*)dst;
                out[0] = static_cast<unsigned char>(a);
                out[1] = static_cast<unsigned char>(b);
                out[2] = static_cast<unsigned char>(c);
                out[3] = static_cast<unsigned char>(d);
                return 1;
            }
        }
        return 0;
    }
    return 0; // Unsupported family or format
}

extern "C" const char* inet_ntop(int af, const void* src, char* dst, int size) {
    if (af == 2) { // AF_INET
        const unsigned char* bytes = (const unsigned char*)src;
        char buf[32];
        std::sprintf(buf, "%u.%u.%u.%u", bytes[0], bytes[1], bytes[2], bytes[3]);
        if (static_cast<int>(std::strlen(buf)) < size) {
            std::strcpy(dst, buf);
            return dst;
        }
    }
    return nullptr;
}
#endif

