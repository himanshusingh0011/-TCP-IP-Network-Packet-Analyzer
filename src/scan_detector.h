#pragma once

#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <mutex>
#include <string>
#include "parser.h"

struct PortScanAlert {
    uint32_t src_ip;
    size_t unique_ports_count;
    double time_window;
    double alert_time;
    std::vector<uint16_t> probed_ports;
};

class ScanDetector {
public:
    ScanDetector(double window_size = 10.0, size_t threshold = 20, double cooldown_period = 60.0);
    ~ScanDetector() = default;

    // Analyze packet for port scanning behavior
    void process_packet(const ParsedPacket& pkt);

    // Get count of detected alerts
    uint64_t get_alerts_count() const;

    // Get count of alerts per IP
    std::unordered_map<uint32_t, uint64_t> get_scanner_counts() const;

    // Get list of all alerts generated
    std::vector<PortScanAlert> get_alerts() const;

private:
    void record_syn(uint32_t src_ip, uint16_t dest_port, double timestamp);

    double window_size_;
    size_t threshold_;
    double cooldown_period_;

    mutable std::mutex detector_mutex_;

    // Maps src_ip -> list of (timestamp, dest_port)
    std::unordered_map<uint32_t, std::vector<std::pair<double, uint16_t>>> syn_history_;

    // Maps src_ip -> cooldown expiration timestamp
    std::unordered_map<uint32_t, double> cooldown_map_;

    // List of all generated alerts
    std::vector<PortScanAlert> alerts_;

    // Cumulative alert count per scanner IP
    std::unordered_map<uint32_t, uint64_t> scanner_counts_;
};
