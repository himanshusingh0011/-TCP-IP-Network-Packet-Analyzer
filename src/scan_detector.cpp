#include "scan_detector.h"
#include "utils.h"
#include <algorithm>
#include <iostream>

ScanDetector::ScanDetector(double window_size, size_t threshold, double cooldown_period)
    : window_size_(window_size), threshold_(threshold), cooldown_period_(cooldown_period) {}

void ScanDetector::process_packet(const ParsedPacket& pkt) {
    if (!pkt.is_valid || !pkt.has_tcp) return;

    // A port scan is characterized by SYN-only packets (SYN set, ACK not set)
    if (pkt.tcp.flag_syn && !pkt.tcp.flag_ack) {
        record_syn(pkt.ip.src_ip, pkt.tcp.dst_port, pkt.timestamp);
    }
}

void ScanDetector::record_syn(uint32_t src_ip, uint16_t dest_port, double timestamp) {
    std::lock_guard<std::mutex> lock(detector_mutex_);

    auto& history = syn_history_[src_ip];

    // Remove events older than the window
    double cutoff = timestamp - window_size_;
    history.erase(std::remove_if(history.begin(), history.end(),
        [cutoff](const std::pair<double, uint16_t>& event) {
            return event.first < cutoff;
        }), history.end());

    // Add new event
    history.push_back({timestamp, dest_port});

    // Count unique ports probed
    std::unordered_set<uint16_t> unique_ports;
    for (const auto& event : history) {
        unique_ports.insert(event.second);
    }

    if (unique_ports.size() > threshold_) {
        // Check cooldown
        double cooldown_exp = cooldown_map_[src_ip];
        if (timestamp >= cooldown_exp) {
            // Trigger alert
            PortScanAlert alert;
            alert.src_ip = src_ip;
            alert.unique_ports_count = unique_ports.size();
            alert.time_window = window_size_;
            alert.alert_time = timestamp;
            
            // Extract ports sorted for readability
            alert.probed_ports.assign(unique_ports.begin(), unique_ports.end());
            std::sort(alert.probed_ports.begin(), alert.probed_ports.end());

            alerts_.push_back(alert);
            scanner_counts_[src_ip]++;

            // Print to stdout immediately
            std::cout << "\n[ALERT] Port Scan Detected from IP: " << ip_to_string(src_ip)
                      << " | Probed " << alert.unique_ports_count << " distinct ports"
                      << " within last " << window_size_ << " seconds.\n"
                      << "  Targeted ports: ";
            for (size_t i = 0; i < std::min(alert.probed_ports.size(), (size_t)10); ++i) {
                std::cout << alert.probed_ports[i] << " ";
            }
            if (alert.probed_ports.size() > 10) {
                std::cout << "... (and " << (alert.probed_ports.size() - 10) << " more)";
            }
            std::cout << "\n" << std::endl;

            // Set cooldown
            cooldown_map_[src_ip] = timestamp + cooldown_period_;
        }
    }
}

uint64_t ScanDetector::get_alerts_count() const {
    std::lock_guard<std::mutex> lock(detector_mutex_);
    return alerts_.size();
}

std::unordered_map<uint32_t, uint64_t> ScanDetector::get_scanner_counts() const {
    std::lock_guard<std::mutex> lock(detector_mutex_);
    return scanner_counts_;
}

std::vector<PortScanAlert> ScanDetector::get_alerts() const {
    std::lock_guard<std::mutex> lock(detector_mutex_);
    return alerts_;
}
