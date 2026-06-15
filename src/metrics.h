#pragma once

#include <string>
#include <thread>
#include <atomic>
#include <mutex>
#include "httplib.h"
#include "flow_tracker.h"
#include "icmp_analyzer.h"
#include "scan_detector.h"

// Global packet capture counters
struct GlobalPacketCounters {
    std::atomic<uint64_t> total_packets{0};
    std::atomic<uint64_t> tcp_packets{0};
    std::atomic<uint64_t> udp_packets{0};
    std::atomic<uint64_t> icmp_packets{0};
    std::atomic<uint64_t> other_packets{0};
};

class MetricsServer {
public:
    MetricsServer(int port, FlowTracker& tracker, IcmpAnalyzer& icmp, ScanDetector& detector);
    ~MetricsServer();

    // Start the Prometheus HTTP server on a background thread
    void start();

    // Stop the server
    void stop();

    // Increment global counters
    void increment_packet_counter(uint8_t protocol);

private:
    std::string generate_prometheus_metrics();
    void format_histogram(std::ostringstream& oss, const std::string& name, const std::string& help, 
                          const std::vector<double>& samples, const std::string& extra_labels = "");

    int port_;
    FlowTracker& tracker_;
    IcmpAnalyzer& icmp_;
    ScanDetector& detector_;

    GlobalPacketCounters counters_;
    
    httplib::Server svr_;
    std::thread server_thread_;
    std::atomic<bool> running_{false};
};
