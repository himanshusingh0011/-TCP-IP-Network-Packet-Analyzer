#include "metrics.h"
#include "utils.h"
#include <sstream>
#include <iomanip>
#include <iostream>
#include <numeric>

MetricsServer::MetricsServer(int port, FlowTracker& tracker, IcmpAnalyzer& icmp, ScanDetector& detector)
    : port_(port), tracker_(tracker), icmp_(icmp), detector_(detector) {}

MetricsServer::~MetricsServer() {
    stop();
}

void MetricsServer::start() {
    if (running_.exchange(true)) return;

    svr_.Get("/metrics", [this](const httplib::Request&, httplib::Response& res) {
        std::string content = generate_prometheus_metrics();
        res.set_content(content, "text/plain; version=0.0.4; charset=utf-8");
    });

    server_thread_ = std::thread([this]() {
        std::cout << "[INFO] Prometheus metrics exporter listening on port " << port_ << "..." << std::endl;
        if (!svr_.listen("0.0.0.0", port_)) {
            std::cerr << "[ERROR] Failed to start Prometheus metrics exporter on port " << port_ << std::endl;
            running_ = false;
        }
    });
}

void MetricsServer::stop() {
    if (!running_.exchange(false)) return;
    
    svr_.stop();

    // On Windows, a blocked accept() may not wake up immediately when the socket is closed.
    // Triggering a dummy connection to the port forces accept() to wake up and exit.
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != INVALID_SOCKET) {
        sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port_);
        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
        connect(s, (sockaddr*)&addr, sizeof(addr));
        closesocket(s);
    }
#endif

    if (server_thread_.joinable()) {
        server_thread_.detach();
    }
    std::cout << "[INFO] Prometheus metrics exporter stopped." << std::endl;
}

void MetricsServer::increment_packet_counter(uint8_t protocol) {
    counters_.total_packets++;
    switch (protocol) {
        case 6:  counters_.tcp_packets++; break;
        case 17: counters_.udp_packets++; break;
        case 1:  counters_.icmp_packets++; break;
        default: counters_.other_packets++; break;
    }
}

std::string MetricsServer::generate_prometheus_metrics() {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(6);

    // 1. Packet Capture Total
    oss << "# HELP packet_capture_total Total network packets captured.\n"
        << "# TYPE packet_capture_total counter\n"
        << "packet_capture_total{protocol=\"TCP\"} " << counters_.tcp_packets.load() << "\n"
        << "packet_capture_total{protocol=\"UDP\"} " << counters_.udp_packets.load() << "\n"
        << "packet_capture_total{protocol=\"ICMP\"} " << counters_.icmp_packets.load() << "\n"
        << "packet_capture_total{protocol=\"Other\"} " << counters_.other_packets.load() << "\n\n";

    // 2. Active Flows Total
    size_t active_flows = tracker_.get_active_flows_count();
    oss << "# HELP active_flows_total Total number of active network flows.\n"
        << "# TYPE active_flows_total gauge\n"
        << "active_flows_total " << active_flows << "\n\n";

    // 3. Per-Flow Metrics
    std::vector<Flow> active_flows_list = tracker_.get_active_flows();
    
    // Help and type comments for flow metrics
    oss << "# HELP flow_throughput_bytes Flow throughput in bytes/second.\n"
        << "# TYPE flow_throughput_bytes gauge\n";
    for (const auto& flow : active_flows_list) {
        // Calculate throughput in bytes/sec
        uint64_t bytes_in_sec = 0;
        for (const auto& p : flow.throughput_history) {
            bytes_in_sec += p.second;
        }
        oss << "flow_throughput_bytes{flow_id=\"" << flow.flow_id << "\"} " << bytes_in_sec << "\n";
    }
    oss << "\n";

    oss << "# HELP flow_jitter_seconds Flow jitter in seconds.\n"
        << "# TYPE flow_jitter_seconds gauge\n";
    for (const auto& flow : active_flows_list) {
        double max_jitter = std::max(flow.forward.jitter, flow.backward.jitter);
        oss << "flow_jitter_seconds{flow_id=\"" << flow.flow_id << "\"} " << max_jitter << "\n";
    }
    oss << "\n";

    oss << "# HELP packet_loss_rate Flow packet loss rate.\n"
        << "# TYPE packet_loss_rate gauge\n";
    for (const auto& flow : active_flows_list) {
        uint64_t total_retransmits = flow.forward.retransmissions + flow.backward.retransmissions;
        uint64_t total_packets = flow.forward.total_packets + flow.backward.total_packets;
        double loss_rate = 0.0;
        if (total_packets > 0) {
            loss_rate = static_cast<double>(total_retransmits) / total_packets;
        }
        oss << "packet_loss_rate{flow_id=\"" << flow.flow_id << "\"} " << loss_rate << "\n";
    }
    oss << "\n";

    // 4. Flow RTT Histograms
    bool flow_rtt_header_printed = false;
    for (const auto& flow : active_flows_list) {
        if (flow.rtt_initialized) {
            if (!flow_rtt_header_printed) {
                // Print headers once
                oss << "# HELP flow_rtt_seconds TCP flow round-trip time in seconds.\n"
                    << "# TYPE flow_rtt_seconds histogram\n";
                flow_rtt_header_printed = true;
            }
            std::string labels = "src_ip=\"" + ip_to_string(flow.client_ip) + "\",dst_ip=\"" + ip_to_string(flow.server_ip) + "\"";
            
            // Format single-sample histogram
            std::vector<double> buckets = {0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0};
            for (double le : buckets) {
                uint64_t val = (flow.rtt <= le) ? 1 : 0;
                oss << "flow_rtt_seconds_bucket{" << labels << ",le=\"" << le << "\"} " << val << "\n";
            }
            oss << "flow_rtt_seconds_bucket{" << labels << ",le=\"+Inf\"} 1\n";
            oss << "flow_rtt_seconds_sum{" << labels << "} " << flow.rtt << "\n";
            oss << "flow_rtt_seconds_count{" << labels << "} 1\n";
        }
    }
    oss << "\n";

    // 5. Port Scan Detected Total
    std::unordered_map<uint32_t, uint64_t> scanners = detector_.get_scanner_counts();
    oss << "# HELP port_scan_detected_total Total port scan alerts detected per source IP.\n"
        << "# TYPE port_scan_detected_total counter\n";
    for (const auto& pair : scanners) {
        oss << "port_scan_detected_total{src_ip=\"" << ip_to_string(pair.first) << "\"} " << pair.second << "\n";
    }
    oss << "\n";

    // 6. ICMP Latency Histogram
    std::vector<double> icmp_rtts = icmp_.get_rtt_samples();
    format_histogram(oss, "icmp_rtt_seconds", "ICMP ping round-trip time in seconds.", icmp_rtts);

    return oss.str();
}

void MetricsServer::format_histogram(std::ostringstream& oss, const std::string& name, const std::string& help, 
                                     const std::vector<double>& samples, const std::string& extra_labels) {
    std::vector<double> buckets = {0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0};
    
    oss << "# HELP " << name << " " << help << "\n"
        << "# TYPE " << name << " histogram\n";
    
    std::vector<uint64_t> bucket_counts(buckets.size(), 0);
    uint64_t inf_count = 0;
    double sum = 0.0;
    
    for (double sample : samples) {
        sum += sample;
        inf_count++;
        for (size_t i = 0; i < buckets.size(); ++i) {
            if (sample <= buckets[i]) {
                bucket_counts[i]++;
            }
        }
    }
    
    std::string label_sep = extra_labels.empty() ? "" : ",";
    
    for (size_t i = 0; i < buckets.size(); ++i) {
        oss << name << "_bucket{" << extra_labels << label_sep << "le=\"" << buckets[i] << "\"} " << bucket_counts[i] << "\n";
    }
    oss << name << "_bucket{" << extra_labels << label_sep << "le=\"+Inf\"} " << inf_count << "\n";
    oss << name << "_sum{" << extra_labels << "} " << sum << "\n";
    oss << name << "_count{" << extra_labels << "} " << inf_count << "\n\n";
}
