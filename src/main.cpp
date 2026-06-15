#include <iostream>
#include <string>
#include <vector>
#include <iomanip>
#include <csignal>
#include <atomic>
#include <thread>
#include <chrono>

#include "capture.h"
#include "parser.h"
#include "flow_tracker.h"
#include "icmp_analyzer.h"
#include "scan_detector.h"
#include "metrics.h"
#include "utils.h"

// Global pointers for signal handling shutdown
std::atomic<bool> g_shutdown_requested{false};
CaptureEngine* g_capture_engine = nullptr;
MetricsServer* g_metrics_server = nullptr;

void handle_signal(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        std::cout << "\n[INFO] Shutdown signal received. Stopping analyzer..." << std::endl;
        g_shutdown_requested = true;
        if (g_capture_engine) g_capture_engine->stop();
        if (g_metrics_server) g_metrics_server->stop();
    }
}

// Helper to format timestamps to readable strings
std::string format_epoch_time(double epoch_sec) {
    time_t raw_time = static_cast<time_t>(epoch_sec);
    struct tm* timeinfo = std::localtime(&raw_time);
    
    char buffer[30];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", timeinfo);
    
    double fractional_sec = epoch_sec - static_cast<long>(epoch_sec);
    int microseconds = static_cast<int>(fractional_sec * 1000000);
    
    std::ostringstream oss;
    oss << buffer << "." << std::setw(6) << std::setfill('0') << microseconds;
    return oss.str();
}

// Output summary tables on exit
void print_summary(FlowTracker& tracker, IcmpAnalyzer& icmp, ScanDetector& detector) {
    std::cout << "\n" << std::string(80, '=') << "\n";
    std::cout << "                        ANALYZER RUN SUMMARY\n";
    std::cout << std::string(80, '=') << "\n";

    // 1. Top 5 Flows by Packets
    std::cout << "\n[ TOP 5 FLOWS BY PACKET COUNT ]\n";
    std::cout << std::left << std::setw(45) << "Flow ID"
              << std::setw(12) << "State"
              << std::right << std::setw(8) << "Packets"
              << std::setw(12) << "Bytes"
              << std::setw(10) << "RTT (ms)"
              << "\n" << std::string(87, '-') << "\n";
    
    auto top_pkt_flows = tracker.get_top_flows_by_packets(5);
    for (const auto& f : top_pkt_flows) {
        uint64_t pkts = f.forward.total_packets + f.backward.total_packets;
        uint64_t bytes = f.forward.total_bytes + f.backward.total_bytes;
        std::string rtt_str = f.rtt_initialized ? std::to_string(static_cast<int>(f.rtt * 1000.0)) + "ms" : "-";
        
        std::cout << std::left << std::setw(45) << f.flow_id.substr(0, 44)
                  << std::setw(12) << (f.is_tcp ? tcp_state_to_string(f.tcp_state) : "N/A")
                  << std::right << std::setw(8) << pkts
                  << std::setw(12) << bytes
                  << std::setw(10) << rtt_str
                  << "\n";
    }

    // 2. Top 5 Flows by Bytes
    std::cout << "\n[ TOP 5 FLOWS BY TOTAL BYTES ]\n";
    std::cout << std::left << std::setw(45) << "Flow ID"
              << std::setw(12) << "State"
              << std::right << std::setw(8) << "Packets"
              << std::setw(12) << "Bytes"
              << std::setw(10) << "Loss Rate"
              << "\n" << std::string(87, '-') << "\n";
    
    auto top_byte_flows = tracker.get_top_flows_by_bytes(5);
    for (const auto& f : top_byte_flows) {
        uint64_t pkts = f.forward.total_packets + f.backward.total_packets;
        uint64_t bytes = f.forward.total_bytes + f.backward.total_bytes;
        uint64_t retransmits = f.forward.retransmissions + f.backward.retransmissions;
        double loss_rate = pkts > 0 ? static_cast<double>(retransmits) / pkts : 0.0;
        
        std::cout << std::left << std::setw(45) << f.flow_id.substr(0, 44)
                  << std::setw(12) << (f.is_tcp ? tcp_state_to_string(f.tcp_state) : "N/A")
                  << std::right << std::setw(8) << pkts
                  << std::setw(12) << bytes
                  << std::setw(10) << std::fixed << std::setprecision(2) << (loss_rate * 100.0) << "%"
                  << "\n";
    }

    // 3. Port Scanners Detected
    std::cout << "\n[ DETECTED PORT SCANNERS ]\n";
    std::cout << std::left << std::setw(20) << "Source IP" 
              << std::setw(15) << "Ports Probed"
              << "Last Detected Time"
              << "\n" << std::string(55, '-') << "\n";
    auto scanners = detector.get_alerts();
    std::unordered_set<uint32_t> distinct_scanners;
    for (const auto& alert : scanners) {
        if (distinct_scanners.insert(alert.src_ip).second) {
            std::cout << std::left << std::setw(20) << ip_to_string(alert.src_ip)
                      << std::setw(15) << alert.unique_ports_count
                      << format_epoch_time(alert.alert_time)
                      << "\n";
        }
    }
    if (distinct_scanners.empty()) {
        std::cout << "No port scanners detected.\n";
    }

    // 4. ICMP Stats
    std::cout << "\n[ ICMP LATENCY STATS ]\n";
    uint64_t icmp_count = icmp.get_rtt_count();
    if (icmp_count > 0) {
        std::cout << "Total ping-echo pairs analyzed: " << icmp_count << "\n"
                  << "  Min Latency: " << std::fixed << std::setprecision(2) << (icmp.get_min_rtt() * 1000.0) << " ms\n"
                  << "  Avg Latency: " << (icmp.get_avg_rtt() * 1000.0) << " ms\n"
                  << "  Max Latency: " << (icmp.get_max_rtt() * 1000.0) << " ms\n"
                  << "  p95 Latency: " << (icmp.get_p95_rtt() * 1000.0) << " ms\n\n";
        
        std::cout << "ICMP Type/Code Breakdown:\n";
        auto breakdown = icmp.get_type_code_breakdown();
        for (const auto& pair : breakdown) {
            std::cout << "  - " << pair.first << " : " << pair.second << "\n";
        }
    } else {
        std::cout << "No ICMP ping-echo latency recorded.\n";
    }
    std::cout << std::string(80, '=') << "\n\n";
}

int main(int argc, char* argv[]) {
    // Register signal handlers for graceful exit
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::string interface_name = "";
    std::string pcap_file = "";
    int promo_port = 9090;
    double scan_window = 10.0;
    size_t scan_threshold = 20;
    bool verbose = false;
    bool show_summary = false;

    // Basic CLI parsing
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-i" && i + 1 < argc) {
            interface_name = argv[++i];
        } else if (arg == "-r" && i + 1 < argc) {
            pcap_file = argv[++i];
        } else if (arg == "-p" && i + 1 < argc) {
            promo_port = std::stoi(argv[++i]);
        } else if (arg == "-w" && i + 1 < argc) {
            scan_window = std::stod(argv[++i]);
        } else if (arg == "-n" && i + 1 < argc) {
            scan_threshold = std::stoul(argv[++i]);
        } else if (arg == "-v") {
            verbose = true;
        } else if (arg == "--summary") {
            show_summary = true;
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: " << argv[0] << " [OPTIONS]\n"
                      << "  -i <interface>      Network interface to capture on (e.g. eth0, lo)\n"
                      << "  -r <file.pcap>      Read from pcap file instead of live capture\n"
                      << "  -p <port>           Prometheus metrics port (default: 9090)\n"
                      << "  -w <seconds>        Port scan detection window (default: 10)\n"
                      << "  -n <count>          Port scan threshold — distinct ports (default: 20)\n"
                      << "  -v                  Verbose: print each parsed packet to stdout\n"
                      << "  --summary           Print flow summary table on exit (Ctrl+C)\n"
                      << "  --list-interfaces   List all available network interfaces and exit\n";
            return 0;
        } else if (arg == "--list-interfaces") {
            CaptureEngine::list_interfaces();
            return 0;
        } else {
            std::cerr << "[ERROR] Unknown option: " << arg << std::endl;
            return 1;
        }
    }

    if (interface_name.empty() && pcap_file.empty()) {
        std::cerr << "[ERROR] Either interface (-i) or PCAP file (-r) must be specified.\n"
                  << "Use --help for usage details, or --list-interfaces to find a network device." << std::endl;
        return 1;
    }

    // Set up core pipeline components
    CaptureEngine engine;
    g_capture_engine = &engine;

    PacketParser parser;
    FlowTracker tracker;
    IcmpAnalyzer icmp;
    ScanDetector detector(scan_window, scan_threshold);

    // Set up Prometheus Metrics HTTP server
    MetricsServer metrics_server(promo_port, tracker, icmp, detector);
    g_metrics_server = &metrics_server;
    
    metrics_server.start();

    // Open capture source
    bool opened = false;
    if (!pcap_file.empty()) {
        opened = engine.open_pcap_file(pcap_file);
    } else {
        opened = engine.open_interface(interface_name);
    }

    if (!opened) {
        metrics_server.stop();
        return 1;
    }

    // Packet processing lambda
    auto packet_handler = [&](const struct pcap_pkthdr* header, const uint8_t* packet_bytes, int link_type) {
        ParsedPacket pkt = parser.parse_packet(header, packet_bytes, link_type);
        
        if (pkt.is_valid) {
            // Track globally and increment counters
            metrics_server.increment_packet_counter(pkt.ip.protocol);

            // Forward to flow tracker, ICMP and Scan modules
            tracker.process_packet(pkt);
            icmp.process_packet(pkt);
            detector.process_packet(pkt);

            // Evict old idle flows periodically based on incoming timestamps
            tracker.evict_idle_flows(pkt.timestamp);

            if (verbose) {
                std::cout << "[" << format_epoch_time(pkt.timestamp) << "] "
                          << ip_to_string(pkt.ip.src_ip);
                if (pkt.has_tcp) {
                    std::cout << ":" << pkt.tcp.src_port << " -> " << ip_to_string(pkt.ip.dst_ip) << ":" << pkt.tcp.dst_port << " [TCP]";
                    if (pkt.tcp.flag_syn) std::cout << " [SYN]";
                    if (pkt.tcp.flag_ack) std::cout << " [ACK]";
                    if (pkt.tcp.flag_fin) std::cout << " [FIN]";
                    if (pkt.tcp.flag_rst) std::cout << " [RST]";
                    std::cout << " Seq=" << pkt.tcp.seq << " Ack=" << pkt.tcp.ack << " Len=" << pkt.payload_len;
                } else if (pkt.has_udp) {
                    std::cout << ":" << pkt.udp.src_port << " -> " << ip_to_string(pkt.ip.dst_ip) << ":" << pkt.udp.dst_port << " [UDP]";
                    std::cout << " Len=" << pkt.payload_len;
                } else if (pkt.has_icmp) {
                    std::cout << " -> " << ip_to_string(pkt.ip.dst_ip) << " [ICMP]";
                    std::cout << " Type=" << static_cast<int>(pkt.icmp.type) << " Code=" << static_cast<int>(pkt.icmp.code);
                    if (pkt.icmp.is_echo) {
                        std::cout << " Echo " << (pkt.icmp.type == 8 ? "Request" : "Reply") 
                                  << " Id=" << pkt.icmp.echo_id << " Seq=" << pkt.icmp.echo_seq;
                    }
                } else {
                    std::cout << " -> " << ip_to_string(pkt.ip.dst_ip) << " [Proto-" << static_cast<int>(pkt.ip.protocol) << "]";
                }
                std::cout << std::endl;
            }
        } else if (verbose && !pkt.malformed_reason.empty()) {
            std::cout << "[" << format_epoch_time(pkt.timestamp) << "] [SKIPPED/MALFORMED] " << pkt.malformed_reason << std::endl;
        }
    };

    // Run packet capture loop (blocks until stopped or EOF)
    engine.run(packet_handler);

    // Stop HTTP server
    metrics_server.stop();

    // Print summary tables if flag was set
    if (show_summary || g_shutdown_requested) {
        print_summary(tracker, icmp, detector);
    }

    engine.close();
    std::cout << "[INFO] Analyzer exited cleanly." << std::endl;
    return 0;
}
