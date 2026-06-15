#pragma once

#include <unordered_map>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>
#include "utils.h"
#include "parser.h"

enum class TcpState {
    CLOSED,
    SYN_SENT,
    SYN_RECEIVED,
    ESTABLISHED,
    FIN_WAIT,
    TIME_WAIT
};

std::string tcp_state_to_string(TcpState state);

struct DirectionalStats {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    
    // TCP sequence tracking
    uint32_t next_expected_seq = 0;
    uint32_t max_seq_seen = 0;
    bool seq_initialized = false;
    
    // Retransmissions & gaps
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;

    // Jitter calculation
    double last_packet_time = 0.0;
    double last_inter_arrival = 0.0;
    double jitter = 0.0;

    // Outstanding sent segments for RTT estimation: seq -> timestamp
    // We only track segments that have payload
    std::map<uint32_t, double> outstanding_segments;
};

struct Flow {
    FlowKey key;
    std::string flow_id;
    
    double start_time = 0.0;
    double last_seen_time = 0.0;
    
    // True if key.ip_src matches the client IP (who sent the first packet)
    bool A_is_client = true;
    uint32_t client_ip = 0;
    uint32_t server_ip = 0;
    
    // TCP connection details
    TcpState tcp_state = TcpState::CLOSED;
    bool is_tcp = false;
    
    // Directional stats
    DirectionalStats forward;  // client -> server (A -> B)
    DirectionalStats backward; // server -> client (B -> A)
    
    // Sliding window for throughput (combined)
    std::deque<std::pair<double, uint32_t>> throughput_history;
    
    // Overall Flow Metrics
    double rtt = 0.0; // Smoothed RTT in seconds
    bool rtt_initialized = false;
    
    // Flags for half-open & RST flood detections
    bool is_half_open = false;
    bool rst_seen = false;
};

class FlowTracker {
public:
    FlowTracker();
    ~FlowTracker() = default;

    // Process a newly parsed packet and update the flow database
    void process_packet(const ParsedPacket& pkt);

    // Evict flows idle for more than 60 seconds. Returns count of evicted flows.
    int evict_idle_flows(double current_time);

    // Get snapshot of all active flows (thread-safe copy)
    std::vector<Flow> get_active_flows();

    // Get count of active flows
    size_t get_active_flows_count();

    // Stats for exit summary
    std::vector<Flow> get_top_flows_by_packets(size_t limit);
    std::vector<Flow> get_top_flows_by_bytes(size_t limit);

private:
    void update_tcp_state(Flow& flow, const ParsedPacket& pkt, bool is_forward);
    void update_rtt(Flow& flow, uint32_t ack_seq, double current_time, bool is_forward);
    void update_jitter(DirectionalStats& stats, double packet_time);
    void update_sequence_tracking(DirectionalStats& stats, uint32_t seq, uint32_t payload_len, double current_time);

    std::unordered_map<FlowKey, Flow, FlowKeyHash> flows_;
    std::mutex tracker_mutex_;
};
