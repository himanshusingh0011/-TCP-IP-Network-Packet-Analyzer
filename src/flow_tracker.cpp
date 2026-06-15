#include "flow_tracker.h"
#include <cmath>
#include <algorithm>
#include <iostream>

std::string tcp_state_to_string(TcpState state) {
    switch (state) {
        case TcpState::CLOSED:       return "CLOSED";
        case TcpState::SYN_SENT:     return "SYN_SENT";
        case TcpState::SYN_RECEIVED: return "SYN_RECEIVED";
        case TcpState::ESTABLISHED:  return "ESTABLISHED";
        case TcpState::FIN_WAIT:     return "FIN_WAIT";
        case TcpState::TIME_WAIT:    return "TIME_WAIT";
        default:                     return "UNKNOWN";
    }
}

FlowTracker::FlowTracker() {}

void FlowTracker::process_packet(const ParsedPacket& pkt) {
    if (!pkt.is_valid) return;

    std::lock_guard<std::mutex> lock(tracker_mutex_);

    // Generate bidirectional canonical key
    uint32_t port_a = pkt.has_tcp ? pkt.tcp.src_port : (pkt.has_udp ? pkt.udp.src_port : 0);
    uint32_t port_b = pkt.has_tcp ? pkt.tcp.dst_port : (pkt.has_udp ? pkt.udp.dst_port : 0);
    
    FlowKey key = get_canonical_key(pkt.ip.src_ip, pkt.ip.dst_ip, port_a, port_b, pkt.ip.protocol);

    auto it = flows_.find(key);
    bool is_new = (it == flows_.end());

    if (is_new) {
        Flow new_flow;
        new_flow.key = key;
        new_flow.start_time = pkt.timestamp;
        new_flow.last_seen_time = pkt.timestamp;
        
        // Determine client (who sends the first packet)
        new_flow.client_ip = pkt.ip.src_ip;
        new_flow.server_ip = pkt.ip.dst_ip;
        new_flow.A_is_client = true;
        
        new_flow.is_tcp = pkt.has_tcp;
        new_flow.tcp_state = TcpState::CLOSED;
        
        std::string proto_str = protocol_to_string(pkt.ip.protocol);
        std::string src_ip_str = ip_to_string(new_flow.client_ip);
        std::string dst_ip_str = ip_to_string(new_flow.server_ip);
        
        if (pkt.has_tcp || pkt.has_udp) {
            new_flow.flow_id = src_ip_str + ":" + std::to_string(port_a) + "-" + dst_ip_str + ":" + std::to_string(port_b) + " (" + proto_str + ")";
        } else {
            new_flow.flow_id = src_ip_str + "-" + dst_ip_str + " (" + proto_str + ")";
        }

        flows_[key] = std::move(new_flow);
        it = flows_.find(key);
    }

    Flow& flow = it->second;
    flow.last_seen_time = pkt.timestamp;

    // Check direction
    bool is_forward = (pkt.ip.src_ip == flow.client_ip);
    DirectionalStats& src_stats = is_forward ? flow.forward : flow.backward;
    
    // Update basic stats
    src_stats.total_packets++;
    src_stats.total_bytes += pkt.raw_len;

    // Throughput history (sliding window)
    flow.throughput_history.push_back({pkt.timestamp, pkt.raw_len});
    
    // Clean history older than 1 second
    while (!flow.throughput_history.empty() && flow.throughput_history.front().first < pkt.timestamp - 1.0) {
        flow.throughput_history.pop_front();
    }

    // Jitter update
    update_jitter(src_stats, pkt.timestamp);

    // Protocol specific tracking
    if (pkt.has_tcp) {
        // 1. Sequence tracking (retransmissions, gaps)
        uint32_t tcp_payload_len = pkt.payload_len;
        update_sequence_tracking(src_stats, pkt.tcp.seq, tcp_payload_len, pkt.timestamp);

        // 2. RTT tracking
        if (pkt.tcp.flag_ack) {
            update_rtt(flow, pkt.tcp.ack, pkt.timestamp, is_forward);
        }

        // Record outgoing segment for opposite direction to ACK later
        if (tcp_payload_len > 0 && !pkt.tcp.flag_rst) {
            uint32_t end_seq = pkt.tcp.seq + tcp_payload_len;
            // Karn's algorithm: don't track RTT for retransmitted packets
            bool is_retransmit = ((int32_t)(pkt.tcp.seq - src_stats.next_expected_seq) < 0);
            if (!is_retransmit) {
                src_stats.outstanding_segments[end_seq] = pkt.timestamp;
            }
        }

        // 3. TCP state machine
        update_tcp_state(flow, pkt, is_forward);
    }
}

void FlowTracker::update_jitter(DirectionalStats& stats, double packet_time) {
    if (stats.last_packet_time > 0.0) {
        double inter_arrival = packet_time - stats.last_packet_time;
        if (stats.last_inter_arrival > 0.0) {
            double diff = std::abs(inter_arrival - stats.last_inter_arrival);
            stats.jitter += (diff - stats.jitter) / 16.0;
        }
        stats.last_inter_arrival = inter_arrival;
    }
    stats.last_packet_time = packet_time;
}

void FlowTracker::update_sequence_tracking(DirectionalStats& stats, uint32_t seq, uint32_t payload_len, double current_time) {
    if (payload_len == 0) return;

    if (!stats.seq_initialized) {
        stats.next_expected_seq = seq + payload_len;
        stats.max_seq_seen = seq + payload_len;
        stats.seq_initialized = true;
    } else {
        if ((int32_t)(seq - stats.next_expected_seq) < 0) {
            // Retransmission
            stats.retransmissions++;
            // Remove from outstanding RTT tracking
            uint32_t end_seq = seq + payload_len;
            stats.outstanding_segments.erase(end_seq);
        } else if ((int32_t)(seq - stats.next_expected_seq) > 0) {
            // Gap / Out of order
            stats.out_of_order++;
            stats.next_expected_seq = seq + payload_len;
        } else {
            // In order
            stats.next_expected_seq = seq + payload_len;
        }

        if ((int32_t)(seq + payload_len - stats.max_seq_seen) > 0) {
            stats.max_seq_seen = seq + payload_len;
        }
    }
}

void FlowTracker::update_rtt(Flow& flow, uint32_t ack_seq, double current_time, bool is_forward) {
    // If we receive an ACK, it acknowledges data sent in the OPPOSITE direction.
    DirectionalStats& opposite_stats = is_forward ? flow.backward : flow.forward;

    auto it = opposite_stats.outstanding_segments.find(ack_seq);
    if (it != opposite_stats.outstanding_segments.end()) {
        double measured_rtt = current_time - it->second;
        if (measured_rtt > 0.0) {
            if (!flow.rtt_initialized) {
                flow.rtt = measured_rtt;
                flow.rtt_initialized = true;
            } else {
                // smoothed RTT: 7/8 SRTT + 1/8 measured
                flow.rtt = 0.875 * flow.rtt + 0.125 * measured_rtt;
            }
        }

        // Clean up all segments that are fully acknowledged (seq <= ack_seq)
        for (auto o_it = opposite_stats.outstanding_segments.begin(); o_it != opposite_stats.outstanding_segments.end(); ) {
            if ((int32_t)(ack_seq - o_it->first) >= 0) {
                o_it = opposite_stats.outstanding_segments.erase(o_it);
            } else {
                ++o_it;
            }
        }
    }
}

void FlowTracker::update_tcp_state(Flow& flow, const ParsedPacket& pkt, bool is_forward) {
    if (pkt.tcp.flag_rst) {
        flow.tcp_state = TcpState::CLOSED;
        flow.rst_seen = true;
        return;
    }

    switch (flow.tcp_state) {
        case TcpState::CLOSED:
            if (pkt.tcp.flag_syn) {
                if (pkt.tcp.flag_ack) {
                    flow.tcp_state = TcpState::SYN_RECEIVED;
                } else {
                    flow.tcp_state = TcpState::SYN_SENT;
                }
            }
            break;
            
        case TcpState::SYN_SENT:
            if (pkt.tcp.flag_syn && pkt.tcp.flag_ack) {
                flow.tcp_state = TcpState::SYN_RECEIVED;
            } else if (pkt.tcp.flag_ack) {
                flow.tcp_state = TcpState::ESTABLISHED;
            }
            break;
            
        case TcpState::SYN_RECEIVED:
            if (pkt.tcp.flag_ack && !pkt.tcp.flag_syn) {
                flow.tcp_state = TcpState::ESTABLISHED;
            }
            break;
            
        case TcpState::ESTABLISHED:
            if (pkt.tcp.flag_fin) {
                flow.tcp_state = TcpState::FIN_WAIT;
            }
            break;
            
        case TcpState::FIN_WAIT:
            if (pkt.tcp.flag_fin || pkt.tcp.flag_ack) {
                flow.tcp_state = TcpState::TIME_WAIT;
            }
            break;
            
        case TcpState::TIME_WAIT:
            // Will transition back to CLOSED upon timeout or session reuse
            if (pkt.tcp.flag_syn) {
                flow.tcp_state = TcpState::SYN_SENT;
            }
            break;
    }
}

int FlowTracker::evict_idle_flows(double current_time) {
    std::lock_guard<std::mutex> lock(tracker_mutex_);
    int evicted_count = 0;
    for (auto it = flows_.begin(); it != flows_.end(); ) {
        double idle_time = current_time - it->second.last_seen_time;
        
        // Detect half-open connection before eviction
        if ((it->second.tcp_state == TcpState::SYN_SENT || it->second.tcp_state == TcpState::SYN_RECEIVED) && idle_time > 10.0) {
            it->second.is_half_open = true;
        }

        if (idle_time > 60.0) {
            it = flows_.erase(it);
            evicted_count++;
        } else {
            ++it;
        }
    }
    return evicted_count;
}

std::vector<Flow> FlowTracker::get_active_flows() {
    std::lock_guard<std::mutex> lock(tracker_mutex_);
    std::vector<Flow> active_flows;
    active_flows.reserve(flows_.size());
    for (const auto& pair : flows_) {
        active_flows.push_back(pair.second);
    }
    return active_flows;
}

size_t FlowTracker::get_active_flows_count() {
    std::lock_guard<std::mutex> lock(tracker_mutex_);
    return flows_.size();
}

std::vector<Flow> FlowTracker::get_top_flows_by_packets(size_t limit) {
    std::lock_guard<std::mutex> lock(tracker_mutex_);
    std::vector<Flow> active_flows;
    for (const auto& pair : flows_) {
        active_flows.push_back(pair.second);
    }

    std::sort(active_flows.begin(), active_flows.end(), [](const Flow& a, const Flow& b) {
        uint64_t a_pkts = a.forward.total_packets + a.backward.total_packets;
        uint64_t b_pkts = b.forward.total_packets + b.backward.total_packets;
        return a_pkts > b_pkts;
    });

    if (active_flows.size() > limit) {
        active_flows.resize(limit);
    }
    return active_flows;
}

std::vector<Flow> FlowTracker::get_top_flows_by_bytes(size_t limit) {
    std::lock_guard<std::mutex> lock(tracker_mutex_);
    std::vector<Flow> active_flows;
    for (const auto& pair : flows_) {
        active_flows.push_back(pair.second);
    }

    std::sort(active_flows.begin(), active_flows.end(), [](const Flow& a, const Flow& b) {
        uint64_t a_bytes = a.forward.total_bytes + a.backward.total_bytes;
        uint64_t b_bytes = b.forward.total_bytes + b.backward.total_bytes;
        return a_bytes > b_bytes;
    });

    if (active_flows.size() > limit) {
        active_flows.resize(limit);
    }
    return active_flows;
}
