#include "icmp_analyzer.h"
#include <algorithm>
#include <iostream>

IcmpAnalyzer::IcmpAnalyzer() {}

void IcmpAnalyzer::process_packet(const ParsedPacket& pkt) {
    if (!pkt.is_valid || !pkt.has_icmp) return;

    std::lock_guard<std::mutex> lock(icmp_mutex_);

    // Update Type/Code counts
    type_code_counts_[{pkt.icmp.type, pkt.icmp.code}]++;

    // Process Echo Requests and Replies
    if (pkt.icmp.is_echo) {
        if (pkt.icmp.type == 8) {
            // Echo Request: (src_ip, dst_ip, id, seq)
            IcmpEchoKey key{pkt.ip.src_ip, pkt.ip.dst_ip, pkt.icmp.echo_id, pkt.icmp.echo_seq};
            outstanding_requests_[key] = pkt.timestamp;
        } else if (pkt.icmp.type == 0) {
            // Echo Reply: match against request sent in opposite direction
            IcmpEchoKey key{pkt.ip.dst_ip, pkt.ip.src_ip, pkt.icmp.echo_id, pkt.icmp.echo_seq};
            
            auto it = outstanding_requests_.find(key);
            if (it != outstanding_requests_.end()) {
                double rtt = pkt.timestamp - it->second;
                if (rtt >= 0.0) {
                    rtt_samples_.push_back(rtt);
                    sum_rtt_ += rtt;
                    
                    if (rtt_samples_.size() == 1) {
                        min_rtt_ = rtt;
                        max_rtt_ = rtt;
                    } else {
                        if (rtt < min_rtt_) min_rtt_ = rtt;
                        if (rtt > max_rtt_) max_rtt_ = rtt;
                    }
                }
                outstanding_requests_.erase(it);
            }
        }
    }
}

double IcmpAnalyzer::get_min_rtt() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    return min_rtt_;
}

double IcmpAnalyzer::get_max_rtt() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    return max_rtt_;
}

double IcmpAnalyzer::get_avg_rtt() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    if (rtt_samples_.empty()) return 0.0;
    return sum_rtt_ / rtt_samples_.size();
}

double IcmpAnalyzer::get_p95_rtt() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    if (rtt_samples_.empty()) return 0.0;
    
    std::vector<double> sorted_samples = rtt_samples_;
    std::sort(sorted_samples.begin(), sorted_samples.end());
    
    size_t idx = static_cast<size_t>(0.95 * sorted_samples.size());
    if (idx >= sorted_samples.size()) idx = sorted_samples.size() - 1;
    return sorted_samples[idx];
}

uint64_t IcmpAnalyzer::get_rtt_count() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    return rtt_samples_.size();
}

std::vector<double> IcmpAnalyzer::get_rtt_samples() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    return rtt_samples_;
}

std::map<std::string, uint64_t> IcmpAnalyzer::get_type_code_breakdown() const {
    std::lock_guard<std::mutex> lock(icmp_mutex_);
    std::map<std::string, uint64_t> result;

    for (const auto& pair : type_code_counts_) {
        uint8_t type = pair.first.first;
        uint8_t code = pair.first.second;
        uint64_t count = pair.second;

        std::string desc = "Type " + std::to_string(type) + " Code " + std::to_string(code) + " (";
        if (type == 0) {
            desc += "Echo Reply";
        } else if (type == 3) {
            desc += "Dest Unreachable: ";
            switch (code) {
                case 0: desc += "Net Unreachable"; break;
                case 1: desc += "Host Unreachable"; break;
                case 2: desc += "Proto Unreachable"; break;
                case 3: desc += "Port Unreachable"; break;
                case 4: desc += "Fragmentation Needed"; break;
                default: desc += "Unknown Code"; break;
            }
        } else if (type == 5) {
            desc += "Redirect";
        } else if (type == 8) {
            desc += "Echo Request";
        } else if (type == 11) {
            desc += "Time Exceeded: ";
            if (code == 0) desc += "TTL Expired";
            else if (code == 1) desc += "Fragment Reassembly Expired";
            else desc += "Unknown Code";
        } else {
            desc += "Other ICMP";
        }
        desc += ")";

        result[desc] = count;
    }

    return result;
}
