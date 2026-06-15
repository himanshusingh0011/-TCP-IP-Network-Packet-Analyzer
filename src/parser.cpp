#include "parser.h"
#include <pcap.h>
#include <cstring>
#include <algorithm>
#include <iostream>

#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif
#ifndef DLT_NULL
#define DLT_NULL 0
#endif
#ifndef DLT_RAW
#define DLT_RAW 12
#endif

PacketParser::PacketParser() {
    last_cleanup_time_ = get_current_time_seconds();
}

ParsedPacket PacketParser::parse_packet(const struct pcap_pkthdr* header, const uint8_t* packet_bytes, int link_type) {
    ParsedPacket pkt;
    pkt.timestamp = header->ts.tv_sec + (header->ts.tv_usec / 1000000.0);
    pkt.raw_len = header->len;

    // Periodic cleanup of fragment reassembly map (every 10 seconds)
    if (pkt.timestamp - last_cleanup_time_ > 10.0) {
        evict_stale_fragments(pkt.timestamp);
    }

    uint32_t ip_offset = 0;

    if (link_type == DLT_EN10MB) {
        // Ethernet Header
        if (header->caplen < 14) {
            pkt.malformed_reason = "Ethernet header truncated";
            return pkt;
        }
        std::memcpy(pkt.eth.dst_mac, packet_bytes, 6);
        std::memcpy(pkt.eth.src_mac, packet_bytes + 6, 6);
        pkt.eth.ether_type = (packet_bytes[12] << 8) | packet_bytes[13];

        if (pkt.eth.ether_type == 0x8100) { // VLAN tag (802.1Q)
            if (header->caplen < 18) {
                pkt.malformed_reason = "VLAN header truncated";
                return pkt;
            }
            pkt.eth.ether_type = (packet_bytes[16] << 8) | packet_bytes[17];
            ip_offset = 18;
        } else {
            ip_offset = 14;
        }

        // Only parse IPv4
        if (pkt.eth.ether_type != 0x0800) {
            pkt.malformed_reason = "Non-IPv4 EtherType: " + std::to_string(pkt.eth.ether_type);
            return pkt;
        }
    } else if (link_type == DLT_NULL) {
        // Loopback Header (4 bytes)
        if (header->caplen < 4) {
            pkt.malformed_reason = "Loopback header truncated";
            return pkt;
        }
        // Family is sometimes host byte order, sometimes network. 
        // For standard AF_INET (2), check both or check direct patterns
        uint32_t family = 0;
        std::memcpy(&family, packet_bytes, 4);
        if (family != 2 && family != 0x02000000 && family != 0x00000002) {
            pkt.malformed_reason = "Non-IPv4 Loopback Family: " + std::to_string(family);
            return pkt;
        }
        ip_offset = 4;
    } else if (link_type == DLT_RAW) {
        ip_offset = 0;
    } else {
        pkt.malformed_reason = "Unsupported link type: " + std::to_string(link_type);
        return pkt;
    }

    // IP Header
    if (header->caplen < ip_offset + 20) {
        pkt.malformed_reason = "IP header truncated";
        return pkt;
    }

    const uint8_t* ip_hdr = packet_bytes + ip_offset;
    pkt.ip.version = ip_hdr[0] >> 4;
    pkt.ip.ihl = ip_hdr[0] & 0x0F;
    pkt.ip.total_len = (ip_hdr[2] << 8) | ip_hdr[3];
    pkt.ip.id = (ip_hdr[4] << 8) | ip_hdr[5];
    
    uint16_t flags_fo = (ip_hdr[6] << 8) | ip_hdr[7];
    pkt.ip.flags_df = (flags_fo & 0x4000) != 0;
    pkt.ip.flags_mf = (flags_fo & 0x2000) != 0;
    pkt.ip.fragment_offset = (flags_fo & 0x1FFF) * 8;
    
    pkt.ip.ttl = ip_hdr[8];
    pkt.ip.protocol = ip_hdr[9];
    
    pkt.ip.src_ip = (ip_hdr[12] << 24) | (ip_hdr[13] << 16) | (ip_hdr[14] << 8) | ip_hdr[15];
    pkt.ip.dst_ip = (ip_hdr[16] << 24) | (ip_hdr[17] << 16) | (ip_hdr[18] << 8) | ip_hdr[19];

    if (pkt.ip.version != 4) {
        pkt.malformed_reason = "Not IPv4: version=" + std::to_string(pkt.ip.version);
        return pkt;
    }

    uint32_t ip_header_len = pkt.ip.ihl * 4;
    if (ip_header_len < 20 || header->caplen < ip_offset + ip_header_len) {
        pkt.malformed_reason = "Malformed IP header size";
        return pkt;
    }

    // Determine payload size and offset
    uint32_t ip_payload_cap_len = 0;
    if (header->caplen > ip_offset + ip_header_len) {
        ip_payload_cap_len = header->caplen - (ip_offset + ip_header_len);
    }
    
    uint32_t ip_payload_total_len = 0;
    if (pkt.ip.total_len >= ip_header_len) {
        ip_payload_total_len = pkt.ip.total_len - ip_header_len;
    }
    
    uint32_t ip_payload_len = std::min(ip_payload_cap_len, ip_payload_total_len);
    const uint8_t* ip_payload_bytes = ip_hdr + ip_header_len;

    // Handle IP Fragmentation Reassembly
    std::vector<uint8_t> reassembled_payload;
    const uint8_t* payload_ptr = ip_payload_bytes;
    uint32_t payload_len = ip_payload_len;

    if (pkt.ip.flags_mf || pkt.ip.fragment_offset > 0) {
        reassembled_payload = process_fragment(pkt.ip, ip_payload_bytes, ip_payload_len, pkt.timestamp);
        if (reassembled_payload.empty()) {
            // Fragment processed but packet is not yet fully reassembled. 
            // Return incomplete/not-valid packet (which we don't count as transport protocol packet yet).
            pkt.is_valid = true; 
            return pkt; 
        }
        payload_ptr = reassembled_payload.data();
        payload_len = reassembled_payload.size();
    }

    // Parse Transport Protocols
    if (pkt.ip.protocol == 6) { // TCP
        if (payload_len < 20) {
            pkt.malformed_reason = "TCP header truncated";
            return pkt;
        }

        pkt.has_tcp = true;
        pkt.tcp.src_port = (payload_ptr[0] << 8) | payload_ptr[1];
        pkt.tcp.dst_port = (payload_ptr[2] << 8) | payload_ptr[3];
        pkt.tcp.seq = (payload_ptr[4] << 24) | (payload_ptr[5] << 16) | (payload_ptr[6] << 8) | payload_ptr[7];
        pkt.tcp.ack = (payload_ptr[8] << 24) | (payload_ptr[9] << 16) | (payload_ptr[10] << 8) | payload_ptr[11];
        
        pkt.tcp.data_offset = payload_ptr[12] >> 4;
        pkt.tcp.flags = payload_ptr[13];
        
        pkt.tcp.flag_fin = (pkt.tcp.flags & 0x01) != 0;
        pkt.tcp.flag_syn = (pkt.tcp.flags & 0x02) != 0;
        pkt.tcp.flag_rst = (pkt.tcp.flags & 0x04) != 0;
        pkt.tcp.flag_psh = (pkt.tcp.flags & 0x08) != 0;
        pkt.tcp.flag_ack = (pkt.tcp.flags & 0x10) != 0;
        pkt.tcp.flag_urg = (pkt.tcp.flags & 0x20) != 0;

        pkt.tcp.window_size = (payload_ptr[14] << 8) | payload_ptr[15];

        uint32_t tcp_header_len = pkt.tcp.data_offset * 4;
        if (tcp_header_len < 20 || payload_len < tcp_header_len) {
            pkt.malformed_reason = "Malformed TCP header size: data_offset=" + std::to_string(tcp_header_len);
            pkt.has_tcp = false;
            return pkt;
        }

        // Parse TCP options
        if (tcp_header_len > 20) {
            uint32_t opt_offset = 20;
            while (opt_offset < tcp_header_len) {
                uint8_t opt_kind = payload_ptr[opt_offset];
                if (opt_kind == 0) { // End of options
                    break;
                }
                if (opt_kind == 1) { // NOP
                    opt_offset++;
                    continue;
                }
                if (opt_offset + 1 >= tcp_header_len) {
                    break;
                }
                uint8_t opt_len = payload_ptr[opt_offset + 1];
                if (opt_len < 2 || opt_offset + opt_len > tcp_header_len) {
                    break;
                }

                if (opt_kind == 2 && opt_len == 4) { // MSS
                    pkt.tcp.has_mss = true;
                    pkt.tcp.mss = (payload_ptr[opt_offset + 2] << 8) | payload_ptr[opt_offset + 3];
                } else if (opt_kind == 3 && opt_len == 3) { // Window scale
                    pkt.tcp.has_ws = true;
                    pkt.tcp.ws = payload_ptr[opt_offset + 2];
                } else if (opt_kind == 8 && opt_len == 10) { // Timestamp
                    pkt.tcp.has_timestamps = true;
                    pkt.tcp.ts_val = (payload_ptr[opt_offset + 2] << 24) |
                                     (payload_ptr[opt_offset + 3] << 16) |
                                     (payload_ptr[opt_offset + 4] << 8)  |
                                     payload_ptr[opt_offset + 5];
                    pkt.tcp.ts_ecr = (payload_ptr[opt_offset + 6] << 24) |
                                     (payload_ptr[opt_offset + 7] << 16) |
                                     (payload_ptr[opt_offset + 8] << 8)  |
                                     payload_ptr[opt_offset + 9];
                }

                opt_offset += opt_len;
            }
        }

        pkt.payload = payload_ptr + tcp_header_len;
        pkt.payload_len = payload_len - tcp_header_len;
        pkt.is_valid = true;

    } else if (pkt.ip.protocol == 17) { // UDP
        if (payload_len < 8) {
            pkt.malformed_reason = "UDP header truncated";
            return pkt;
        }

        pkt.has_udp = true;
        pkt.udp.src_port = (payload_ptr[0] << 8) | payload_ptr[1];
        pkt.udp.dst_port = (payload_ptr[2] << 8) | payload_ptr[3];
        pkt.udp.len = (payload_ptr[4] << 8) | payload_ptr[5];

        pkt.payload = payload_ptr + 8;
        if (payload_len >= 8) {
            pkt.payload_len = payload_len - 8;
        } else {
            pkt.payload_len = 0;
        }
        pkt.is_valid = true;

    } else if (pkt.ip.protocol == 1) { // ICMP
        if (payload_len < 4) {
            pkt.malformed_reason = "ICMP header truncated";
            return pkt;
        }

        pkt.has_icmp = true;
        pkt.icmp.type = payload_ptr[0];
        pkt.icmp.code = payload_ptr[1];

        // Echo Request (8) and Echo Reply (0)
        if ((pkt.icmp.type == 8 || pkt.icmp.type == 0) && payload_len >= 8) {
            pkt.icmp.is_echo = true;
            pkt.icmp.echo_id = (payload_ptr[4] << 8) | payload_ptr[5];
            pkt.icmp.echo_seq = (payload_ptr[6] << 8) | payload_ptr[7];
        }

        pkt.payload = payload_ptr + 4;
        pkt.payload_len = payload_len - 4;
        pkt.is_valid = true;
    } else {
        pkt.is_valid = true; // Still marked valid IP packet, just unsupported transport
    }

    return pkt;
}

void PacketParser::evict_stale_fragments(double current_time) {
    std::lock_guard<std::mutex> lock(fragment_mutex_);
    for (auto it = fragment_map_.begin(); it != fragment_map_.end(); ) {
        if (current_time - it->second.last_updated > 30.0) {
            it = fragment_map_.erase(it);
        } else {
            ++it;
        }
    }
    last_cleanup_time_ = current_time;
}

std::vector<uint8_t> PacketParser::process_fragment(const ParsedIPv4& ip, const uint8_t* payload, uint32_t payload_len, double current_time) {
    std::lock_guard<std::mutex> lock(fragment_mutex_);
    
    ReassemblyKey key{ip.src_ip, ip.dst_ip, ip.id, ip.protocol};
    auto& buf = fragment_map_[key];
    
    buf.last_updated = current_time;
    
    // Insert new fragment payload
    Fragment frag;
    frag.offset = ip.fragment_offset;
    frag.data.assign(payload, payload + payload_len);
    
    // Keep list sorted by offset
    auto pos = std::upper_bound(buf.fragments.begin(), buf.fragments.end(), frag.offset, 
        [](uint16_t offset, const Fragment& f) {
            return offset < f.offset;
        });
    buf.fragments.insert(pos, std::move(frag));

    if (!ip.flags_mf) {
        buf.last_seen = true;
        buf.total_len = ip.fragment_offset + payload_len;
    }

    // Check if we can reassemble
    if (!buf.last_seen) {
        return {}; // Not complete
    }

    // Check for gaps in offsets
    uint16_t current_expected_offset = 0;
    for (const auto& f : buf.fragments) {
        if (f.offset == current_expected_offset) {
            current_expected_offset += f.data.size();
        } else if (f.offset < current_expected_offset) {
            // Overlapping fragments
            uint16_t overlap = current_expected_offset - f.offset;
            if (f.data.size() > overlap) {
                current_expected_offset += (f.data.size() - overlap);
            }
        } else {
            // Gap detected, reassembly incomplete
            return {};
        }
    }

    // Reassembly complete if current expected offset matches total expected length
    if (current_expected_offset >= buf.total_len) {
        std::vector<uint8_t> full_payload;
        full_payload.reserve(buf.total_len);
        
        current_expected_offset = 0;
        for (const auto& f : buf.fragments) {
            if (f.offset == current_expected_offset) {
                full_payload.insert(full_payload.end(), f.data.begin(), f.data.end());
                current_expected_offset += f.data.size();
            } else if (f.offset < current_expected_offset) {
                uint16_t overlap = current_expected_offset - f.offset;
                if (f.data.size() > overlap) {
                    full_payload.insert(full_payload.end(), f.data.begin() + overlap, f.data.end());
                    current_expected_offset += (f.data.size() - overlap);
                }
            }
        }
        // Cleanup map
        fragment_map_.erase(key);
        return full_payload;
    }

    return {};
}
