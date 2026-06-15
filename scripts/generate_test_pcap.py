import struct
import time

def make_ethernet_header(src_mac, dst_mac, ethertype):
    # MAC addresses as 6-byte tuples
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype)

def make_ip_header(src_ip, dst_ip, proto, ident, total_len, mf=False, offset_bytes=0):
    version_ihl = (4 << 4) | 5 # Version 4, IHL 5
    tos = 0
    flags_offset = 0
    if mf:
        flags_offset |= 0x2000
    flags_offset |= (offset_bytes // 8) & 0x1FFF
    ttl = 64
    checksum = 0 # Dummy checksum
    
    # Pack IP IPs: src_ip and dst_ip are strings
    src_bytes = socket_inet_aton(src_ip)
    dst_bytes = socket_inet_aton(dst_ip)
    
    return struct.pack("!BBHHHBBH4s4s", 
                       version_ihl, tos, total_len, ident, flags_offset,
                       ttl, proto, checksum, src_bytes, dst_bytes)

def make_tcp_header(src_port, dst_port, seq, ack, flags, has_ts=False, ts_val=0, ts_ecr=0):
    data_offset = 5
    if has_ts:
        data_offset += 3 # Options occupy 12 bytes
    
    data_offset_res = (data_offset << 4) | 0
    window = 8192
    checksum = 0
    urg_ptr = 0
    
    header = struct.pack("!HHIIBBHHH", 
                         src_port, dst_port, seq, ack,
                         data_offset_res, flags, window, checksum, urg_ptr)
    
    if has_ts:
        # Kind=8 (1B), Length=10 (1B), TSVal (4B), TSecr (4B) + NOP (1B) + NOP (1B) to align to 12B
        options = struct.pack("!BBIIBB", 8, 10, ts_val, ts_ecr, 1, 1)
        header += options
        
    return header

def make_icmp_header(icmp_type, icmp_code, echo_id=0, echo_seq=0):
    checksum = 0
    header = struct.pack("!BBHHH", icmp_type, icmp_code, checksum, echo_id, echo_seq)
    return header

def socket_inet_aton(ip_str):
    parts = [int(x) for x in ip_str.split(".")]
    return bytes(parts)

def write_pcap(filepath, packets):
    # Global Header
    # magic (4B), version_major (2B), version_minor (2B), thiszone (4B), sigfigs (4B), snaplen (4B), network (4B)
    global_header = struct.pack("!IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    
    with open(filepath, "wb") as f:
        f.write(global_header)
        for ts, data in packets:
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1000000)
            caplen = len(data)
            wirelen = len(data)
            
            packet_header = struct.pack("!IIII", ts_sec, ts_usec, caplen, wirelen)
            f.write(packet_header)
            f.write(data)

def generate_test_packets():
    packets = []
    
    src_mac = b"\x00\x11\x22\x33\x44\x55"
    dst_mac = b"\x66\x77\x88\x99\xaa\xbb"
    
    # -------------------------------------------------------------
    # 1. TCP Connection: 192.168.1.10:50001 -> 10.0.0.1:80 (HTTP)
    # -------------------------------------------------------------
    c_ip = "192.168.1.10"
    s_ip = "10.0.0.1"
    c_port = 50001
    s_port = 80
    
    # Handshake SYN (t=1.0)
    eth = make_ethernet_header(src_mac, dst_mac, 0x0800)
    ip = make_ip_header(c_ip, s_ip, 6, 1000, 40)
    tcp = make_tcp_header(c_port, s_port, 100, 0, 0x02) # SYN
    packets.append((1.000, eth + ip + tcp))
    
    # Handshake SYN-ACK (t=1.020, RTT=20ms)
    ip_sa = make_ip_header(s_ip, c_ip, 6, 2000, 52, False, 0)
    tcp_sa = make_tcp_header(s_port, c_port, 900, 101, 0x12, True, 200, 100) # SYN-ACK with timestamps
    packets.append((1.020, eth + ip_sa + tcp_sa))
    
    # Handshake ACK (t=1.030)
    ip_ack = make_ip_header(c_ip, s_ip, 6, 1001, 52)
    tcp_ack = make_tcp_header(c_port, s_port, 101, 901, 0x10, True, 110, 200) # ACK with timestamps
    packets.append((1.030, eth + ip_ack + tcp_ack))
    
    # HTTP Get Request (t=1.040, 100 bytes data)
    payload_get = b"GET /index.html HTTP/1.1\r\nHost: local\r\n\r\n"
    payload_get += b"X" * (100 - len(payload_get))
    ip_data = make_ip_header(c_ip, s_ip, 6, 1002, 52 + len(payload_get))
    tcp_data = make_tcp_header(c_port, s_port, 101, 901, 0x18, True, 120, 200) # PSH-ACK
    packets.append((1.040, eth + ip_data + tcp_data + payload_get))
    
    # Server ACK (t=1.060, acking 100 bytes)
    ip_s_ack = make_ip_header(s_ip, c_ip, 6, 2001, 52)
    tcp_s_ack = make_tcp_header(s_port, c_port, 901, 201, 0x10, True, 220, 120)
    packets.append((1.060, eth + ip_s_ack + tcp_s_ack))
    
    # Server Response segment 1 (t=1.070, 200 bytes data)
    payload_resp = b"HTTP/1.1 200 OK\r\n" + b"Y" * 183
    ip_resp = make_ip_header(s_ip, c_ip, 6, 2002, 52 + len(payload_resp))
    tcp_resp = make_tcp_header(s_port, c_port, 901, 201, 0x18, True, 230, 120)
    packets.append((1.070, eth + ip_resp + tcp_resp + payload_resp))
    
    # Retransmission of Server Response segment 1 (t=1.090)
    packets.append((1.090, eth + ip_resp + tcp_resp + payload_resp))
    
    # Client ACK of response (t=1.110, acking 200 bytes)
    ip_c_ack = make_ip_header(c_ip, s_ip, 6, 1003, 52)
    tcp_c_ack = make_tcp_header(c_port, s_port, 201, 1101, 0x10, True, 150, 230)
    packets.append((1.110, eth + ip_c_ack + tcp_c_ack))
    
    # Client FIN (t=1.120)
    tcp_fin = make_tcp_header(c_port, s_port, 201, 1101, 0x11, True, 160, 230) # FIN-ACK
    packets.append((1.120, eth + ip_ack + tcp_fin))
    
    # Server FIN-ACK (t=1.140)
    tcp_s_fin = make_tcp_header(s_port, c_port, 1101, 202, 0x11, True, 250, 160)
    packets.append((1.140, eth + ip_s_ack + tcp_s_fin))
    
    # Client Final ACK (t=1.150)
    tcp_f_ack = make_tcp_header(c_port, s_port, 202, 1102, 0x10, True, 170, 250)
    packets.append((1.150, eth + ip_ack + tcp_f_ack))

    # -------------------------------------------------------------
    # 2. ICMP Echo Ping requests and replies
    # -------------------------------------------------------------
    # Ping 1 (t=2.0 -> 2.015, RTT=15ms)
    ip_icmp1 = make_ip_header("192.168.1.10", "8.8.8.8", 1, 3000, 28)
    icmp_req1 = make_icmp_header(8, 0, 99, 1) # Echo Request
    packets.append((2.000, eth + ip_icmp1 + icmp_req1))
    
    ip_icmp_rep1 = make_ip_header("8.8.8.8", "192.168.1.10", 1, 4000, 28)
    icmp_rep1 = make_icmp_header(0, 0, 99, 1) # Echo Reply
    packets.append((2.015, eth + ip_icmp_rep1 + icmp_rep1))
    
    # Ping 2 (t=3.0 -> 3.018, RTT=18ms)
    ip_icmp2 = make_ip_header("192.168.1.10", "8.8.8.8", 1, 3001, 28)
    icmp_req2 = make_icmp_header(8, 0, 99, 2)
    packets.append((3.000, eth + ip_icmp2 + icmp_req2))
    
    ip_icmp_rep2 = make_ip_header("8.8.8.8", "192.168.1.10", 1, 4001, 28)
    icmp_rep2 = make_icmp_header(0, 0, 99, 2)
    packets.append((3.018, eth + ip_icmp_rep2 + icmp_rep2))

    # Destination Unreachable (Type 3 Code 3)
    ip_icmp_unreach = make_ip_header("10.0.0.1", "192.168.1.10", 1, 5000, 28)
    icmp_unreach = make_icmp_header(3, 3) # Dest Unreachable, Port Unreachable
    packets.append((3.500, eth + ip_icmp_unreach + icmp_unreach))

    # -------------------------------------------------------------
    # 3. Port Scan: 10.10.10.10 -> 192.168.1.50 (scanning 25 ports)
    # -------------------------------------------------------------
    scan_src = "10.10.10.10"
    scan_dst = "192.168.1.50"
    
    # Send SYN packets to ports 1 to 25 within t=4.0 to 4.5
    for p in range(1, 26):
        t_pkt = 4.0 + (p * 0.02)
        ip_scan = make_ip_header(scan_src, scan_dst, 6, 8000 + p, 40)
        tcp_scan = make_tcp_header(60000, p, 1000, 0, 0x02) # SYN only
        packets.append((t_pkt, eth + ip_scan + tcp_scan))
        
    return packets

if __name__ == "__main__":
    print("Generating test packets...")
    pkts = generate_test_packets()
    print(f"Writing {len(pkts)} packets to sample.pcap...")
    write_pcap("sample.pcap", pkts)
    print("Done!")
