#include "capture.h"
#include <iostream>

CaptureEngine::CaptureEngine() {}

CaptureEngine::~CaptureEngine() {
    close();
}

bool CaptureEngine::open_interface(const std::string& interface_name) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open live with snaplen 65535, promisc 1, timeout 100ms
    handle_ = pcap_open_live(interface_name.c_str(), 65535, 1, 100, errbuf);
    
    if (handle_ == nullptr) {
        std::cerr << "[ERROR] Could not open interface " << interface_name << ": " << errbuf << std::endl;
        return false;
    }

    link_type_ = pcap_datalink(handle_);
    is_offline_ = false;
    std::cout << "[INFO] Successfully opened interface: " << interface_name 
              << " (Link type: " << link_type_ << ")" << std::endl;
    return true;
}

bool CaptureEngine::open_pcap_file(const std::string& filepath) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    handle_ = pcap_open_offline(filepath.c_str(), errbuf);
    
    if (handle_ == nullptr) {
        std::cerr << "[ERROR] Could not open pcap file " << filepath << ": " << errbuf << std::endl;
        return false;
    }

    link_type_ = pcap_datalink(handle_);
    is_offline_ = true;
    std::cout << "[INFO] Successfully opened offline PCAP file: " << filepath 
              << " (Link type: " << link_type_ << ")" << std::endl;
    return true;
}

void CaptureEngine::close() {
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

void CaptureEngine::run(std::function<void(const struct pcap_pkthdr*, const uint8_t*, int)> callback) {
    if (handle_ == nullptr) return;

    running_ = true;
    int res;
    struct pcap_pkthdr* header;
    const u_char* data;

    while (running_) {
        res = pcap_next_ex(handle_, &header, &data);
        
        if (res == 0) {
            // Timeout elapsed
            continue;
        }
        
        if (res == 1) {
            callback(header, data, link_type_);
        } else if (res == -1) {
            std::cerr << "[ERROR] Error reading packet: " << pcap_geterr(handle_) << std::endl;
            break;
        } else if (res == -2) {
            // End of offline PCAP file
            std::cout << "[INFO] Reached End of PCAP file." << std::endl;
            break;
        }
    }
    
    running_ = false;
}

void CaptureEngine::stop() {
    running_ = false;
}

int CaptureEngine::get_link_type() const {
    return link_type_;
}

void CaptureEngine::list_interfaces() {
    pcap_if_t* alldevs;
    pcap_if_t* d;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::cerr << "[ERROR] Error in pcap_findalldevs: " << errbuf << std::endl;
        return;
    }

    std::cout << "\nAvailable Interfaces:" << std::endl;
    std::cout << "---------------------------------------" << std::endl;
    int i = 0;
    for (d = alldevs; d != nullptr; d = d->next) {
        std::cout << ++i << ". Name: " << d->name;
        if (d->description) {
            std::cout << " (" << d->description << ")";
        }
        std::cout << std::endl;
    }
    std::cout << "---------------------------------------\n" << std::endl;

    pcap_freealldevs(alldevs);
}
