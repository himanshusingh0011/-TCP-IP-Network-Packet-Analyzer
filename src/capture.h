#pragma once

#include <string>
#include <functional>
#include <atomic>
#include <pcap.h>

class CaptureEngine {
public:
    CaptureEngine();
    ~CaptureEngine();

    // Open a live network interface for capture
    bool open_interface(const std::string& interface_name);

    // Open a pcap file for offline replay
    bool open_pcap_file(const std::string& filepath);

    // Close the capture handle
    void close();

    // Run the capture loop (blocking, should run on main thread or background)
    // Invokes callback for each packet. Stops if stopped or EOF.
    void run(std::function<void(const struct pcap_pkthdr*, const uint8_t*, int)> callback);

    // Stop the capture loop
    void stop();

    // Get the link-layer type (e.g. DLT_EN10MB, DLT_NULL, DLT_RAW)
    int get_link_type() const;

    // Helper to list all available interfaces
    static void list_interfaces();

private:
    pcap_t* handle_ = nullptr;
    int link_type_ = 1; // Default DLT_EN10MB
    std::atomic<bool> running_{false};
    bool is_offline_ = false;
};
