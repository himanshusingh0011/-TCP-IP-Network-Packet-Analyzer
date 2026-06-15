#ifndef MINGW_WS2TCPIP_WRAPPER
#define MINGW_WS2TCPIP_WRAPPER

#include_next <ws2tcpip.h>

#if defined(__MINGW32__)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <time.h>
#include <ctime>
#include <system_error>

// Define Vista synchronization macros if missing in old MinGW headers
#ifndef CONDITION_VARIABLE_INIT
#define CONDITION_VARIABLE_INIT NULL
#endif
#ifndef CONDITION_VARIABLE_LOCKMODE_SHARED
#define CONDITION_VARIABLE_LOCKMODE_SHARED 0x00000001
#endif

// Define missing Winsock/UWP macros/functions for old MinGW.org
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 27
#endif

#ifndef POLLIN
#define POLLIN      0x0300
#define POLLOUT     0x0010
#define POLLERR     0x0001
#define POLLHUP     0x0002
#define POLLNVAL    0x0004
#endif

typedef unsigned long nfds_t;

struct pollfd {
    SOCKET fd;
    short events;
    short revents;
};

// Implement WSAPoll using select
inline int WSAPoll(struct pollfd* fds, ULONG nfds, INT timeout) {
    if (nfds == 0) return 0;
    fd_set readfds, writefds, exceptfds;
    FD_ZERO(&readfds);
    FD_ZERO(&writefds);
    FD_ZERO(&exceptfds);
    
    SOCKET max_fd = 0;
    for (ULONG i = 0; i < nfds; ++i) {
        if (fds[i].events & POLLIN) FD_SET(fds[i].fd, &readfds);
        if (fds[i].events & POLLOUT) FD_SET(fds[i].fd, &writefds);
        FD_SET(fds[i].fd, &exceptfds);
        if (fds[i].fd > max_fd) max_fd = fds[i].fd;
    }
    
    timeval tv;
    timeval* p_tv = nullptr;
    if (timeout >= 0) {
        tv.tv_sec = timeout / 1000;
        tv.tv_usec = (timeout % 1000) * 1000;
        p_tv = &tv;
    }
    
    int ret = select(static_cast<int>(max_fd + 1), &readfds, &writefds, &exceptfds, p_tv);
    if (ret > 0) {
        for (ULONG i = 0; i < nfds; ++i) {
            fds[i].revents = 0;
            if (FD_ISSET(fds[i].fd, &readfds)) fds[i].revents |= POLLIN;
            if (FD_ISSET(fds[i].fd, &writefds)) fds[i].revents |= POLLOUT;
            if (FD_ISSET(fds[i].fd, &exceptfds)) fds[i].revents |= POLLERR;
        }
    }
    return ret;
}

// gmtime_s implementation
inline int gmtime_s(struct tm* _tm, const time_t* time) {
    struct tm* t = std::gmtime(time);
    if (t) {
        *_tm = *t;
        return 0;
    }
    return -1;
}

// _mkgmtime implementation
inline time_t _mkgmtime(struct tm* tm) {
    int year = tm->tm_year + 1900;
    int month = tm->tm_mon;
    int day = tm->tm_mday;
    int hour = tm->tm_hour;
    int min = tm->tm_min;
    int sec = tm->tm_sec;
    
    if (month < 0 || month > 11) return -1;
    static const int days_before_month[] = {
        0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334
    };
    
    int leap_years = (year - 1969) / 4 - (year - 1901) / 100 + (year - 1601) / 400;
    long long days = (year - 1970) * 365LL + days_before_month[month] + (day - 1) + leap_years;
    if (month > 1 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) {
        days += 1;
    }
    return days * 86400LL + hour * 3600LL + min * 60LL + sec;
}

// UWP file mappings mapping to Desktop APIs
#define CreateFile2(a, b, c, d, e) CreateFileW(a, b, c, NULL, d, FILE_ATTRIBUTE_NORMAL, NULL)
#define CreateFileMappingFromApp(a, b, c, d, e) CreateFileMappingW(a, b, c, 0, 0, e)
#define MapViewOfFileFromApp(a, b, c, d) MapViewOfFile(a, b, 0, 0, d)

// Declare inet_pton and inet_ntop
extern "C" {
int inet_pton(int af, const char* src, void* dst);
const char* inet_ntop(int af, const void* src, char* dst, int size);
}

#endif

#endif
