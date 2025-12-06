#include "format.h"
#include "dhcp.h"
#include <stdio.h>
#include <arpa/inet.h>
#include <string.h>

const char* get_htype_name(uint8_t htype) {
    switch (htype) {
        case ETH: return "Ethernet (10Mb)";
        case IEEE802: return "IEEE 802 Networks";
        case ARCNET: return "ARCNET";
        case FRAME_RELAY: return "Frame Relay";
        case FIBRE: return "Fibre Channel";
        default: return "Unknown";
    }
}

const char* get_dhcp_msg_type(uint8_t type) {
    switch (type) {
        case DHCPDISCOVER: return "DHCP Discover";
        case DHCPOFFER: return "DHCP Offer";
        case DHCPREQUEST: return "DHCP Request";
        case DHCPDECLINE: return "DHCP Decline";
        case DHCPACK: return "DHCP ACK";
        case DHCPNAK: return "DHCP NAK";
        case DHCPRELEASE: return "DHCP Release";
        default: return "UNKNOWN";
    }
}

void format_time(uint32_t seconds, char *buffer) {
    uint32_t days = seconds / 86400;
    uint32_t hours = (seconds % 86400) / 3600;
    uint32_t mins = (seconds % 3600) / 60;
    uint32_t secs = seconds % 60;
    sprintf(buffer, "%u Days, %u:%02u:%02u", days, hours, mins, secs);
}

void dump_msg(FILE *out, msg_t *msg, size_t nbytes) {
    fprintf(out, "\n");
    fprintf(out, "------------------------------------------------------\n");
    fprintf(out, "BOOTP Options\n");
    fprintf(out, "------------------------------------------------------\n");

    // Print op code
    fprintf(out, "Op Code (op) = %d [%s]\n", msg->op,
            msg->op == BOOTREQUEST ? "BOOTREQUEST" : "BOOTREPLY");

    // Print hardware type and length
    fprintf(out, "Hardware Type (htype) = %d [%s]\n", msg->htype, get_htype_name(msg->htype));
    fprintf(out, "Hardware Address Length (hlen) = %d\n", msg->hlen);
    fprintf(out, "Hops (hops) = %d\n", msg->hops);

    // Print XID
    fprintf(out, "Transaction ID (xid) = %u (0x%x)\n", ntohl(msg->xid), ntohl(msg->xid));

    // Print SECS
    char time_str[64];
    format_time(ntohs(msg->secs), time_str);
    fprintf(out, "Seconds (secs) = %s\n", time_str);

    // Print FLAGS
    fprintf(out, "Flags (flags) = %u\n", ntohs(msg->flags));

    // Print IP addresses
    char ip_str[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &msg->ciaddr, ip_str, INET_ADDRSTRLEN);
    fprintf(out, "Client IP Address (ciaddr) = %s\n", ip_str);

    inet_ntop(AF_INET, &msg->yiaddr, ip_str, INET_ADDRSTRLEN);
    fprintf(out, "Your IP Address (yiaddr) = %s\n", ip_str);

    inet_ntop(AF_INET, &msg->siaddr, ip_str, INET_ADDRSTRLEN);
    fprintf(out, "Server IP Address (siaddr) = %s\n", ip_str);

    inet_ntop(AF_INET, &msg->giaddr, ip_str, INET_ADDRSTRLEN);
    fprintf(out, "Relay IP Address (giaddr) = %s\n", ip_str);

    // Print CHADDR (hardware address)
    fprintf(out, "Client Ethernet Address (chaddr) = ");
    for (int i = 0; i < msg->hlen && i < 16; i++) {
        fprintf(out, "%02x", msg->chaddr[i]);
    }
    fprintf(out, "\n");

    // Parse DHCP options
    fprintf(out, "------------------------------------------------------\n");
    fprintf(out, "DHCP Options\n");
    fprintf(out, "------------------------------------------------------\n");

    const size_t DHCP_FIXED_SIZE = sizeof(msg_t);
    uint8_t *ptr = (uint8_t *)msg + DHCP_FIXED_SIZE;
    uint8_t *end = (uint8_t *)msg + nbytes;

    // Check for magic cookie
    if (ptr + 4 > end) {
        fprintf(out, "\n");
        return;
    }

    uint32_t cookie;
    memcpy(&cookie, ptr, 4);
    if (ntohl(cookie) != MAGIC_COOKIE) {
        fprintf(out, "\n");
        return;
    }

    fprintf(out, "Magic Cookie = [OK]\n");
    ptr += 4;

    // Temporary variables to store options
    uint8_t msg_type = 0;
    struct in_addr request_ip = {0};
    struct in_addr server_id = {0};
    uint32_t lease_time = 0;

    // Parse options and store them
    while (ptr < end) {
        uint8_t code = *ptr++;
        if (code == DHCP_opt_end) break;
        if (ptr >= end) break;

        uint8_t len = *ptr++;
        if (ptr + len > end) break;

        switch (code) {
            case DHCP_opt_msgtype:
                if (len == 1) msg_type = *ptr;
                break;
            case DHCP_opt_reqip:
                if (len == 4) memcpy(&request_ip, ptr, 4);
                break;
            case DHCP_opt_sid:
                if (len == 4) memcpy(&server_id, ptr, 4);
                break;
            case DHCP_opt_lease:
                if (len == 4) memcpy(&lease_time, ptr, 4);
                break;
        }

        ptr += len;
    }

    // Print options in fixed order
    if (msg_type) {
        fprintf(out, "Message Type = %s\n", get_dhcp_msg_type(msg_type));
    }

    if (request_ip.s_addr) {
        inet_ntop(AF_INET, &request_ip, ip_str, INET_ADDRSTRLEN);
        fprintf(out, "Request = %s\n", ip_str);
    }

    if (lease_time) {
        char lease_str[64];
        format_time(ntohl(lease_time), lease_str);
        fprintf(out, "IP Address Lease Time = %s\n", lease_str);
    }

    if (server_id.s_addr) {
        inet_ntop(AF_INET, &server_id, ip_str, INET_ADDRSTRLEN);
        fprintf(out, "Server Identifier = %s\n", ip_str);
    }
}
