#include "dhcp.h"
#include "server.h"
#include "format.h"
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

struct in_addr THIS_SERVER;
client_lease_t client_leases[MAX_CLIENTS] = {0};
uint8_t last_ip_assigned = 0;

void reset_server_state() {
    memset(client_leases, 0, sizeof(client_leases));
    for (int i = 0; i < MAX_CLIENTS; i++) {
        client_leases[i].xid = 0;
        client_leases[i].hlen = 0;
        client_leases[i].has_offer = 0;
        client_leases[i].has_lease = 0;
        memset(client_leases[i].chaddr, 0, 16);
        memset(&client_leases[i].offered_ip, 0, sizeof(struct in_addr));
        memset(&client_leases[i].assigned_ip, 0, sizeof(struct in_addr));
    }
}

// Find a client by XID (either with pending offer or confirmed lease)
client_lease_t* find_client_by_xid(uint32_t xid) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (client_leases[i].xid == xid &&
            (client_leases[i].has_offer || client_leases[i].has_lease)) {
            return &client_leases[i];
        }
    }
    return NULL;
}

// Find a client by hardware address (only with confirmed lease)
// client_lease_t* find_client_by_chaddr(uint8_t *chaddr, uint8_t hlen) {
//     for (int i = 0; i < MAX_CLIENTS; i++) {
//         if (client_leases[i].has_lease &&
//             client_leases[i].hlen == hlen &&
//             memcmp(client_leases[i].chaddr, chaddr, hlen) == 0) {
//             return &client_leases[i];
//         }
//     }
//     return NULL;
// }

// Check if an IP is available (not already assigned)
int is_ip_available(struct in_addr *ip) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        // Only check ACTIVE leases and offers
        if (client_leases[i].has_lease &&
            client_leases[i].assigned_ip.s_addr == ip->s_addr) {
            return 0;
        }
        if (client_leases[i].has_offer &&
            client_leases[i].offered_ip.s_addr == ip->s_addr) {
            return 0;
        }
    }
    return 1;
}

// Get the next available IP address
struct in_addr get_next_available_ip() {
    struct in_addr ip = { 0 };

    // Try IP addresses 192.168.1.1 through 192.168.1.MAX_CLIENTS
    // Start searching from the last assigned IP, wrapping around if needed
    
    for (int offset = 0; offset < MAX_CLIENTS; offset++) {
        // Calculate which IP to try (wrap around using modulo)
        int ip_num = ((last_ip_assigned + offset) % MAX_CLIENTS) + 1;
        
        char ip_str[16];
        snprintf(ip_str, sizeof(ip_str), "192.168.1.%d", ip_num);

        // Clear ip before setting it
        memset(&ip, 0, sizeof(ip));

        if (inet_pton(AF_INET, ip_str, &ip) != 1)
            continue;

        if (is_ip_available(&ip)) {
            last_ip_assigned = ip_num;
            return ip;
        }
    }

    // No available IPs
    ip.s_addr = 0;
    return ip;
}

// Find first empty slot in client_leases array
int find_empty_slot() {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (!client_leases[i].has_offer && !client_leases[i].has_lease) {
            return i;
        }
    }
    return -1;
}



uint8_t phase1_handle_request(msg_t *request, options_t *req_opts, msg_t *response) {
    uint8_t msg_type;
    if (req_opts->type && *req_opts->type == DHCPREQUEST) {
        msg_type = DHCPACK;
        if (req_opts->request) {
            memcpy(&response->yiaddr, req_opts->request, sizeof(struct in_addr));
        } else {
            memcpy(&response->yiaddr, &request->ciaddr, sizeof(struct in_addr));
        }
    } else {
        msg_type = DHCPOFFER;
        inet_pton(AF_INET, "192.168.1.1", &response->yiaddr);
    }

    return msg_type;
}

uint8_t handle_dhcp_discover(msg_t *request, options_t *req_opts, msg_t *response) {
    uint8_t msg_type;
    uint32_t xid = ntohl(request->xid);

    // STEP 1: Check if this client has an ACTIVE lease
    client_lease_t *existing_lease = NULL;
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (client_leases[i].has_lease &&
            client_leases[i].hlen == request->hlen &&
            memcmp(client_leases[i].chaddr, request->chaddr, request->hlen) == 0) {
            existing_lease = &client_leases[i];
            break;
        }
    }

    if (existing_lease) {
        msg_type = DHCPOFFER;
        memcpy(&response->yiaddr, &existing_lease->assigned_ip, sizeof(struct in_addr));
        existing_lease->xid = xid;
        existing_lease->offered_ip = existing_lease->assigned_ip;
        existing_lease->has_offer = 1;
        return msg_type;
    }

    // STEP 2: Check if this client has a pending offer OR released lease
    client_lease_t *client_record = NULL;
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (!client_leases[i].has_lease &&
            client_leases[i].hlen == request->hlen &&
            memcmp(client_leases[i].chaddr, request->chaddr, request->hlen) == 0) {
            client_record = &client_leases[i];
            break;
        }
    }

    if (client_record) {
        // If they have a pending offer, update XID and return it
        if (client_record->has_offer) {
            msg_type = DHCPOFFER;
            memcpy(&response->yiaddr, &client_record->offered_ip, sizeof(struct in_addr));
            client_record->xid = xid;
            return msg_type;
        }
        
        // If they have a released lease (assigned_ip != 0), try to give it back
        if (client_record->assigned_ip.s_addr != 0) {
            if (is_ip_available(&client_record->assigned_ip)) {
                msg_type = DHCPOFFER;
                memcpy(&response->yiaddr, &client_record->assigned_ip, sizeof(struct in_addr));
                client_record->xid = xid;
                client_record->offered_ip = client_record->assigned_ip;
                client_record->has_offer = 1;
                
                if (debug) {
                    char ip_str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &client_record->assigned_ip, ip_str, INET_ADDRSTRLEN);
                    fprintf(stderr, "Re-offering previously released IP: %s\n", ip_str);
                }
                
                return msg_type;
            }
            // Their old IP is taken - we'll assign them a new one in STEP 3
        }
    }

    // STEP 3: Assign a new IP
    // If we found a client_record for this client but couldn't return early,
    // it means their old IP was taken. But now we're assigning a new one,
    // so check again if their old IP has become available
    struct in_addr new_ip;
    if (client_record && client_record->assigned_ip.s_addr != 0 && 
        is_ip_available(&client_record->assigned_ip)) {
        // Their old IP is now available! Give it back to them
        new_ip = client_record->assigned_ip;
        if (debug) {
            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &new_ip, ip_str, INET_ADDRSTRLEN);
            fprintf(stderr, "Re-offering previously released IP (now available): %s\n", ip_str);
        }
    } else {
        // Get a new IP from the pool
        new_ip = get_next_available_ip();
        if (debug) {
            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &new_ip, ip_str, INET_ADDRSTRLEN);
            fprintf(stderr, "New client - offering IP: %s\n", ip_str);
        }
    }

    if (new_ip.s_addr == 0) {
        msg_type = DHCPNAK;
        memset(&response->yiaddr, 0, sizeof(struct in_addr));
        return msg_type;
    }

    msg_type = DHCPOFFER;
    memcpy(&response->yiaddr, &new_ip, sizeof(struct in_addr));

    // Find a slot: prefer reusing client_record's slot if we found one
    int slot = -1;
    if (client_record) {
        slot = client_record - client_leases;
    } else {
        slot = find_empty_slot();
    }
    
    if (slot >= 0) {
        // Clear and initialize the slot
        memset(&client_leases[slot], 0, sizeof(client_lease_t));
        
        client_leases[slot].xid = xid;
        memcpy(client_leases[slot].chaddr, request->chaddr, request->hlen);
        client_leases[slot].hlen = request->hlen;
        client_leases[slot].offered_ip = new_ip;
        client_leases[slot].has_offer = 1;
        client_leases[slot].has_lease = 0;
    }

    return msg_type;
}

uint8_t handle_dhcp_request(msg_t *request, options_t *req_opts, msg_t *response) {
    uint8_t msg_type;
    uint32_t xid = ntohl(request->xid);

    client_lease_t *client = find_client_by_xid(xid);

    if (!client) {
        msg_type = DHCPNAK;
        memset(&response->yiaddr, 0, sizeof(struct in_addr));
        return msg_type;
    }

    int ip_match = 0;
    if (req_opts->request) {
        ip_match = (memcmp(req_opts->request, &client->offered_ip, sizeof(struct in_addr)) == 0);
    }
    int server_match = 0;
    if (req_opts->sid) {
        server_match = (memcmp(req_opts->sid, &THIS_SERVER, sizeof(struct in_addr)) == 0);
    }

    if (ip_match && server_match) {
        msg_type = DHCPACK;
        memcpy(&response->yiaddr, &client->offered_ip, sizeof(struct in_addr));

        client->assigned_ip = client->offered_ip;
        client->has_lease = 1;
        client->has_offer = 0;
    } else {
        msg_type = DHCPNAK;
        memset(&response->yiaddr, 0, sizeof(struct in_addr));

        memset(client, 0, sizeof(client_lease_t));
    }

    return msg_type;
}

// Create DHCP response
uint8_t* create_response(msg_t *request, size_t *response_size, options_t *req_opts) {
    msg_t response = { 0 };
    memcpy(&response, request, sizeof(msg_t));

    response.op = BOOTREPLY;
    memset(&response.siaddr, 0, sizeof(struct in_addr));

    uint8_t msg_type;
    uint32_t xid = ntohl(request->xid);

    // Phase 1 if the xid is 0
    if (xid == 0) {
        msg_type = phase1_handle_request(request, req_opts, &response);
    }
    // Phase 2 and beyond
    else {
        if (req_opts->type && *req_opts->type == DHCPDISCOVER) {
            msg_type = handle_dhcp_discover(request, req_opts, &response);
        }
        else if (req_opts->type && *req_opts->type == DHCPREQUEST) {
            msg_type = handle_dhcp_request(request, req_opts, &response);
        } else {
            msg_type = DHCPOFFER;
            inet_pton(AF_INET, "192.168.1.1", &response.yiaddr);
        }
    }

    size_t buffer_size = sizeof(msg_t);
    uint8_t *response_buffer = calloc(1, buffer_size);
    if (!response_buffer) return NULL;

    memcpy(response_buffer, &response, sizeof(msg_t));

    response_buffer = append_cookie(response_buffer, &buffer_size);
    response_buffer = append_option(response_buffer, &buffer_size, DHCP_opt_msgtype, sizeof(msg_type), &msg_type);

    if (msg_type == DHCPOFFER || msg_type == DHCPACK) {
        uint32_t lease_time = htonl(60 * 60 * 24 * 30);
        response_buffer = append_option(response_buffer, &buffer_size, DHCP_opt_lease, sizeof(lease_time), (uint8_t *)&lease_time);
    }

    response_buffer = append_option(response_buffer, &buffer_size, DHCP_opt_sid, sizeof(THIS_SERVER), (uint8_t *)&THIS_SERVER);
    response_buffer = append_option(response_buffer, &buffer_size, DHCP_opt_end, 0, NULL);

    *response_size = buffer_size;

    return response_buffer;
}

int setup_server(char *port_str, long timeout_seconds) {
    reset_server_state();

    int sockfd;
    struct sockaddr_in server_addr;
    int port = atoi(port_str);

    // Create UDP socket
    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return -1;
    }

    if (timeout_seconds > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_seconds;
        tv.tv_usec = 0;
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }

    // Bind socket
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(port);

    if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(sockfd);
        return -1;
    }

    // Set THIS_SERVER to 192.168.1.0
    inet_pton(AF_INET, "192.168.1.0", &THIS_SERVER);

    uint8_t buffer[MAX_DHCP_LENGTH];
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);

    // Main server loop
    while (1) {
        ssize_t nbytes = recvfrom(sockfd, buffer, MAX_DHCP_LENGTH, 0,
                                  (struct sockaddr *)&client_addr, &client_len);

        if (nbytes < 0) {
            break;
        }

        msg_t *msg = (msg_t *)buffer;

        // Print received message
        printf("++++++++++++++++++++++++++\n");
        printf("SERVER RECEIVED %zd BYTES:\n", nbytes);
        printf("++++++++++++++++++++++++++\n");
        dump_msg(stdout, msg, nbytes);
        fflush(stdout);

        // Get DHCP options
        options_t opts;
        if (!get_options(buffer, buffer + nbytes, &opts)) {
            fprintf(stderr, "Failed to parse DHCP options\n");
            fflush(stderr);
            free_options(&opts);
            continue;
        }

        if (*opts.type == DHCPRELEASE) {
            uint32_t xid = ntohl(msg->xid);
            client_lease_t *client = find_client_by_xid(xid);
            if (client) {
                if (debug) {
                    char ip_str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &client->assigned_ip, ip_str, INET_ADDRSTRLEN);
                    fprintf(stderr, "Releasing IP %s for client\n", ip_str);
                }
                client->has_lease = 0;
                client->has_offer = 0;
                client->offered_ip.s_addr = 0;
                // REMOVE THIS LINE: client->assigned_ip.s_addr = 0;
                // KEEP assigned_ip, chaddr, hlen for re-offering to same client
            }
            free_options(&opts);
            continue;
        }

        // Create and send response
        size_t response_size;
        uint8_t *response = create_response(msg, &response_size, &opts);

        if (!response) {
            fprintf(stderr, "ERROR: create_response returned NULL!\n");
            fflush(stderr);
            free_options(&opts);
            continue;
        }

        if (response_size == 0) {
            fprintf(stderr, "ERROR: response_size is 0!\n");
            fflush(stderr);
            free(response);
            free_options(&opts);
            continue;
        }

        ssize_t sent = sendto(sockfd, response, response_size, 0,
               (struct sockaddr *)&client_addr, client_len);

        if (sent < 0) {
            perror("sendto failed");
            fprintf(stderr, "Failed to send %zu bytes\n", response_size);
            fflush(stderr);
        }

        // Print sent message
        printf("\n");
        printf("+++++++++++++++++++++++++\n");
        printf("SERVER SENDING %zu BYTES:\n", response_size);
        printf("+++++++++++++++++++++++++\n");
        dump_msg(stdout, (msg_t *)response, response_size);
        fflush(stdout);

        free(response);

        free_options(&opts);
    }

    close(sockfd);
    return 0;
}
