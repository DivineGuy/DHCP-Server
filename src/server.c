#include "dhcp.h"
#include "server.h"
#include "format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

struct in_addr THIS_SERVER;
client_lease_t client_leases[MAX_CLIENTS];

void reset_server_state() {
    // Explicitly zero out every byte
    memset(client_leases, 0, sizeof(client_leases));
    // Double-check by zeroing each struct individually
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
client_lease_t* find_client_by_chaddr(uint8_t *chaddr, uint8_t hlen) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (client_leases[i].has_lease && 
            client_leases[i].hlen == hlen &&
            memcmp(client_leases[i].chaddr, chaddr, hlen) == 0) {
            return &client_leases[i];
        }
    }
    return NULL;
}

// Check if an IP is available (not already assigned)
int is_ip_available(struct in_addr ip) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        // Check if IP has a confirmed lease
        if (client_leases[i].has_lease && 
            client_leases[i].assigned_ip.s_addr == ip.s_addr) {
            return 0;
        }
        // Also check if IP has a pending offer (not yet confirmed)
        if (client_leases[i].has_offer && 
            client_leases[i].offered_ip.s_addr == ip.s_addr) {
            return 0;
        }
    }
    return 1;
}

// Get the next available IP address
struct in_addr get_next_available_ip() {
    struct in_addr ip;
    memset(&ip, 0, sizeof(ip)); // Initialize to all zeros
    
    // Try IP addresses 192.168.1.1 through 192.168.1.4
    for (int i = 1; i <= MAX_CLIENTS; i++) {
        char ip_str[16];
        snprintf(ip_str, sizeof(ip_str), "192.168.1.%d", i);
        
        // Clear ip before setting it
        memset(&ip, 0, sizeof(ip));
        
        if (inet_pton(AF_INET, ip_str, &ip) != 1) {
            continue; // Skip on error
        }
        
        if (is_ip_available(ip)) {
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

uint8_t* create_response(msg_t *request, size_t *response_size, 
                     options_t *req_opts) {
    uint8_t *response_buffer = malloc(sizeof(msg_t) + 64);
    if (!response_buffer) return NULL;

    memset(response_buffer, 0, sizeof(msg_t) + 64);
    msg_t *response = (msg_t *)response_buffer;
    memcpy(response, request, sizeof(msg_t));
    
    response->op = BOOTREPLY;
    memset(&response->siaddr, 0, sizeof(struct in_addr));
    
    uint8_t msg_type;
    uint32_t xid = ntohl(request->xid);
    
    // Phase 1 behavior: XID == 0
    if (xid == 0) {
        if (req_opts->type && *req_opts->type == DHCPREQUEST) {
            msg_type = DHCPACK;
            // Use the requested IP address from options
            if (req_opts->request) {
                memcpy(&response->yiaddr, req_opts->request, sizeof(struct in_addr));
            } else {
                // No requested IP, use ciaddr if present
                memcpy(&response->yiaddr, &request->ciaddr, sizeof(struct in_addr));
            }
        } else {
            // DHCPDISCOVER or unknown
            msg_type = DHCPOFFER;
            inet_pton(AF_INET, "192.168.1.1", &response->yiaddr);
        }
    }
    // Phase 2 behavior: XID != 0
    else {
        if (req_opts->type && *req_opts->type == DHCPDISCOVER) {
            // Handle DHCPDISCOVER
            
            // First, check if this client already has a confirmed lease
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
                // Client already has a confirmed lease - offer the same IP
                msg_type = DHCPOFFER;
                memcpy(&response->yiaddr, &existing_lease->assigned_ip, sizeof(struct in_addr));
                
                // Update this client's state for the new transaction
                existing_lease->xid = xid;
                existing_lease->offered_ip = existing_lease->assigned_ip;
                existing_lease->has_offer = 1;
                // Keep has_lease = 1
            } else {
                // No existing lease - check for pending offer with same chaddr
                client_lease_t *pending_offer = NULL;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (client_leases[i].has_offer && !client_leases[i].has_lease &&
                        client_leases[i].hlen == request->hlen &&
                        memcmp(client_leases[i].chaddr, request->chaddr, request->hlen) == 0) {
                        pending_offer = &client_leases[i];
                        break;
                    }
                }
                
                if (pending_offer) {
                    // Re-offer the same IP with updated XID
                    msg_type = DHCPOFFER;
                    memcpy(&response->yiaddr, &pending_offer->offered_ip, sizeof(struct in_addr));
                    pending_offer->xid = xid;
                } else {
                    // Completely new client - get next available IP
                    struct in_addr new_ip = get_next_available_ip();
                    
                    if (new_ip.s_addr == 0) {
                        // No available IPs - send NAK
                        msg_type = DHCPNAK;
                        memset(&response->yiaddr, 0, sizeof(struct in_addr));
                    } else {
                        // Found available IP - offer it
                        msg_type = DHCPOFFER;
                        memcpy(&response->yiaddr, &new_ip, sizeof(struct in_addr));
                        
                        // Find first empty slot and store offer
                        int slot = find_empty_slot();
                        if (slot >= 0) {
                            // Clear the entire slot first
                            memset(&client_leases[slot], 0, sizeof(client_lease_t));
                            
                            // Now set the fields
                            client_leases[slot].xid = xid;
                            memcpy(client_leases[slot].chaddr, request->chaddr, request->hlen);
                            client_leases[slot].hlen = request->hlen;
                            client_leases[slot].offered_ip = new_ip;
                            client_leases[slot].has_offer = 1;
                            client_leases[slot].has_lease = 0;
                        }
                    }
                }
            }
        } 
        else if (req_opts->type && *req_opts->type == DHCPREQUEST) {
            // Handle DHCPREQUEST
            client_lease_t *client = find_client_by_xid(xid);
            
            if (!client) {
                // Unknown client - NAK
                msg_type = DHCPNAK;
                memset(&response->yiaddr, 0, sizeof(struct in_addr));
            } else {
                // Verify requested IP matches offered IP
                int ip_match = 0;
                if (req_opts->request) {
                    ip_match = (memcmp(req_opts->request, &client->offered_ip, 
                                      sizeof(struct in_addr)) == 0);
                }
                
                // Verify server ID matches
                int server_match = 0;
                if (req_opts->sid) {
                    server_match = (memcmp(req_opts->sid, &THIS_SERVER, 
                                          sizeof(struct in_addr)) == 0);
                }
                
                if (ip_match && server_match) {
                    // Everything matches - send ACK and confirm lease
                    msg_type = DHCPACK;
                    memcpy(&response->yiaddr, &client->offered_ip, sizeof(struct in_addr));
                    
                    // Confirm the lease
                    client->assigned_ip = client->offered_ip;
                    client->has_lease = 1;
                    client->has_offer = 0; // Clear offer flag once lease is confirmed
                } else {
                    // Mismatch - send NAK and clear the offer
                    msg_type = DHCPNAK;
                    memset(&response->yiaddr, 0, sizeof(struct in_addr));
                    
                    // Clear this client's state completely
                    memset(client, 0, sizeof(client_lease_t));
                }
            }
        } else {
            // Unknown message type - default to OFFER
            msg_type = DHCPOFFER;
            inet_pton(AF_INET, "192.168.1.1", &response->yiaddr);
        }
    }
    
    const size_t DHCP_FIXED_SIZE = 236;
    size_t offset = DHCP_FIXED_SIZE;
    
    // Add magic cookie
    uint32_t cookie = htonl(MAGIC_COOKIE);
    memcpy(response_buffer + offset, &cookie, 4);
    offset += 4;
    
    // Add message type option
    response_buffer[offset++] = DHCP_opt_msgtype;
    response_buffer[offset++] = 1;
    response_buffer[offset++] = msg_type;
    
    // Add lease time option (only for OFFER and ACK)
    if (msg_type == DHCPOFFER || msg_type == DHCPACK) {
        response_buffer[offset++] = DHCP_opt_lease;
        response_buffer[offset++] = 4;
        uint32_t lease = htonl(2592000);
        memcpy(response_buffer + offset, &lease, 4);
        offset += 4;
    }

    // Add server identifier option
    response_buffer[offset++] = DHCP_opt_sid;
    response_buffer[offset++] = 4;
    memcpy(response_buffer + offset, &THIS_SERVER, sizeof(struct in_addr));
    offset += 4;
    
    // Add end option
    response_buffer[offset++] = DHCP_opt_end;
    
    *response_size = offset;
    
    return response_buffer;
}

int setup_server(char *port_str, long timeout_seconds) {
    
    // CRITICAL: Reset state first using the explicit reset function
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
    
    // Set THIS_SERVER to 192.168.1.0 (the server's identifier)
    inet_pton(AF_INET, "192.168.1.0", &THIS_SERVER);
    
    uint8_t buffer[MAX_DHCP_LENGTH];
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    
    // Main server loop - handle multiple messages for Phase 2, single for Phase 1
    while (1) {
        // Reset client_len for each iteration
        client_len = sizeof(client_addr);
        
        // Receive message
        ssize_t nbytes = recvfrom(sockfd, buffer, MAX_DHCP_LENGTH, 0,
                                  (struct sockaddr *)&client_addr, &client_len);
        
        if (nbytes < 0) {
            // Timeout or error - break out of loop
            break;
        }
        
        msg_t *msg = (msg_t *)buffer;
        
        // Check if this is Phase 1 (XID == 0)
        uint32_t xid = ntohl(msg->xid);
        bool is_phase1 = (xid == 0);
        
        // Print received message
        printf("++++++++++++++++++++++++++\n");
        printf("SERVER RECEIVED %zd BYTES:\n", nbytes);
        printf("++++++++++++++++++++++++++\n");
        dump_msg(stdout, msg, nbytes);
        fflush(stdout);
        
        // Get DHCP options
        options_t opts;
        bool opts_success = get_options(buffer, buffer + nbytes, &opts);

        if (!opts_success) {
            fprintf(stderr, "Failed to parse DHCP options\n");
            fflush(stderr);
            free_options(&opts);
            if (is_phase1) break;
            continue;
        }
        
        // Create and send response
        size_t response_size;
        uint8_t *response = create_response(msg, &response_size, &opts);
        
        if (response) {
            ssize_t sent = sendto(sockfd, response, response_size, 0,
                   (struct sockaddr *)&client_addr, client_len);
            
            if (sent < 0) {
                perror("sendto failed");
                fprintf(stderr, "Failed to send %zu bytes\n", response_size);
                fflush(stderr);
            } else if ((size_t)sent != response_size) {
                fprintf(stderr, "Partial send: %zd of %zu bytes\n", sent, response_size);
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
        }
        
        free_options(&opts);
        
        // For Phase 1 (XID == 0), exit after processing one message
        if (is_phase1) {
            break;
        }
    }
    
    close(sockfd);
    return 0;
}