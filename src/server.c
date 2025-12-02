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

    if (req_opts->type && *req_opts->type == DHCPREQUEST) {
        msg_type = DHCPACK;
        if (req_opts->request) {
            memcpy(&response->yiaddr, req_opts->request, sizeof(struct in_addr));
        }
    } else if (req_opts->type && *req_opts->type == DHCPDISCOVER) {
        msg_type = DHCPOFFER;
        inet_pton(AF_INET, "192.168.1.1", &response->yiaddr);
    } else {
        msg_type = DHCPOFFER; //TEMPORARY
        inet_pton(AF_INET, "192.168.1.1", &response->yiaddr);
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
    
    // Add lease time option (2592000 seconds = 30 days)
    response_buffer[offset++] = DHCP_opt_lease;
    response_buffer[offset++] = 4;
    uint32_t lease = htonl(2592000);
    memcpy(response_buffer + offset, &lease, 4);
    offset += 4;

    // Add server identifier option
    response_buffer[offset++] = DHCP_opt_sid;
    response_buffer[offset++] = 4;
    inet_pton(AF_INET, "192.168.1.0", response_buffer + offset);
    offset += 4;
    
    // Add end option
    response_buffer[offset++] = DHCP_opt_end;
    
    *response_size = offset;
    
    return response_buffer;
}

int setup_server(char *port_str, long timeout_seconds) {
    int sockfd;
    struct sockaddr_in server_addr;
    int port = atoi(port_str);
    
    // create UDP socket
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
    
    // Set THIS_SERVER
    inet_pton(AF_INET, "192.168.1.0", &THIS_SERVER);
    
    // Phase 1: Only process one message then return
    uint8_t buffer[MAX_DHCP_LENGTH];
    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);
    
    // Receive one message
    ssize_t nbytes = recvfrom(sockfd, buffer, MAX_DHCP_LENGTH, 0,
                              (struct sockaddr *)&client_addr, &client_len);
    
    if (nbytes < 0) {
        perror("recvfrom");
        close(sockfd);
        return -1;
    }
    
    msg_t *msg = (msg_t *)buffer;
    
    // Print received message
    printf("++++++++++++++++++++++++++\n");
    printf("SERVER RECEIVED %zd BYTES:\n", nbytes);
    printf("++++++++++++++++++++++++++\n");
    dump_msg(stdout, msg, nbytes);
    
    // Get DHCP options
    options_t opts;
    bool opts_success = get_options(buffer, buffer + nbytes, &opts);

    if (!opts_success) {
        fprintf(stderr, "Failed to parse DHCP options\n");
        close(sockfd);
        return -1;
    }
    
    // Create and send response
    size_t response_size;
    uint8_t *response = create_response(msg, &response_size, &opts);
    
    if (response) {
        if (debug) {
            fprintf(stderr, "Response size: %zu, msg_t size: %zu\n", response_size, sizeof(msg_t));
            fprintf(stderr, "Response bytes: ");
            for (size_t i = sizeof(msg_t); i < sizeof(msg_t) + 30 && i < response_size; i++) {
                fprintf(stderr, "%02x ", response[i]);
            }
            fprintf(stderr, "\n");
        }
        
        sendto(sockfd, response, response_size, 0,
               (struct sockaddr *)&client_addr, client_len);
        
        // Print sent message
        printf("\n");
        printf("+++++++++++++++++++++++++\n");
        printf("SERVER SENDING %zu BYTES:\n", response_size);
        printf("+++++++++++++++++++++++++\n");
        dump_msg(stdout, (msg_t *)response, response_size);
        
        free(response);
    }
    
    free_options(&opts);
    
    return sockfd;
}