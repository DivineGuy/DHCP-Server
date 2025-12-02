#include "dhcp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

void dump_packet(uint8_t *packet, size_t length) {
    for (size_t i = 0; i < length; i++) {
        printf("%02x ", packet[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }
    if (length % 16 != 0) {
        printf("\n");
    }
}

void free_options(options_t *options) {
    if (options->request) {
        free(options->request);
        options->request = NULL;
    }
    if (options->lease) {
        free(options->lease);
        options->lease = NULL;
    }
    if (options->type) {
        free(options->type);
        options->type = NULL;
    }
    if (options->sid) {
        free(options->sid);
        options->sid = NULL;
    }
}

bool get_options(uint8_t *packet, uint8_t *end, options_t *options) {
    memset(options, 0, sizeof(options_t));
    
    const size_t DHCP_FIXED_SIZE = 236;
    uint8_t *ptr = packet + DHCP_FIXED_SIZE;

    if (ptr + 4 > end) {
        return false;
    }
    
    uint32_t cookie;
    memcpy(&cookie, ptr, 4);
    if (ntohl(cookie) != MAGIC_COOKIE) {
        return false;
    }
    ptr += 4;
    
    // Parse options
    while (ptr < end) {
        uint8_t code = *ptr++;
        
        if (code == DHCP_opt_end) {
            break;
        }
        
        if (ptr >= end) {
            break;
        }
        
        uint8_t len = *ptr++;
        
        if (ptr + len > end) {
            break;
        }
        
        switch (code) {
            case DHCP_opt_msgtype:
                if (len == 1) {
                    options->type = malloc(sizeof(uint8_t));
                    *options->type = *ptr;
                }
                break;
            case DHCP_opt_reqip:
                if (len == 4) {
                    options->request = malloc(sizeof(struct in_addr));
                    memcpy(options->request, ptr, 4);
                }
                break;
            case DHCP_opt_lease:
                if (len == 4) {
                    options->lease = malloc(sizeof(uint32_t));
                    memcpy(options->lease, ptr, 4);
                }
                break;
            case DHCP_opt_sid:
                if (len == 4) {
                    options->sid = malloc(sizeof(struct in_addr));
                    memcpy(options->sid, ptr, 4);
                }
                break;
        }
        
        ptr += len;
    }
    
    return true;
}

uint8_t *append_cookie(uint8_t *packet, size_t *packet_size) {
    size_t new_size = *packet_size + 4;
    uint8_t *new_packet = realloc(packet, new_size);
    
    if (!new_packet) {
        return packet;
    }
    
    uint32_t cookie = htonl(MAGIC_COOKIE);
    memcpy(new_packet + *packet_size, &cookie, 4);
    
    *packet_size = new_size;
    return new_packet;
}

uint8_t *append_option(uint8_t *packet, size_t *packet_size, uint8_t option,
                       uint8_t option_size, uint8_t *option_value) {
    size_t new_size;
    
    if (option == DHCP_opt_end) {
        new_size = *packet_size + 1;
        uint8_t *new_packet = realloc(packet, new_size);
        
        if (!new_packet) {
            return packet;
        }
        
        // Add the end option code
        new_packet[*packet_size] = DHCP_opt_end;
        
        *packet_size = new_size;
        return new_packet;
    }
    
    // For all other options: code (1 byte) + length (1 byte) + value (option_size bytes)
    new_size = *packet_size + 2 + option_size;
    uint8_t *new_packet = realloc(packet, new_size);
    
    if (!new_packet) {
        return packet;
    }
    
    // Add option code
    new_packet[*packet_size] = option;
    
    // Add option length
    new_packet[*packet_size + 1] = option_size;
    
    // Add option value
    if (option_size > 0 && option_value) {
        memcpy(new_packet + *packet_size + 2, option_value, option_size);
    }
    
    *packet_size = new_size;
    return new_packet;
}