#ifndef __cs361_dhcp_server_h__
#define __cs361_dhcp_server_h__

#include <stdbool.h>
#include <stdint.h>

#include "dhcp.h"

void reset_server_state();
int setup_server (char *, long to_seconds);

// Maximum number of clients to support
#define MAX_CLIENTS 4

// Client lease information
typedef struct {
    uint32_t xid;
    uint8_t chaddr[16];
    uint8_t hlen;
    struct in_addr offered_ip;
    struct in_addr assigned_ip;
    int has_offer;
    int has_lease; 
} client_lease_t;

extern bool debug;
extern struct in_addr THIS_SERVER;

#endif
