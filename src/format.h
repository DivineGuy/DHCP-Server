#ifndef __cs361_format__
#define __cs361_format__

#include <stdio.h>
#include "dhcp.h"

// Print the DHCP message to the specified output file stream
void dump_msg (FILE *, msg_t *, size_t);

extern bool debug;

#endif
