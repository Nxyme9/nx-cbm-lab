#ifndef CMD_CDB_CAPTURE_H
#define CMD_CDB_CAPTURE_H
#include <stdio.h>
int parse_unsigned_arg(const char *s, unsigned long *out);
int cdb_capture_mode(int argc, char **argv, FILE *json_out);
#endif
