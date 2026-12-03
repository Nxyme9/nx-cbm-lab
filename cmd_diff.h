#ifndef CMD_DIFF_H
#define CMD_DIFF_H
#include <stdio.h>
int parse_nonneg_ll(const char *s, long long *out);
int diff_mode(int argc, char **argv, FILE *json_out);
#endif
