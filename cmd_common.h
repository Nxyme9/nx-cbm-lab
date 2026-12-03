#ifndef CMD_COMMON_H
#define CMD_COMMON_H
#include <stdio.h>
int parse_unsigned_arg(const char *s, unsigned long *out);
int parse_nonneg_ll(const char *s, long long *out);
int parse_nonneg_ull(const char *s, unsigned long long *out);
int image_last_lba(const char *path, unsigned long long *last_lba);
void print_backend(void);
const char *pe_path_from_env(void);
void print_pe_selfcheck(const char *pe_path);
#endif
