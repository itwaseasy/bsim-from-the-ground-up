/* demo.c: a tiny library */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ops { unsigned (*hash)(const char *); };
extern const struct ops default_ops;      /* defined in another file */

__attribute__((noreturn)) void die(const char *msg)       /* calls exit, which never returns */
{
    fputs(msg, stderr);
    exit(1);
}

__attribute__((noinline)) int checked_div(int a, int b)   /* calls die, which never returns */
{
    if (b == 0)
        die("division by zero\n");
    return a / b;
}

int report(const char *name, int code)                    /* nothing special */
{
    int n = printf("%s failed: %d\n", name, code);
    return n > 0;
}

size_t name_len(const char *s, size_t extra)              /* passes s straight on to strlen */
{
    return strlen(s) + extra;
}

unsigned hash_name(const char *s)                         /* calls through a pointer in a const table */
{
    return default_ops.hash(s) | 1;
}

int next_id(int x)                                        /* ends with a tail call */
{
    return checked_div(x * 7, x | 1);
}
