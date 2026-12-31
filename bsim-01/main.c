/* main.c: a program that uses the library */
#include <stdio.h>
#include <stddef.h>

struct ops { unsigned (*hash)(const char *); };

static unsigned djb2(const char *s)
{
    unsigned h = 5381;
    while (*s)
        h = h * 33 + (unsigned char)*s++;
    return h;
}

const struct ops default_ops = { djb2 };

int checked_div(int, int);
int report(const char *, int);
size_t name_len(const char *, size_t);
unsigned hash_name(const char *);
int next_id(int);

int main(int argc, char **argv)
{
    const char *name = argc > 1 ? argv[1] : "x";
    report(name, (int)name_len(name, 1));
    printf("%d %u %d\n", checked_div(argc, 2), hash_name(name), next_id(argc));
    return 0;
}
