// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#include <stdio.h>

#if COUNT != 2
#error "This test is for a count of two"
#endif

int main(void)
{
    printf("a pair of %d-byte items\n", SIZE);
    return 0;
}
