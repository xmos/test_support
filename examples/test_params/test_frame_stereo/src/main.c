// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#include <stdio.h>

#if CHANNELS != 2
#error "This test is for two channels"
#endif

int main(void)
{
    printf("left and right samples of %d bits\n", BITS);
    return 0;
}
