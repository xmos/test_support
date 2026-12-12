// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#include <stdio.h>

int main(void)
{
    printf("%d channels of %d bits: %d bytes in a frame\n", CHANNELS, BITS, CHANNELS * BITS / 8);
    return 0;
}
