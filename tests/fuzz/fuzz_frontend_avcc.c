/*
 * FAAM - Freeware Advanced Audio Muxer
 * Copyright (C) 2026 Nils Schimmelmann
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

/*
 * libFuzzer harness for annexb_from_sample() in frontend/annexb.c, which faam demux runs on
 * every video sample.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "annexb.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* A buffer of exactly the sample, so that ASan sees one byte too many. */
    uint8_t *sample = malloc(size ? size : 1);
    if (!sample) return 0;
    memcpy(sample, data, size);
    uint32_t n = annexb_from_sample(sample, (uint32_t)size);
    if (n > size) abort();

    /* Each NAL has to be where its length said, behind a start code. */
    uint32_t pos = 0;
    while (pos < n) {
        static const uint8_t start[4] = { 0, 0, 0, 1 };
        if (n - pos < 4 || memcmp(sample + pos, start, 4)) abort();
        uint32_t nal = ((uint32_t)data[pos] << 24) | ((uint32_t)data[pos + 1] << 16) |
                       ((uint32_t)data[pos + 2] << 8) | data[pos + 3];
        if (nal > n - pos - 4 || (nal && memcmp(sample + pos + 4, data + pos + 4, nal))) abort();
        pos += 4 + nal;
    }
    free(sample);
    return 0;
}
