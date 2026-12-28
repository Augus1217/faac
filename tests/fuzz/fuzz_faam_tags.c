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
 * libFuzzer harness for faam_update_metadata_stream and faam_update_chapters_stream.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "faam.h"

typedef struct {
    uint8_t *buf;
    size_t size;
    size_t cap;
    size_t pos;
} rw_mem_stream;

static int32_t rw_read(void *user_data, void *buf, uint32_t bytes_to_read)
{
    rw_mem_stream *s = (rw_mem_stream *)user_data;
    if (s->pos >= s->size) return 0;
    size_t rem = s->size - s->pos;
    uint32_t to_copy = (uint32_t)(rem < bytes_to_read ? rem : bytes_to_read);
    memcpy(buf, s->buf + s->pos, to_copy);
    s->pos += to_copy;
    return (int32_t)to_copy;
}

static int32_t rw_write(void *user_data, const void *buf, uint32_t bytes_to_write)
{
    rw_mem_stream *s = (rw_mem_stream *)user_data;
    if (s->pos + bytes_to_write > s->cap) {
        size_t new_cap = (s->pos + bytes_to_write) * 2 + 1024;
        if (new_cap > 10 * 1024 * 1024) return -1; /* Limit in-memory allocation */
        uint8_t *p = realloc(s->buf, new_cap);
        if (!p) return -1;
        s->buf = p;
        s->cap = new_cap;
    }
    if (s->pos > s->size) memset(s->buf + s->size, 0, s->pos - s->size);
    memcpy(s->buf + s->pos, buf, bytes_to_write);
    s->pos += bytes_to_write;
    if (s->pos > s->size) s->size = s->pos;
    return (int32_t)bytes_to_write;
}

static bool rw_seek(void *user_data, uint64_t offset)
{
    rw_mem_stream *s = (rw_mem_stream *)user_data;
    if (offset > 10 * 1024 * 1024) return false;
    s->pos = (size_t)offset;
    return true;
}

static uint64_t rw_tell(void *user_data)
{
    rw_mem_stream *s = (rw_mem_stream *)user_data;
    return (uint64_t)s->pos;
}

/* Track count of a file the demuxer accepts, or -1. Only files that carry a track are held to
 * the "still readable after an edit" rule: damaged input that happens to open with no tracks
 * can legitimately become unreadable once an edit makes its structure consistent. */
static int tracks_of(const faam_io *io, rw_mem_stream *s)
{
    s->pos = 0;
    faam_demuxer *d = NULL;
    if (faam_demuxer_open(NULL, io, &d) != FAAM_OK || !d) return -1;
    uint32_t n = 0;
    faam_status st = faam_demuxer_get_num_tracks(d, &n, NULL);
    faam_demuxer_close(&d);
    return st == FAAM_OK ? (int)n : -1;
}

/* What the demuxer reads from a file, to compare across an edit. `checked` is off for damaged
 * input whose frames lie outside the media data, as an edit may rewrite those bytes. */
typedef struct {
    bool checked;
    uint32_t frames;
    uint64_t hash;
} media_sum;

static bool in_mdat(const rw_mem_stream *s, uint64_t at, uint32_t n)
{
    for (size_t pos = 0; s->size - pos >= 8;) {
        const uint8_t *p = s->buf + pos;
        uint64_t box = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        bool mdat = !memcmp(p + 4, "mdat", 4);
        if (!box && mdat) box = s->size - pos;
        if (box < 8 || box > s->size - pos) return false;
        if (mdat && at >= pos + 8 && at <= pos + box && n <= pos + box - at) return true;
        pos += (size_t)box;
    }
    return false;
}

/* Chunk tables below moov/trak/mdia/minf/stbl. The demuxer also reads one in a misnamed box,
 * where an edit does not look for it. */
static uint32_t tables_in_place(const uint8_t *p, size_t len, int depth)
{
    static const char path[][5] = { "moov", "trak", "mdia", "minf", "stbl" };
    uint32_t n = 0;
    while (len >= 8) {
        size_t box = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        if (box < 8 || box > len) break;
        if (depth == 5) n += !memcmp(p + 4, "stco", 4) || !memcmp(p + 4, "co64", 4);
        else if (!memcmp(p + 4, path[depth], 4)) n += tables_in_place(p + 8, box - 8, depth + 1);
        p += box;
        len -= box;
    }
    return n;
}

static uint32_t tables_named(const rw_mem_stream *s)
{
    uint32_t n = 0;
    for (size_t i = 0; i + 4 <= s->size; i++)
        n += !memcmp(s->buf + i, "stco", 4) || !memcmp(s->buf + i, "co64", 4);
    return n;
}

static media_sum media_of(const faam_io *io, rw_mem_stream *s)
{
    media_sum m = { true, 0, 14695981039346656037u };
    faam_demuxer *d = NULL;
    s->pos = 0;
    if (tables_in_place(s->buf, s->size, 0) != tables_named(s)) return (media_sum){ 0 };
    if (faam_demuxer_open(NULL, io, &d) != FAAM_OK || !d) return (media_sum){ 0 };
    faam_frame_loc loc = { .struct_size = sizeof(loc) };
    while (m.checked && m.frames < 512 && faam_demuxer_next_frame_loc(d, &loc) == FAAM_OK) {
        uint32_t got;
        m.checked = in_mdat(s, loc.file_offset, loc.frame_bytes);
        for (uint32_t i = 0; m.checked && i < loc.frame_bytes; i++)
            m.hash = (m.hash ^ s->buf[loc.file_offset + i]) * 1099511628211u;
        m.hash = (m.hash ^ loc.track_id ^ loc.frame_bytes) * 1099511628211u;
        m.frames++;
        if (faam_demuxer_read_frame(d, NULL, 0, &got) != FAAM_OK) break;
    }
    faam_demuxer_close(&d);
    return m;
}

static void check_media(const faam_io *io, rw_mem_stream *s, media_sum before)
{
    if (!before.checked || !before.frames) return;
    media_sum after = media_of(io, s);
    if (!after.checked || after.frames != before.frames || after.hash != before.hash) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 24) return 0;

    faam_library_info lib;
    memset(&lib, 0, sizeof(lib));
    lib.struct_size = sizeof(lib);
    if (faam_get_library_info(&lib) != FAAM_OK || lib.struct_size < sizeof(lib))
        abort();
    if (lib.flags & ~(FAAM_LIB_VIDEO | FAAM_LIB_FRAGMENTED | FAAM_LIB_CHAPTERS))
        abort();

    /* data[0] is configuration; data[1..5] seed one extra metadata entry. */
    uint8_t cfg_byte = data[0];
    uint32_t fuzz_key = ((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) |
                        ((uint32_t)data[3] << 8) | data[4];
    uint8_t fuzz_type = data[5];
    const uint8_t *file_data = data + 6;
    size_t file_len = size - 6;

    rw_mem_stream ms;
    ms.cap = file_len + 4096;
    ms.buf = malloc(ms.cap);
    if (!ms.buf) return 0;
    memcpy(ms.buf, file_data, file_len);
    ms.size = file_len;
    ms.pos = 0;

    faam_io io = { .struct_size = sizeof(faam_io), .user_data = &ms, .read = rw_read, .write = rw_write, .seek = rw_seek, .tell = rw_tell, .flush = NULL };

    /* Construct fuzz-derived metadata */
    char title_buf[32];
    snprintf(title_buf, sizeof(title_buf), "FuzzTitle_%u", cfg_byte);

    faam_metadata_entry entries[8];
    uint32_t num_entries = 0;
    entries[num_entries++] = (faam_metadata_entry){
        .struct_size = sizeof(faam_metadata_entry),
        .key = FAAM_METADATA_KEY_TITLE,
        .data_type = FAAM_METADATA_UTF8,
        .data = title_buf,
        .data_bytes = (uint32_t)strlen(title_buf),
    };
    if (cfg_byte & 1) {
        static const char artist[] = "FuzzArtist";
        entries[num_entries++] = (faam_metadata_entry){
            .struct_size = sizeof(faam_metadata_entry),
            .key = FAAM_METADATA_KEY_ARTIST,
            .data_type = FAAM_METADATA_UTF8,
            .data = artist,
            .data_bytes = sizeof(artist) - 1,
        };
    }
    if (cfg_byte & 2) {
        static const uint8_t genre_code[] = { 0, 17 };
        entries[num_entries++] = (faam_metadata_entry){
            .struct_size = sizeof(faam_metadata_entry),
            .key = FAAM_METADATA_KEY_GENRE_CODE,
            .data_type = FAAM_METADATA_INTEGER,
            .data = genre_code,
            .data_bytes = sizeof(genre_code),
        };
    }
    if (cfg_byte & 4) {
        static const uint8_t compilation = 1;
        entries[num_entries++] = (faam_metadata_entry){
            .struct_size = sizeof(faam_metadata_entry),
            .key = FAAM_METADATA_KEY_COMPILATION,
            .data_type = FAAM_METADATA_INTEGER,
            .data = &compilation,
            .data_bytes = sizeof(compilation),
        };
    }

    /* An entry whose key, type and payload come from the input. */
    static const uint8_t text_payload[] = "fuzz";
    static const uint8_t int_payload[] = { 0x00, 0x2a, 0x01 };
    const void *payload = fuzz_type & 1 ? text_payload : int_payload;
    uint32_t payload_len = fuzz_type & 1 ? sizeof(text_payload) - 1 : sizeof(int_payload);
    const char *mean = NULL, *name = NULL;
    if (fuzz_key == FAAM_METADATA_KEY_FREEFORM) {
        mean = "com.apple.iTunes";
        name = "fuzz";
    }
    entries[num_entries++] = (faam_metadata_entry){
        .struct_size = sizeof(faam_metadata_entry),
        .key = fuzz_key,
        .data_type = fuzz_type % 30,
        .locale = 0,
        .data = (fuzz_type & 0x80) ? NULL : payload,
        .data_bytes = (fuzz_type & 0x80) ? 0 : payload_len,
        .flags = (fuzz_type & 0x40) ? FAAM_METADATA_REMOVE : 0,
        .mean = mean,
        .name = name,
    };

    int tracks = tracks_of(&io, &ms);
    media_sum media = media_of(&io, &ms);
    ms.pos = 0;
    uint32_t update_flags = (cfg_byte & 8) ? FAAM_METADATA_UPDATE_CLEAR : 0;
    faam_status st = faam_update_metadata_stream(&io, entries, num_entries, update_flags);
    if (st == FAAM_OK && tracks > 0 && tracks_of(&io, &ms) != tracks) abort();
    if (st == FAAM_OK) check_media(&io, &ms, media);

    /* Construct fuzz-derived chapters */
    faam_chapter chaps[2];
    for (uint32_t i = 0; i < 2; i++) chaps[i].struct_size = sizeof(chaps[i]);
    chaps[0].start_ms = 0;
    chaps[0].title = "Intro";
    chaps[1].start_ms = (cfg_byte * 100);
    chaps[1].title = "Part 2";

    ms.pos = 0;
    tracks = tracks_of(&io, &ms);
    media = media_of(&io, &ms);
    ms.pos = 0;
    st = faam_update_chapters_stream(&io, chaps, 2, 0);
    /* Chapters add a track of their own, so only losing one is wrong. */
    if (st == FAAM_OK && tracks > 0 && tracks_of(&io, &ms) < tracks) abort();
    if (st == FAAM_OK) check_media(&io, &ms, media);

    /* Reserved flags are rejected and an empty list is a no-op. */
    ms.pos = 0;
    if (faam_update_chapters_stream(&io, NULL, 0, 1) == FAAM_OK) abort();
    ms.pos = 0;
    if (faam_update_metadata_stream(&io, NULL, 0, 0x80000000u) == FAAM_OK) abort();

    free(ms.buf);
    return 0;
}
