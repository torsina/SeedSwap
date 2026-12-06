// SPDX-License-Identifier: GPL-2.0-only
// Host titles: see hosts.h and DESIGN.md "Hosts".
#include "hosts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "compat/compat.h"
#include "compat/nsofile.h"
#include "compat_game.h"
#include "crypto.h"
#include "dumpcheck.h"
#include "stage.h"

// Nintendo's public keys for ACID signatures (the same table as Sphaira's nca.cpp).
static const uint8_t ACID_MODULI[2][256] = {
    {
     0xdd, 0xc8, 0xdd, 0xf2, 0x4e, 0x6d, 0xf0, 0xca, 0x9e, 0xc7, 0x5d, 0xc7, 0x7b, 0xad, 0xfe, 0x7d,
     0x23, 0x89, 0x69, 0xb6, 0xf2, 0x06, 0xa2, 0x02, 0x88, 0xe1, 0x55, 0x91, 0xab, 0xcb, 0x4d, 0x50,
     0x2e, 0xfc, 0x9d, 0x94, 0x76, 0xd6, 0x4c, 0xd8, 0xff, 0x10, 0xfa, 0x5e, 0x93, 0x0a, 0xb4, 0x57,
     0xac, 0x51, 0xc7, 0x16, 0x66, 0xf4, 0x1a, 0x54, 0xc2, 0xc5, 0x04, 0x3d, 0x1b, 0xfe, 0x30, 0x20,
     0x8a, 0xac, 0x6f, 0x6f, 0xf5, 0xc7, 0xb6, 0x68, 0xb8, 0xc9, 0x40, 0x6b, 0x42, 0xad, 0x11, 0x21,
     0xe7, 0x8b, 0xe9, 0x75, 0x01, 0x86, 0xe4, 0x48, 0x9b, 0x0a, 0x0a, 0xf8, 0x7f, 0xe8, 0x87, 0xf2,
     0x82, 0x01, 0xe6, 0xa3, 0x0f, 0xe4, 0x66, 0xae, 0x83, 0x3f, 0x4e, 0x9f, 0x5e, 0x01, 0x30, 0xa4,
     0x00, 0xb9, 0x9a, 0xae, 0x5f, 0x03, 0xcc, 0x18, 0x60, 0xe5, 0xef, 0x3b, 0x5e, 0x15, 0x16, 0xfe,
     0x1c, 0x82, 0x78, 0xb5, 0x2f, 0x47, 0x7c, 0x06, 0x66, 0x88, 0x5d, 0x35, 0xa2, 0x67, 0x20, 0x10,
     0xe7, 0x6c, 0x43, 0x68, 0xd3, 0xe4, 0x5a, 0x68, 0x2a, 0x5a, 0xe2, 0x6d, 0x73, 0xb0, 0x31, 0x53,
     0x1c, 0x20, 0x09, 0x44, 0xf5, 0x1a, 0x9d, 0x22, 0xbe, 0x12, 0xa1, 0x77, 0x11, 0xe2, 0xa1, 0xcd,
     0x40, 0x9a, 0xa2, 0x8b, 0x60, 0x9b, 0xef, 0xa0, 0xd3, 0x48, 0x63, 0xa2, 0xf8, 0xa3, 0x2c, 0x08,
     0x56, 0x52, 0x2e, 0x60, 0x19, 0x67, 0x5a, 0xa7, 0x9f, 0xdc, 0x3f, 0x3f, 0x69, 0x2b, 0x31, 0x6a,
     0xb7, 0x88, 0x4a, 0x14, 0x84, 0x80, 0x33, 0x3c, 0x9d, 0x44, 0xb7, 0x3f, 0x4c, 0xe1, 0x75, 0xea,
     0x37, 0xea, 0xe8, 0x1e, 0x7c, 0x77, 0xb7, 0xc6, 0x1a, 0xa2, 0xf0, 0x9f, 0x10, 0x61, 0xcd, 0x7b,
     0x5b, 0x32, 0x4c, 0x37, 0xef, 0xb1, 0x71, 0x68, 0x53, 0x0a, 0xed, 0x51, 0x7d, 0x35, 0x22, 0xfd,
    },
    {
     0xe7, 0xaa, 0x25, 0xc8, 0x01, 0xa5, 0x14, 0x6b, 0x01, 0x60, 0x3e, 0xd9, 0x96, 0x5a, 0xbf, 0x90,
     0xac, 0xa7, 0xfd, 0x9b, 0x5b, 0xbd, 0x8a, 0x26, 0xb0, 0xcb, 0x20, 0x28, 0x9a, 0x72, 0x12, 0xf5,
     0x20, 0x65, 0xb3, 0xb9, 0x84, 0x58, 0x1f, 0x27, 0xbc, 0x7c, 0xa2, 0xc9, 0x9e, 0x18, 0x95, 0xcf,
     0xc2, 0x73, 0x2e, 0x74, 0x8c, 0x66, 0xe5, 0x9e, 0x79, 0x2b, 0xb8, 0x07, 0x0c, 0xb0, 0x4e, 0x8e,
     0xab, 0x85, 0x21, 0x42, 0xc4, 0xc5, 0x6d, 0x88, 0x9c, 0xdb, 0x15, 0x95, 0x3f, 0x80, 0xdb, 0x7a,
     0x9a, 0x7d, 0x41, 0x56, 0x25, 0x17, 0x18, 0x42, 0x4d, 0x8c, 0xac, 0xa5, 0x7b, 0xdb, 0x42, 0x5d,
     0x59, 0x35, 0x45, 0x5d, 0x8a, 0x02, 0xb5, 0x70, 0xc0, 0x72, 0x35, 0x46, 0xd0, 0x1d, 0x60, 0x01,
     0x4a, 0xcc, 0x1c, 0x46, 0xd3, 0xd6, 0x35, 0x52, 0xd6, 0xe1, 0xf8, 0x3b, 0x5d, 0xea, 0xdd, 0xb8,
     0xfe, 0x7d, 0x50, 0xcb, 0x35, 0x23, 0x67, 0x8b, 0xb6, 0xe4, 0x74, 0xd2, 0x60, 0xfc, 0xfd, 0x43,
     0xbf, 0x91, 0x08, 0x81, 0xc5, 0x4f, 0x5d, 0x16, 0x9a, 0xc4, 0x9a, 0xc6, 0xf6, 0xf3, 0xe1, 0xf6,
     0x5c, 0x07, 0xaa, 0x71, 0x6c, 0x13, 0xa4, 0xb1, 0xb3, 0x66, 0xbf, 0x90, 0x4c, 0x3d, 0xa2, 0xc4,
     0x0b, 0xb8, 0x3d, 0x7a, 0x8c, 0x19, 0xfa, 0xff, 0x6b, 0xb9, 0x1f, 0x02, 0xcc, 0xb6, 0xd3, 0x0c,
     0x7d, 0x19, 0x1f, 0x47, 0xf9, 0xc7, 0x40, 0x01, 0xfa, 0x46, 0xea, 0x0b, 0xd4, 0x02, 0xe0, 0x3d,
     0x30, 0x9a, 0x1a, 0x0f, 0xea, 0xa7, 0x66, 0x55, 0xf7, 0xcb, 0x28, 0xe2, 0xbb, 0x99, 0xe4, 0x83,
     0xc3, 0x43, 0x03, 0xee, 0xdc, 0x1f, 0x02, 0x23, 0xdd, 0xd1, 0x2d, 0x39, 0xa4, 0x65, 0x75, 0x03,
     0xef, 0x37, 0x9c, 0x06, 0xd6, 0xfa, 0xa1, 0x15, 0xf0, 0xdb, 0x17, 0x47, 0x26, 0x4f, 0x49, 0x03,
    },
};

static const uint8_t META_FIELDS[][2] = {{0x0C, 0x0D}, {0x0E, 0x10}, {0x14, 0x18}, {0x1C, 0x20}};

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }

static bool say(char *err, size_t errn, const char *text) {
    if (err && errn) snprintf(err, errn, "%s", text);
    return false;
}

void hosts_hex(uint64_t id, char out[17]) { snprintf(out, 17, "%016llx", (unsigned long long)id); }

// ---- NPDM

typedef struct {
    const uint8_t *aci, *acid;
    uint32_t aci_size, acid_size;
    // Where the ACID's own header starts, which also says how big its key is: the signature fills
    // acid[0 .. key) and the key it carries acid[key .. hdr), so hdr = 2 * key.
    //   0x200, a 256-byte key (RSA-2048): a Switch 1 (0x01) NPDM.
    //   0x300, a 384-byte key (RSA-3072): a Switch 2 (0x04) NPDM.
    uint32_t hdr, key;
} NpdmView;

static bool npdm_view(const uint8_t *d, size_t n, NpdmView *v) {
    if (!d || n < 0x80 || memcmp(d, "META", 4)) return false;
    uint32_t a = rd32(d + 0x70), as = rd32(d + 0x74), b = rd32(d + 0x78), bs = rd32(d + 0x7c);
    if ((uint64_t)a + as > n || (uint64_t)b + bs > n || as < 0x40) return false;
    const uint8_t *acid = d + b;
    uint32_t hdr;
    if (bs >= 0x240 && !memcmp(acid + 0x200, "ACID", 4)) hdr = 0x200;
    else if (bs >= 0x340 && !memcmp(acid + 0x300, "ACID", 4)) hdr = 0x300;
    else return false;
    v->aci = d + a;
    v->aci_size = as;
    v->acid = acid;
    v->acid_size = bs;
    v->hdr = hdr;
    v->key = hdr / 2;
    return !memcmp(v->aci, "ACI0", 4);
}

unsigned npdm_acid_key_bits(const uint8_t *npdm, size_t n) {
    NpdmView v;
    return npdm_view(npdm, n, &v) ? v.key * 8 : 0;
}

uint64_t npdm_program(const uint8_t *npdm, size_t n) {
    NpdmView v;
    return npdm_view(npdm, n, &v) ? rd64(v.aci + 0x10) : 0;
}

bool npdm_acid_signed(const uint8_t *npdm, size_t n) {
    NpdmView v;
    // Only the two retail RSA-2048 ACID keys are known here, so a Switch 2 NPDM's RSA-3072 ACID
    // signature cannot be checked at all; npdm_host_ok asks for its code data instead.
    if (!npdm_view(npdm, n, &v) || v.key != 0x100) return false;
    uint32_t gen = rd32(npdm + 4), signed_size = rd32(v.acid + v.hdr + 4);
    if (gen >= 2 || signed_size < 0x100 || signed_size > v.acid_size - 0x100) return false;
    return rsa2048_pss_sha256_verify(ACID_MODULI[gen], v.acid, v.acid + v.key, signed_size);
}

bool npdm_code_info_ok(const uint8_t *npdm, size_t n, const uint8_t *info, size_t in) {
    NpdmView v;
    if (!npdm_view(npdm, n, &v) || !info || in < 0x1a1 || info[0x1a0] != 1) return false;
    // The signature fills info[0 .. key): 0x100 bytes with 0x80 spare before the hash on Switch 1,
    // 0x180 bytes running right up to it on Switch 2 [inferred -- no 0x04 block captured yet].
    if (v.key == 0x100) return rsa2048_pss_sha256_verify_digest(v.acid + v.key, info, info + 0x180);
    return rsa3072_pss_sha256_verify_digest(v.acid + v.key, info, info + 0x180);
}

// Whether the ACID's signed program range (pmin/pmax) allows `id`. Loader checks this when a game
// starts, so a donor whose range does not hold the game cannot sign the launch even if it installs.
bool npdm_acid_covers(const uint8_t *npdm, size_t n, uint64_t id) {
    NpdmView v;
    if (!npdm_view(npdm, n, &v) || !id) return false;
    return id >= rd64(v.acid + v.hdr + 0x10) && id <= rd64(v.acid + v.hdr + 0x18);
}

bool npdm_host_ok(const uint8_t *npdm, size_t n, uint64_t id, const uint8_t *info, size_t in, char *why, size_t whyn) {
    NpdmView v;
    char text[160];
    if (!npdm_view(npdm, n, &v)) return say(why, whyn, "not an NPDM");
    if (rd64(v.aci + 0x10) != id) {
        snprintf(text, sizeof(text), "it names %016llx", (unsigned long long)rd64(v.aci + 0x10));
        return say(why, whyn, text);
    }
    if (v.key == 0x100) {
        if (!npdm_acid_signed(npdm, n)) return say(why, whyn, "its ACID signature does not check out");
    } else if (!info) {
        // Nintendo's RSA-3072 ACID key is not known here, so a Switch 2 host's own signature cannot
        // be checked. Its code data stands in: only the holder of the key the ACID carries could have
        // signed that, so the pair proves the NPDM and the code data belong together. The console's
        // own Loader still checks the ACID itself when the game starts.
        return say(why, whyn, "a Switch 2 host needs its code data as well");
    }
    if (id < rd64(v.acid + v.hdr + 0x10) || id > rd64(v.acid + v.hdr + 0x18))
        return say(why, whyn, "its ACID does not allow it");
    if (info && !npdm_code_info_ok(npdm, n, info, in)) return say(why, whyn, "its code data does not verify under it");
    return true;
}

bool npdm_for_game(const uint8_t *host, size_t hn, const uint8_t *game, size_t gn, bool game_aci, uint8_t **out) {
    if (hn < 0x80 || gn < 0x20 || memcmp(game, "META", 4)) return false;
    uint8_t *d = malloc(hn);
    if (!d) return false;
    memcpy(d, host, hn);
    bool s2 = (npdm_program(game, gn) >> 56) == 0x04;
    for (int i = 0; i < 4; i++)
        if (!s2 || game_aci || META_FIELDS[i][0] >= 0x14)
            memcpy(d + META_FIELDS[i][0], game + META_FIELDS[i][0], META_FIELDS[i][1] - META_FIELDS[i][0]);
    // a game with less system resource than the title it runs as is set up for closes at start (nx2-flow)
    for (int at = 0x14; s2 && !game_aci && at <= 0x1C; at += 8)
        if (rd32(host + at) > rd32(d + at)) memcpy(d + at, host + at, 4);
    // memory for graphics: the game's when the host has a limit of its own and the game's is larger, as nx2-flow's
    // npdm_made does (a host with none gets the console's own amount, which a number written here could lower)
    if (s2 && !game_aci && rd32(host + 0x10) && rd32(game + 0x10) > rd32(host + 0x10)) memcpy(d + 0x10, game + 0x10, 4);
    if (s2 && game_aci) memcpy(d + 0x10, game + 0x10, 4);
    *out = d;
    return true;
}

// ---- files

static bool write_file(const char *path, const void *data, size_t n) {
    bool dir = false;
    if (vfs_stat(VFS_SD, path, &dir, NULL) == 0) vfs_delete(VFS_SD, path);
    if (vfs_create(VFS_SD, path, (int64_t)n) != 0) return false;
    VfsFile *f = vfs_open(VFS_SD, path, true);
    if (!f) return false;
    bool ok = (!n || vfs_write(f, 0, data, n) == 0) && vfs_flush(f) == 0;
    vfs_close(f);
    void *back = NULL;
    size_t got = 0;
    ok = ok && read_blob(VFS_SD, path, n, &back, &got) && got == n && !memcmp(back, data, n);
    free(back);
    return ok;
}

static bool exists(const char *path) {
    bool dir = false;
    return vfs_stat(VFS_SD, path, &dir, NULL) == 0 && !dir;
}

// ---- the host list

static void host_set_run(Host *h, uint64_t run) {
    h->run = run;
    hosts_hex(run, h->run_hex);
    klfs_dir(run, h->dir, sizeof(h->dir));
}

static void host_init(Host *h, uint64_t id) {
    memset(h, 0, sizeof(*h));
    h->id = id;
    hosts_hex(id, h->hex);
    host_set_run(h, id);
}

const AppEntry *hosts_console_apps(int *n) {
    static AppEntry *apps;
    static int napps = -1;
    if (napps < 0) {
        apps = malloc(256 * sizeof(AppEntry));
        napps = apps ? apps_list(apps, 256) : 0;
        if (napps < 0) napps = 0;
    }
    *n = napps;
    return apps;
}

static bool parse_id(const char *s, uint64_t *id) {
    if (strlen(s) != 16) return false;
    for (int i = 0; i < 16; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') || (s[i] >= 'A' && s[i] <= 'F'))) return false;
    *id = strtoull(s, NULL, 16);
    return *id != 0;
}

// The same title's folder: all but the first byte (01, 04) and the last three digits (the program).
static bool same_folder(uint64_t a, uint64_t b) { return !((a ^ b) & 0x00fffffffffff000ull); }

// Switch 2 Editions found other than by a 04 record of their own in the console's list (one wasn't there for
// Pokémon Legends: Z-A, 2026-12-06): their 01 records' contents hold a 04 one, or host.ini kept their program
// (host_report). SeedSwap's own process running as the 04 program says so too (hosts_edition_seen).
static uint64_t g_seen[HOSTS_MAX * 2];
static int g_seen_count;

static void edition_seen(uint64_t record) {
    for (int i = 0; i < g_seen_count; i++)
        if (same_folder(g_seen[i], record)) return;
    if (g_seen_count < (int)(sizeof(g_seen) / sizeof(*g_seen))) g_seen[g_seen_count++] = record;
}

bool hosts_edition_seen(uint64_t id) {
    if (id >> 56 != 0x01) return false;
    uint64_t own = plat_own_program();
    if (own >> 56 == 0x04 && same_folder(own, id)) return true;   // nx2-flow's read_host: started over the Edition
    for (int i = 0; i < g_seen_count; i++)
        if (same_folder(g_seen[i], id)) return true;
    return false;
}

uint64_t hosts_edition_folder(uint64_t id, const AppEntry *apps, int n) {
    if (id >> 56 != 0x01 || (id & 0xfff)) return 0;
    uint64_t folder = (id & 0x00ffffffffffffffull) | 0x0400000000000000ull;
    for (int i = 0; i < n; i++)
        if (apps[i].id >> 56 == 0x04 && same_folder(apps[i].id, id)) return folder;
    return hosts_edition_seen(id) ? folder : 0;
}

// The 04 program kept in a record's host.ini (program=), 0 when there is none of its folder.
static uint64_t kept_program(uint64_t record) {
    char p[96], v[24] = "", hex[17];
    uint64_t kept = 0;
    hosts_hex(record, hex);
    snprintf(p, sizeof(p), "%s/%s/host.ini", HOSTS_DIR, hex);
    char *ini = read_text(VFS_SD, p, 4096);
    if (!ini || !ini_get(ini, "program", v, sizeof(v)) || !parse_id(v, &kept) || kept >> 56 != 0x04 ||
        !same_folder(kept, record))
        kept = 0;
    free(ini);
    return kept;
}

static const char *content_kind(uint8_t type) {
    switch (type) {
    case 0x80: return "game";
    case 0x81: return "update";
    case 0x82: return "add-on";
    case 0x83: return "delta";
    case 0x84: return "data patch";
    default: return "other";
    }
}

// What the console says of a Switch 1 host's title, once a run each, for the log (which kind of host it is
// depends on it): the records of its folder in the console's list, its record's contents and the program SeedSwap
// runs as. A 04 one among them, or a program kept in host.ini, makes it a Switch 2 Edition (edition_seen).
static void host_report(const Host *h, const AppEntry *apps, int napps) {
    static uint64_t said[HOSTS_MAX * 2];
    static int said_count;
    if (h->id >> 56 != 0x01 || h->id == SEEDSOW_TITLE) return;
    for (int i = 0; i < said_count; i++)
        if (said[i] == h->id) return;
    if (said_count < (int)(sizeof(said) / sizeof(*said))) said[said_count++] = h->id;
    char recs[160] = "", parts[300] = "";
    for (int i = 0; i < napps; i++)
        if (same_folder(apps[i].id, h->id) && strlen(recs) + 40 < sizeof(recs))
            snprintf(recs + strlen(recs), sizeof(recs) - strlen(recs), " %016llx (platform %d)",
                     (unsigned long long)apps[i].id, apps[i].platform);
    TitleContent c[64];
    int nc = plat_title_contents(h->id, c, 64), shown = 0;
    bool s2 = false;
    for (int i = 0; i < nc; i++) {
        bool ours = c[i].id >> 56 == 0x04 && same_folder(c[i].id, h->id);
        s2 |= ours;
        // all but add-ons, and the first add-ons (an Edition's upgrade pack is one)
        if (!ours && c[i].type == 0x82 && shown >= 4) continue;
        if (strlen(parts) + 48 >= sizeof(parts)) continue;
        shown += c[i].type == 0x82;
        snprintf(parts + strlen(parts), sizeof(parts) - strlen(parts), " %s %016llx v%u", content_kind(c[i].type),
                 (unsigned long long)c[i].id, (unsigned)c[i].version);
    }
    uint64_t kept = kept_program(h->id), own = plat_own_program();
    if (s2 || kept) edition_seen(h->id);
    char more[32] = "";
    if (nc > 0 && shown < nc && nc > 8) snprintf(more, sizeof(more), " (of %d)", nc);
    app_log("host %s: the console lists%s; contents:%s%s%s; SeedSwap runs as %016llx%s%s", h->hex,
            recs[0] ? recs : " no record of its folder", nc < 0 ? " not readable" : nc ? parts : " none", more,
            s2 ? " (a Switch 2 one among them)" : "", (unsigned long long)own,
            own >> 56 == 0x04 && same_folder(own, h->id) ? " (its Switch 2 program)" : "",
            kept ? "; host.ini keeps its Switch 2 program" : "");
}

bool hosts_ini_set(uint64_t id, const char *key, const char *value) {
    char p[96], hex[17];
    hosts_hex(id, hex);
    snprintf(p, sizeof(p), "%s/%s", HOSTS_DIR, hex);
    mkdirs(VFS_SD, p);
    snprintf(p, sizeof(p), "%s/%s/host.ini", HOSTS_DIR, hex);
    char *ini = read_text(VFS_SD, p, 4096);
    ini_text_set(&ini, key, value);
    bool ok = ini && write_text(VFS_SD, p, ini);
    free(ini);
    return ok;
}

uint64_t hosts_edition_program(uint64_t record) {
    char hex[17];
    uint64_t kept = kept_program(record), own = plat_own_program();
    hosts_hex(record, hex);
    if (own >> 56 != 0x04 || !same_folder(own, record)) return kept;
    if (own != kept) {
        char ownhex[17];
        hosts_hex(own, ownhex);
        bool ok = hosts_ini_set(record, "program", ownhex);
        app_log("host %s: SeedSwap runs over its Switch 2 Edition, program %s%s", hex, ownhex,
                ok ? "" : " (it couldn't be kept in host.ini)");
    }
    return own;
}

// A game SeedSwap put into a kaiHEN folder: its two files, with romfs.replace or the NPDM mark beside them.
static bool seedswap_game_in(const char *dir) {
    char p[128];
    bool marked, files, d = false;
    snprintf(p, sizeof(p), "%s/romfs.replace", dir);
    marked = exists(p);
    snprintf(p, sizeof(p), "%s/" KLFS_NPDM_MARK, dir);
    marked |= exists(p);
    snprintf(p, sizeof(p), "%s/exefs.nsp", dir);
    files = exists(p);
    snprintf(p, sizeof(p), "%s/romfs.bin", dir);
    files &= vfs_stat(VFS_SD, p, &d, NULL) == 0;
    return marked && files;
}

// A listed host's folder: the one kaiHEN reads for it, or the one its record names.
static bool folder_hosted(const HostSet *s, uint64_t folder) {
    for (int i = 0; i < s->count; i++)
        if (!((s->list[i].id ^ folder) & ~0xfffull) || !((s->list[i].run ^ folder) & ~0xfffull)) return true;
    return false;
}

// A Switch 2 Edition's record runs as its 04 program (hosts.h). A game an older SeedSwap put into its 01 folder,
// which kaiHEN never reads for it (issue 23), keeps that folder as the host's until it is switched out: the game
// files are found where they are, and switching it back to itself puts them home.
static void host_edition(const HostSet *s, Host *h, const AppEntry *apps, int napps) {
    static uint64_t said[HOSTS_MAX];   // once a run for each host: the library is loaded often
    static int said_count;
    uint64_t folder = hosts_edition_folder(h->id, apps, napps);
    if (!folder) return;
    // its 04 record listed as a host of its own (SeedSwap before 1.5.0 offered it): that host has the folder
    for (int i = 0; i < s->count; i++)
        if (s->list[i].id >> 56 == 0x04 && same_folder(s->list[i].id, folder)) return;
    uint64_t run = hosts_edition_program(h->id);
    char own[64], p[96];
    snprintf(own, sizeof(own), "%s", h->dir);
    host_set_run(h, run ? run : folder);
    h->edition = true;
    h->run_unknown = !run;
    snprintf(p, sizeof(p), "%s/exefs.nsp", h->dir);
    h->stray = seedswap_game_in(own) && !exists(p);
    if (h->stray) snprintf(h->dir, sizeof(h->dir), "%s", own);
    bool before = false;
    for (int i = 0; i < said_count; i++) before |= said[i] == h->id;
    if (before) return;
    if (said_count < HOSTS_MAX) said[said_count++] = h->id;
    if (run)
        app_log("host %s: a Switch 2 Edition, it starts as %s%s", h->hex, h->run_hex,
                h->stray ? "; the game in its Switch 1 folder never runs and stays there until it is switched out" : "");
    else
        app_log("host %s: a Switch 2 Edition SeedSwap hasn't been started over yet, so its program isn't known; it takes "
                "no game until then%s", h->hex, h->stray ? "; the game in its Switch 1 folder never runs" : "");
}

int hosts_find(const HostSet *s, uint64_t id) {
    for (int i = 0; i < s->count; i++)
        if (s->list[i].id == id) return i;
    return -1;
}

static bool seedsow_npdm(uint8_t **out, size_t *n);
static int g_patches = -1;   // kaiHEN's own signature patches, asked when the hosts are loaded

// host.ini's name, else Seedsow's own, else the console's (then kept in host.ini), else the ID. An ID kept as the
// name (1.3.0 did that for a host added while the console gave no name) counts as no name.
static void host_name(Host *h, const AppEntry *apps, int napps) {
    char p[96];
    snprintf(p, sizeof(p), "%s/%s/host.ini", HOSTS_DIR, h->hex);
    char *ini = read_text(VFS_SD, p, 4096);
    if (ini) ini_get(ini, "name", h->name, sizeof(h->name));
    free(ini);
    if (!strcasecmp(h->name, h->hex)) h->name[0] = 0;
    if (h->name[0]) return;
    if (h->id == SEEDSOW_TITLE) { snprintf(h->name, sizeof(h->name), "Seedsow Lullaby"); return; }
    for (int i = 0; i < napps; i++)
        if (apps[i].id == h->id && apps[i].name[0]) {
            snprintf(h->name, sizeof(h->name), "%s", apps[i].name);
            hosts_ini_set(h->id, "name", h->name);
            return;
        }
    snprintf(h->name, sizeof(h->name), "%s", h->hex);
}

void hosts_load(HostSet *s) {
    memset(s, 0, sizeof(*s));
    int level = plat_layeredfs();
    s->klfs_on = level >= 1;
    s->klfs_s1 = level >= 2;
    klfs_set_level(level);
    // only kaiHEN's own patches (the HEN of ouncebrew/kaihen#34) write a host's signature data file
    g_patches = level >= 3 && plat_signature_source() == SIGSRC_HEN ? plat_signature_patches() : -1;
    // the hosts an older SeedSwap set up in its loader's install image stay hosts
    char *ini = read_text(VFS_SD, LEGACY_HOSTS_INI, 16384);
    for (const char *p = ini; p && *p;) {
        const char *eol = strchr(p, '\n');
        char line[64];
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len < sizeof(line)) {
            memcpy(line, p, len);
            line[len] = 0;
            if (len && line[len - 1] == '\r') line[len - 1] = 0;
            uint64_t id;
            if (!strncmp(line, "host=", 5) && parse_id(line + 5, &id) && klfs_covers(id) && s->count < HOSTS_MAX &&
                hosts_find(s, id) < 0)
                host_init(&s->list[s->count++], id);
        }
        p = eol ? eol + 1 : NULL;
    }
    free(ini);
    uint64_t own[HOSTS_MAX];
    int nown = klfs_hosts_read(own, HOSTS_MAX);
    for (int i = 0; i < nown && s->count < HOSTS_MAX; i++)
        if (hosts_find(s, own[i]) < 0) host_init(&s->list[s->count++], own[i]);
    int napps = 0;
    const AppEntry *apps = hosts_console_apps(&napps);
    for (int i = 0; i < s->count; i++) host_report(&s->list[i], apps, napps);
    for (int i = 0; i < s->count; i++) host_edition(s, &s->list[i], apps, napps);
    // A kaiHEN folder holding a game SeedSwap put there (its two files and romfs.replace or the NPDM mark) is a
    // host's even when no list names it any more, as on a card set up again without the old loader's hosts.ini.
    // A Switch 2 Edition's 04 folder is its 01 record's.
    VfsEntry *ents = NULL;
    int ne = 0;
    if (vfs_list(VFS_SD, KLFS_CONTENTS, &ents, &ne) != 0) ne = 0;
    for (int i = 0; i < ne && s->count < HOSTS_MAX; i++) {
        uint64_t id;
        char dir[64];
        if (!ents[i].is_dir || !parse_id(ents[i].name, &id) || !klfs_covers(id) || folder_hosted(s, id)) continue;
        klfs_dir(id, dir, sizeof(dir));
        if (strcasecmp(dir + sizeof(KLFS_CONTENTS), ents[i].name)) continue;   // the folder of that very ID
        uint64_t record = (id & 0x00ffffffffffffffull) | 0x0100000000000000ull;
        if (id >> 56 != 0x04 || hosts_edition_folder(record, apps, napps) != id) record = id;
        if (!seedswap_game_in(dir) || !klfs_hosts_add(record)) continue;
        Host *h = &s->list[s->count++];
        host_init(h, record);
        host_edition(s, h, apps, napps);
        app_log("host %s: SeedSwap's game files are in %s, but no host list named it; it is a host again", h->hex, dir);
    }
    free(ents);
    s->ini = s->count > 0;
    if (!s->count) host_init(&s->list[s->count++], SEEDSOW_TITLE);
    char p[96];
    for (int i = 0; i < s->count; i++) {
        Host *h = &s->list[i];
        host_name(h, apps, napps);
        h->klfs = klfs_serves(h->run);
        char q[96];
        snprintf(p, sizeof(p), "%s/%s/main.npdm", HOSTS_DIR, h->run_hex);
        snprintf(q, sizeof(q), "%s/%s/codeinfo.bin", HOSTS_DIR, h->run_hex);
        h->npdm = !h->run_unknown &&
                  ((exists(p) && exists(q)) || (h->id == SEEDSOW_TITLE && (exists(p) || seedsow_npdm(NULL, NULL))));
    }
}

// ---- a host's NPDM

static bool npdm_in_image(const char *path, uint8_t **out, size_t *n) {
    uint8_t *d = NULL;
    size_t dn = 0;
    if (!exefs_read_npdm(path, &d, &dn)) return false;
    if (host_npdm_valid(d, dn)) {
        *out = d;
        *n = dn;
        return true;
    }
    free(d);
    return false;
}

bool hosts_npdm(const Host *h, uint8_t **out, size_t *n, char *err, size_t errn) {
    char p[128], why[120], text[320];
    void *npdm = NULL, *info = NULL;
    size_t nn = 0, in = 0;
    if (h->run_unknown) {   // its program isn't known: nothing is read for a guessed ID
        snprintf(text, sizeof(text), "%s's permissions aren't known.", h->name);
        return say(err, errn, text);
    }
    snprintf(p, sizeof(p), "%s/%s/main.npdm", HOSTS_DIR, h->run_hex);
    if (read_blob(VFS_SD, p, 0x10000, &npdm, &nn)) {
        snprintf(p, sizeof(p), "%s/%s/codeinfo.bin", HOSTS_DIR, h->run_hex);
        bool have_info = read_blob(VFS_SD, p, 0x1000, &info, &in);
        bool ok = npdm_host_ok(npdm, nn, h->run, have_info ? info : NULL, in, why, sizeof(why)) &&
                  (have_info || (h->id == SEEDSOW_TITLE && host_npdm_valid(npdm, nn)));
        free(info);
        if (ok) {
            *out = npdm;
            *n = nn;
            return true;
        }
        free(npdm);
        static uint64_t said;   // once in a row for a host: the library is loaded often
        if (said != h->id) app_log("host %s: the NPDM in %s is not used: %s", h->hex, HOSTS_DIR, have_info ? why : "no code data with it");
        said = h->id;
    }
    if (h->id == SEEDSOW_TITLE && seedsow_npdm(out, n)) return true;
    snprintf(text, sizeof(text), "%s's permissions aren't known.", h->name);
    return say(err, errn, text);
}

// Seedsow's NPDM from before hosts had folders: the file older versions kept, else any game image
// built for it (then kept in that file). out NULL: only whether there is one.
static bool seedsow_npdm(uint8_t **out, size_t *n) {
    void *legacy = NULL;
    uint8_t *npdm = NULL;
    size_t nn = 0;
    if (read_blob(VFS_SD, LEGACY_HOST_NPDM, 0x10000, &legacy, &nn) && host_npdm_valid(legacy, nn)) {
        npdm = legacy;
    } else {
        free(legacy);
        bool found = npdm_in_image("/ns2jb-modloader/contents/0100ee5021c9e000/exefs.nsp", &npdm, &nn);
        VfsEntry *e = NULL;
        int count = 0;
        static const char *NAMES[] = {"exefs.nsp", "exefs-nocompat.nsp", "exefs-nodlc.nsp"};
        char p[320];
        if (!found && vfs_list(VFS_SD, GAMES_DIR, &e, &count) == 0) {
            for (int i = 0; !found && i < count; i++)
                for (int k = 0; !found && e[i].is_dir && k < 3; k++) {
                    snprintf(p, sizeof(p), "%s/%s/%s", GAMES_DIR, e[i].name, NAMES[k]);
                    found = npdm_in_image(p, &npdm, &nn);
                }
            free(e);
        }
        if (!found) return false;
        mkdirs(VFS_SD, SYSTEM_DIR);
        write_file(LEGACY_HOST_NPDM, npdm, nn);
    }
    if (out) {
        *out = npdm;
        *n = nn;
    } else {
        free(npdm);
    }
    return true;
}

static bool store_host(Host *host, const uint8_t *npdm, size_t nn, const uint8_t *info, size_t in, const char *from) {
    char dir[96], p[128], ini[200];
    snprintf(dir, sizeof(dir), "%s/%s", HOSTS_DIR, host->run_hex);
    mkdirs(VFS_SD, dir);
    snprintf(p, sizeof(p), "%s/codeinfo.bin", dir);
    bool ok = write_file(p, info, in);
    snprintf(p, sizeof(p), "%s/main.npdm", dir);
    ok = ok && write_file(p, npdm, nn);
    if (!ok) {
        app_log("host %s: storing its NPDM failed: %s", host->hex, vfs_last_error());
        return false;
    }
    snprintf(p, sizeof(p), "%s/host.ini", dir);
    snprintf(ini, sizeof(ini), "name=%s\nnpdm_from=%s\n", host->name, from);
    write_text(VFS_SD, p, ini);
    host->npdm = true;
    app_log("host %s (%s): NPDM from %s stored (%zu bytes)", host->hex, host->name, from, nn);
    return true;
}

// ---- learning a host's NPDM and code data
// The console gives them the way Loader gets them (plat_read_program_policy), asked once a run for each host
// whose NPDM isn't kept yet; and kaiHEN writes them into the host's signature data file when the host starts
// with signature patches on. Whatever checks out and differs from what is kept is stored.

static bool kept_same(const Host *h, const uint8_t *npdm, size_t nn, const uint8_t *info) {
    char p[128];
    void *a = NULL, *b = NULL;
    size_t an = 0, bn = 0;
    snprintf(p, sizeof(p), "%s/%s/main.npdm", HOSTS_DIR, h->run_hex);
    bool same = read_blob(VFS_SD, p, 0x10000, &a, &an) && an == nn && !memcmp(a, npdm, nn);
    snprintf(p, sizeof(p), "%s/%s/codeinfo.bin", HOSTS_DIR, h->run_hex);
    same = same && read_blob(VFS_SD, p, 0x1000, &b, &bn) && bn == 0x1a4 && !memcmp(b, info, 0x1a4);
    free(a);
    free(b);
    return same;
}

static bool learn(Host *h, const uint8_t *npdm, size_t nn, const uint8_t *info, const char *from) {
    static uint64_t refused[HOSTS_MAX];   // said once a run for each host
    static int refused_count;
    char why[120] = "";
    if (kept_same(h, npdm, nn, info)) return false;
    if (!npdm_host_ok(npdm, nn, h->run, info, 0x1a4, why, sizeof(why))) {
        bool said = false;
        for (int i = 0; i < refused_count; i++) said |= refused[i] == h->id;
        if (!said) {
            if (refused_count < HOSTS_MAX) refused[refused_count++] = h->id;
            app_log("host %s: the data from %s is not used: %s", h->hex, from, why);
        }
        return false;
    }
    return store_host(h, npdm, nn, info, 0x1a4, from);
}

bool hosts_request(const Host *h) {
    char p[128], dir[64];
    if (h->run_unknown) return false;   // kaiHEN names the file by the exact program
    klfs_signature_data_path(h->run, p, sizeof(p));
    if (h->npdm || exists(p)) return true;
    if (!h->klfs || g_patches != 1) return false;
    klfs_dir(h->run, dir, sizeof(dir));
    mkdirs(VFS_SD, dir);
    uint8_t *zero = calloc(1, KLFS_SIGNATURE_DATA_BYTES);
    bool ok = zero && write_file(p, zero, KLFS_SIGNATURE_DATA_BYTES);
    free(zero);
    if (ok) app_log("host %s: waiting for its data in %s", h->hex, p);
    else app_log("host %s: can't make %s: %s", h->hex, p, vfs_last_error());
    return ok;
}

int hosts_import(HostSet *s) {
    static uint64_t asked[HOSTS_MAX];
    static int asked_count;
    int stored = 0;
    for (int i = 0; i < s->count; i++) {
        Host *h = &s->list[i];
        if (!klfs_covers(h->run) || h->run_unknown) continue;
        bool before = false;
        for (int k = 0; k < asked_count; k++) before |= asked[k] == h->id;
        if (!before && !h->npdm) {
            if (asked_count < HOSTS_MAX) asked[asked_count++] = h->id;
            uint8_t *npdm = NULL, info[0x1a4];
            size_t nn = 0;
            if (plat_read_program_policy(h->run, &npdm, &nn, info) == 0) stored += learn(h, npdm, nn, info, "the console");
            free(npdm);
        }
        char p[128];
        void *d = NULL;
        size_t n = 0;
        klfs_signature_data_path(h->run, p, sizeof(p));
        if (!read_blob(VFS_SD, p, KLFS_SIGNATURE_DATA_BYTES, &d, &n)) continue;
        const uint8_t *b = d;
        uint32_t nn = n >= 0x1a8 ? rd32(b + 0x1a4) : 0;
        if (nn && nn <= n - 0x1a8) stored += learn(h, b + 0x1a8, nn, b, p);
        free(d);
    }
    return stored;
}

// ---- ExeFS images

typedef struct {
    Pfs0Entry e[32];
    int count;
    uint64_t end;           // end of the last file's data
    int64_t size;
} Pfs;

static bool pfs_open(VfsFile *f, Pfs *x) {
    memset(x, 0, sizeof(*x));
    x->size = vfs_size(f);
    uint8_t *head = malloc(0x10000);
    size_t got = 0, needed = 0;
    bool ok = head && x->size > 16 && vfs_read(f, 0, head, 0x10000, &got) == 0 && got >= 16;
    x->count = ok ? pfs0_parse(head, got, (uint64_t)x->size, x->e, 32, &needed) : -1;
    free(head);
    if (x->count <= 0) return false;
    for (int i = 0; i < x->count; i++)
        if (x->e[i].offset + x->e[i].size > x->end) x->end = x->e[i].offset + x->e[i].size;
    return true;
}

static int pfs_find(const Pfs *x, const char *name) {
    for (int i = 0; i < x->count; i++)
        if (!strcmp(x->e[i].name, name)) return i;
    return -1;
}

static uint8_t *pfs_read(VfsFile *f, const Pfs0Entry *e, size_t max) {
    if (e->size > max) return NULL;
    uint8_t *d = malloc(e->size ? (size_t)e->size : 1);
    size_t got = 0;
    if (d && vfs_read(f, (int64_t)e->offset, d, (size_t)e->size, &got) == 0 && got == e->size) return d;
    free(d);
    return NULL;
}

bool exefs_read_npdm(const char *path, uint8_t **npdm, size_t *n) {
    VfsFile *f = vfs_open(VFS_SD, path, false);
    if (!f) return false;
    Pfs x;
    int i = pfs_open(f, &x) ? pfs_find(&x, "main.npdm") : -1;
    uint8_t *d = i >= 0 ? pfs_read(f, &x.e[i], 0x10000) : NULL;
    vfs_close(f);
    if (!d) return false;
    *npdm = d;
    *n = (size_t)x.e[i].size;
    return true;
}

// ---- Nintendo's patches under the host's ID

bool hosts_patch_check(const char *exefs_path, const char *game_dir, uint64_t host, int *changes, ProgressFn cb,
                       char *err, size_t errn) {
    *changes = 0;
    if (host == SEEDSOW_TITLE) return true;   // Seedsow has none
    VfsFile *f = vfs_open(VFS_SD, exefs_path, false);
    if (!f) return say(err, errn, "The game's code image can't be opened.");
    Pfs x;
    int mi = pfs_open(f, &x) ? pfs_find(&x, "main") : -1;
    uint8_t *main_file = mi >= 0 ? pfs_read(f, &x.e[mi], 256u << 20) : NULL;
    vfs_close(f);
    if (!main_file) return say(err, errn, "The game's code image has no readable main.");
    size_t main_size = (size_t)x.e[mi].size;
    uint8_t digest[32];
    fsha256(main_file, main_size, digest);
    char key[17], want[64], hex[17], path[200], got[64];
    for (int i = 0; i < 8; i++) snprintf(key + 2 * i, 3, "%02x", digest[i]);
    hosts_hex(host, hex);
    snprintf(path, sizeof(path), "%s/hostcheck.ini", game_dir);
    char *ini = read_text(VFS_SD, path, 16384);
    if (ini && ini_get(ini, hex, got, sizeof(got)) && !strncmp(got, key, 16) && got[16] == ' ') {
        *changes = atoi(got + 17);
        free(ini);
        free(main_file);
        return true;
    }
    void *patcher = NULL;
    size_t patcher_size = 0;
    char why[200] = "";
    if (!compat_ensure_patcher(false, why, sizeof(why)) ||
        !read_blob(VFS_SD, COMPAT_PATCHER, 64u << 20, &patcher, &patcher_size)) {
        free(ini);
        free(main_file);
        snprintf(err, errn, "SeedSwap can't tell whether this host's own patches would hit the game: it couldn't get "
                 "Nintendo's patcher from the console's system. %s", why);
        return false;
    }
    CompatReport report;
    uint8_t *out = NULL;
    size_t out_size = 0;
    compat_watch_begin(cb, 0.05f, 0.95f);
    int status = compat_patch_main(patcher, patcher_size, main_file, main_size, host, 0, &out, &out_size, &report);
    compat_watch_end();
    free(out);
    free(patcher);
    free(main_file);
    if (status != CMPT_OK) {
        char text[300];
        snprintf(text, sizeof(text), "The host's patches couldn't be checked: %s", compat_status_text(status));
        free(ini);
        return say(err, errn, text);
    }
    *changes = (int)report.change_count;
    // remember it: replace this host's line
    size_t cap = (ini ? strlen(ini) : 0) + 64;
    char *next = malloc(cap);
    if (next) {
        next[0] = 0;
        for (const char *p = ini; p && *p;) {
            const char *eol = strchr(p, '\n');
            size_t len = eol ? (size_t)(eol - p + 1) : strlen(p);
            if (strncmp(p, hex, 16) || p[16] != '=') strncat(next, p, len);
            p = eol ? eol + 1 : NULL;
        }
        snprintf(want, sizeof(want), "%s=%s %d\n", hex, key, *changes);
        strncat(next, want, cap - strlen(next) - 1);
        write_text(VFS_SD, path, next);
        free(next);
    }
    free(ini);
    app_log("host %s: its patches would change %d instruction%s of %s (routine %#x)", hex, *changes,
            *changes == 1 ? "" : "s", exefs_path, report.routine);
    return true;
}
