/* checks.inc (included by ps5fg.c) - the safety checks a build for other consoles needs (HANDOFF item 57).
 *  one_verify_game: called by m2inj (M2INJ_VERIFY) the moment the game is linked, BEFORE it writes anything: the
 *    game's code must hash to the build these addresses were made for (fingerprint.h from
 *    native/tools/eboot_fingerprint.py) and the code cave must still be empty. Read-only (mdbg). It reports which
 *    of the regions differs, so a mismatch says where. ONE_DIAG (build.sh DIAG=1, item 58) downgrades a fingerprint
 *    mismatch to a WARNING and also prints the differing bytes - to learn what a tester's build differs in. It does
 *    NOT loosen the per-write guards (m2inj's stub/GOT checks, m3b3c's SetFlip check, the world-wait apply-original
 *    and cave-empty checks, mvview's apply-original check); those stay hard, so nothing is written to a wrong site.
 *    The code cave must still be empty even under ONE_DIAG (a non-empty cave = a module already resident).
 *  tester_dll_ok (ONE_TESTER builds, which carry no Lossless.dll): the player's own Lossless.dll must be in
 *    /data/ps5-lsfg and be the version this was built and tested with. */
#include "fingerprint.h"
#include <sys/stat.h>
#if ONE_DIAG
#include "fingerprint_bytes.h" /* raw game bytes, git-ignored (eboot_fingerprint.py); diagnostic build only */
#endif

static int one_native_changes(int pid, uintptr_t base);
int one_verify_game(int pid, uintptr_t base, int native);
int one_verify_game(int pid, uintptr_t base, int native) {
    static uint8_t buf[0x1000];
    const size_t NREG = sizeof(FP_REGIONS) / sizeof(FP_REGIONS[0]);
    uint64_t h = 0xcbf29ce484222325ull;
    int mismatch = 0;
#if ONE_DIAG
    uint32_t cum = 0; /* offset into FP_BYTES */
#endif
    for (size_t r = 0; r < NREG; r++) {
        const uint32_t n = FP_REGIONS[r].len; /* every region fits in one buf (<= 0xe00) */
        if (n > sizeof(buf) || rd((pid_t)pid, base + FP_REGIONS[r].va, buf, n) != 0) {
            out("game check: could not read the game's code at %#x\n", FP_REGIONS[r].va);
            return 0;
        }
        uint64_t rh = 0xcbf29ce484222325ull;
        for (uint32_t i = 0; i < n; i++) {
            rh = (rh ^ buf[i]) * 0x100000001b3ull;
            h = (h ^ buf[i]) * 0x100000001b3ull;
        }
        if (rh != FP_REGION_FNV[r]) {
            mismatch++;
            out("game check: region %u at %#x (+%#x) differs\n", (unsigned)r, FP_REGIONS[r].va, n);
#if ONE_DIAG
            uint32_t d = 0;
            while (d < n && buf[d] == FP_BYTES[cum + d])
                d++;
            char exp[49], act[49];
            for (int k = 0; k < 16 && d + (uint32_t)k < n; k++) {
                snprintf(exp + k * 3, 4, "%02x ", FP_BYTES[cum + d + k]);
                snprintf(act + k * 3, 4, "%02x ", buf[d + k]);
            }
            out("  first differs at +%#x: expected %s| got %s\n", d, exp, act);
#endif
        }
#if ONE_DIAG
        cum += n;
#endif
    }
    int cave_ok = 1, first = -1;
    for (uint32_t off = 0; off < FP_CAVE_LEN && cave_ok; off += (uint32_t)sizeof(buf)) {
        if (rd((pid_t)pid, base + FP_CAVE_VA + off, buf, sizeof(buf)) != 0) {
            cave_ok = 0;
            break;
        }
        if (first < 0)
            first = buf[0];
        for (size_t i = 0; i < sizeof(buf) && cave_ok; i++)
            cave_ok = buf[i] == (uint8_t)first;
    }
    const int fp_ok = h == FP_HASH && mismatch == 0;
    out("game check: code fingerprint %016lx (expected %016lx), %d region(s) differ, code cave %s\n",
        (unsigned long)h, (unsigned long)FP_HASH, mismatch, cave_ok ? "empty" : "NOT EMPTY");
    /* The fingerprint is a REPORT now, not a gate (2026-11-30): a backport patches bytes in place, so every address we
     * write stays valid while the fingerprints differ. What must hold is (a) the code cave is empty (no module already
     * resident) and (b) every individual write site still has its expected original bytes - m2inj's stub/GOT checks,
     * m3b3c's SetFlip check, mvview's apply-original and the world-wait stub all refuse on their own. Anything at a
     * site we do not recognise is skipped, so a foreign build gets "nothing done", not a half-patched game. */
    if (!cave_ok) {
        out("game check: a module is already resident (code cave not empty) -> refusing\n");
        return 0;
    }
    /* the native 13.60 profile (m2inj picked it from the eboot's SDK version): PSSR off and the TileHeap shrink are
     * part of its memory recipe, so they are made here, each against its own original bytes, or nothing is done */
    if (native && !one_native_changes(pid, base))
        return 0;
#if !ONE_DIAG
    if (!fp_ok)
        out("game check: a different build or backport (the fingerprint differs). Continuing: every write is checked\n"
            "  against its own original bytes first; unrecognised sites are skipped.\n");
    else
        out("game check: the build this was made for\n");
    return 1;
#else
    if (!fp_ok)
        out("game check: DIAGNOSTIC BUILD - the code differs, continuing anyway (per-site guards still apply).\n");
    else
        out("game check: the build this was made for\n");
    return 1;
#endif
}

/* the native 13.60 profile's code changes (#26): the game's PSSR stub off and its cached answer cleared (main's
 * launch-time pssr-off patch has usually done the stub already), and the TileHeap shrunk at its 10 sites so the
 * reghook can stack our memory above the game's run. Every site must hold the game's own value (or ours already);
 * anything else stops here, since the native placement without the shrink black-screens the game. */
static int one_native_changes(int pid, uintptr_t base) {
    uint64_t pssr = 0, pssr_flag = 0;
    const int pssr_ok = rd((pid_t)pid, base + FP_PSSR_VA, &pssr, 8) == 0 &&
                        (pssr == FP_PSSR_ORIG_HEAD || pssr == FP_PSSR_OFF_HEAD);
    const int flag_ok = rd((pid_t)pid, base + FP_PSSR_FLAG_VA, &pssr_flag, 8) == 0 && (pssr_flag & 0xfe) == 0;
    enum { NTH = sizeof(FP_TILEHEAP_SITES) / sizeof(FP_TILEHEAP_SITES[0]) };
    const uint64_t th_small = (uint64_t)(TILEHEAP_ORIG - TILEHEAP_SHRINK);
    uint64_t th[NTH];
    /* every site the same size, the game's own or smaller (the "GPU memory -1 GiB" patch, or our own shrink) */
    int th_ok = 1;
    for (size_t i = 0; i < NTH; i++)
        th_ok = th_ok && rd((pid_t)pid, base + FP_TILEHEAP_SITES[i], &th[i], 8) == 0 && th[i] == th[0] &&
                th[i] <= (uint64_t)TILEHEAP_ORIG && th[i] >= th_small;
    out("game check (native 13.60): PSSR stub %s (answer %s), TileHeap %s%ld MiB\n",
        !pssr_ok ? "UNEXPECTED" : pssr == FP_PSSR_OFF_HEAD ? "off" : "the game's own",
        !flag_ok ? "UNEXPECTED" : pssr_flag & 1 ? "PSSR, cached" : "none cached", th_ok ? "" : "UNEXPECTED ",
        (long)(th[0] >> 20));
    if (!pssr_ok || !flag_ok || !th_ok) {
        out("game check: a site of the native recipe is not as expected -> nothing done\n");
        return 0;
    }
    /* main's PSSR ON (/data/ps5-fg-keep-pssr, patches.inc): PSSR stays live and #73's hooks read PSSR's apply, so the
     * stub and its cached answer are left alone; the TileHeap shrink below makes room for PSSR's ~1 GiB too (it goes
     * further than the "GPU memory -1 GiB" patch main switches on for it, which this check accepts as a start). */
    struct stat ks;
    const int kept = stat("/data/ps5-fg-keep-pssr", &ks) == 0 && pssr == FP_PSSR_ORIG_HEAD;
    uintptr_t at[2 + NTH];
    uint64_t val[2 + NTH], orig[2 + NTH];
    size_t n = 0;
    if (pssr == FP_PSSR_ORIG_HEAD && !kept) {
        at[n] = base + FP_PSSR_VA;
        orig[n] = pssr;
        val[n++] = FP_PSSR_OFF_HEAD;
    }
    if ((pssr_flag & 1) && !kept) {
        at[n] = base + FP_PSSR_FLAG_VA;
        orig[n] = pssr_flag;
        val[n++] = pssr_flag & ~UINT64_C(0xff);
    }
    for (size_t i = 0; i < NTH; i++)
        if (th[i] != th_small) {
            at[n] = base + FP_TILEHEAP_SITES[i];
            orig[n] = th[i];
            val[n++] = th_small;
        }
    if (n == 0)
        return 1;
    int done = set_ptrs((pid_t)pid, n, at, val, orig) == 0; /* all or none */
    for (size_t k = 0; k < n && done; k++) {
        uint64_t now = 0;
        done = rd((pid_t)pid, at[k], &now, 8) == 0 && now == val[k];
    }
    if (!done) {
        out("game check: could not make the code changes (PSSR off, TileHeap shrink): not touching the game further. "
            "Close it before it gets further.\n");
        return 0;
    }
    out("game check: %s, TileHeap %ld -> %ld MiB (%zu code changes)\n", kept ? "PSSR kept" : "PSSR off",
        (long)(th[0] >> 20), (long)(th_small >> 20), n);
    return 1;
}

#if ONE_TESTER
#define DLL_PATH "/data/ps5-lsfg/Lossless.dll"
#define DLL_SIZE 7521280ull
#define DLL_FNV 0xf472bfac9b8e3813ull /* Lossless Scaling 3.2.2.0's Lossless.dll */
static int tester_dll_ok(void) {
    const int fd = open(DLL_PATH, O_RDONLY);
    if (fd < 0) {
        out("No Lossless.dll in /data/ps5-lsfg. Copy your own (Lossless Scaling 3.2.2.0, from its Steam folder) there "
            "over FTP, then send this again. Nothing done.\n");
        return 0;
    }
    static uint8_t buf[1 << 16];
    uint64_t h = 0xcbf29ce484222325ull, size = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        size += (uint64_t)n;
        for (ssize_t i = 0; i < n; i++)
            h = (h ^ buf[i]) * 0x100000001b3ull;
    }
    close(fd);
    if (size != DLL_SIZE || h != DLL_FNV) {
        out("This Lossless.dll (%lu bytes, id %016lx) is not the version this build was tested with (Lossless Scaling "
            "3.2.2.0: %lu bytes, id %016lx). Nothing done.\n",
            (unsigned long)size, (unsigned long)h, (unsigned long)DLL_SIZE, (unsigned long)DLL_FNV);
        return 0;
    }
    out("Lossless.dll: Lossless Scaling 3.2.2.0, OK\n");
    return 1;
}
#endif
