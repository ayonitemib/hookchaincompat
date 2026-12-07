// Offline test of HookChainCompat's relinking: fake MinHook slots, hook table entries and mod data.
#define HCCOMPAT_TEST
#include "../src/HookChainCompat.cpp"
#include <algorithm>

static uint8_t g_detours[4096], g_funcs[2048];
static uint64_t g_fake_data[16];
static uint8_t *R, *H;
static int g_entries;

static uintptr_t slot(int k) { return (uintptr_t)R + 64 * k; }
static uintptr_t relay(int k) { return slot(k) + 14; }
static uintptr_t next_of(int k) { return (uintptr_t)q(R + 64 * k + 6); }
static uintptr_t d(int k) { return (uintptr_t)g_detours + 16 * k; }   // slot k's mod's detour
static uintptr_t fn(int n) { return (uintptr_t)g_funcs + 32 * n; }    // a hooked function
static void put_jmp(uint8_t *at, uint64_t to) { memcpy(at, JMP_RIP, 6); memcpy(at + 6, &to, 8); }
static void mk_slot(int k, uintptr_t next, uintptr_t detour) { put_jmp(R + 64 * k, next); put_jmp(R + 64 * k + 14, detour); }
static void top(int n, uintptr_t to) { put_jmp(g_funcs + 32 * n, to); }
// a hook table entry whose saved first bytes are the E9 that jumped to next, as MinHook keeps them
static void mk_entry(uintptr_t target, uintptr_t rel, uintptr_t tramp, uint8_t flags, uintptr_t next) {
    uint8_t *e = H + 0x40 * g_entries++;
    memcpy(e, &target, 8); memcpy(e + 8, &rel, 8); memcpy(e + 16, &tramp, 8);
    int32_t r = (int32_t)(next - (target + 5));
    e[24] = 0xE9; memcpy(e + 25, &r, 4);
    e[0x20] = flags;
}
static void hook(int k, int f, uintptr_t next, uintptr_t detour, uint8_t flags = 6) {
    mk_slot(k, next, detour);
    mk_entry(fn(f), relay(k), slot(k), flags, next);
}
static std::vector<Range> g_extra_ranges;  // extra ranges of other fake modules
static int g_data_calls;
static std::vector<Range> fake_data() {
    ++g_data_calls;
    std::vector<Range> r = {{(uintptr_t)g_fake_data, (uintptr_t)g_fake_data + sizeof g_fake_data, 0}};
    r.insert(r.end(), g_extra_ranges.begin(), g_extra_ranges.end());
    return r;
}
// every fake module is this exe, so "a module's data holds v" is one shared list, and one detour stands for a mod
// that repairs its own hooks
static std::vector<uint64_t> g_held;
static bool fake_holds(uintptr_t, uint64_t v) { return std::find(g_held.begin(), g_held.end(), v) != g_held.end(); }
static std::vector<uintptr_t> g_test_repairers;
static bool fake_repairs(uintptr_t detour) {
    return detour == d(30) || std::find(g_test_repairers.begin(), g_test_repairers.end(), detour) != g_test_repairers.end();
}
// a Steam-style hook on fn(f): 5 copied bytes, a jump back to fn(f)+5, then the relay to detour
static void mk_copy(int k, int f, uintptr_t detour) {
    uint8_t *s = R + 64 * k;
    memcpy(s, "\x48\x89\x5c\x24\x08", 5);
    s[5] = 0xE9;
    int32_t r = (int32_t)(fn(f) + 5 - (slot(k) + 10));
    memcpy(s + 6, &r, 4);
    put_jmp(s + 10, detour);
}
static uintptr_t relay_target(int k) { return (uintptr_t)q(R + 64 * k + 16); }
// a MinHook hook on a function nothing had hooked: its first n bytes copied, a jmp [rip] back to f+n, then the relay
static uintptr_t mk_mh_copy(int k, uintptr_t f, size_t n, uintptr_t detour) {
    uint8_t *s = R + 64 * k;
    memcpy(s, (const void *)f, n);
    put_jmp(s + n, f + n);
    put_jmp(s + n + 14, detour);
    return slot(k) + n + 14;
}
// its hook table entry: MinHook saves the function's own first bytes
static void mk_copy_entry(uintptr_t target, uintptr_t rel, uintptr_t tramp, const uint8_t *saved, uint8_t flags = 6) {
    uint8_t *e = H + 0x40 * g_entries++;
    memcpy(e, &target, 8); memcpy(e + 8, &rel, 8); memcpy(e + 16, &tramp, 8);
    memcpy(e + 24, saved, 8);
    e[0x20] = flags;
}
// a real function in this exe (made executable in main) and two detours that call their trampolines
alignas(64) static uint8_t g_code[64];
static int (*g_tramp_a)(int), (*g_tramp_b)(int);
static int g_runs_a, g_runs_b;
static int det_a(int x) { ++g_runs_a; return g_tramp_a(x) + 100; }
static int det_b(int x) { ++g_runs_b; return g_tramp_b(x) + 1000; }
// three hooks on one function (2026-11-17: Pywel, CatfishColorMenu, CaravanTrade on a DesertLinkModMenu function)
alignas(64) static uint8_t g_code3[64];
static int (*g_tramp_x)(int), (*g_tramp_y)(int), (*g_tramp_z)(int);
static int g_runs_x, g_runs_y, g_runs_z;
static int det_x(int x) { ++g_runs_x; return g_tramp_x(x) + 100; }
static int det_y(int x) { ++g_runs_y; return g_tramp_y(x) + 1000; }
static int det_z(int x) { ++g_runs_z; return g_tramp_z(x) + 10000; }
// a hook created but never switched on (2026-11-18: CatfishColorMenu's switch-on fails half of all launches)
alignas(64) static uint8_t g_code5[64];
static int (*g_tramp_on)(int), (*g_tramp_never)(int);
static int g_runs_on, g_runs_never;
static int det_on(int x) { ++g_runs_on; return g_tramp_on(x) + 100; }
static int det_never(int x) { ++g_runs_never; return g_tramp_never(x) + 1000; }
// 2026-11-21: the same, with the failed hook's mod having its other hook on, then switching this one on after all (6),
// or dropping it from its table (7)
alignas(64) static uint8_t g_code6[64], g_code7[64];
static int (*g_tramp_live6)(int), (*g_tramp_cat6)(int), (*g_tramp_live7)(int), (*g_tramp_cat7)(int);
static int g_runs_live6, g_runs_cat6, g_runs_live7, g_runs_cat7;
static int det_live6(int x) { ++g_runs_live6; return g_tramp_live6(x) + 100; }
static int det_cat6(int x) { ++g_runs_cat6; return g_tramp_cat6(x) + 1000; }
static int det_live7(int x) { ++g_runs_live7; return g_tramp_live7(x) + 100; }
static int det_cat7(int x) { ++g_runs_cat7; return g_tramp_cat7(x) + 1000; }
// 2026-11-24: a mod that re-stacked itself (cc8) has two slots with one detour; the function still jumps to the old one,
// but the detour calls the next mod's detour (ep8) by its address. A failed hook (cat8) goes below ep8, not cc8.
alignas(64) static uint8_t g_code8[64], g_code9[64];
static int (*g_tramp_ep8)(int), (*g_tramp_cat8)(int), (*g_tramp_cat9)(int), (*g_next_cc8)(int);
static int g_runs_cc8, g_runs_ep8, g_runs_cat8, g_runs_cc9, g_runs_cat9;
static int det_cc8(int x) { ++g_runs_cc8; return g_next_cc8(x) + 10000; }
static int det_ep8(int x) { ++g_runs_ep8; return g_tramp_ep8(x) + 100; }
static int det_cat8(int x) { ++g_runs_cat8; return g_tramp_cat8(x) + 1000; }
static int det_cc9(int x) { ++g_runs_cc9; return x + 7; }
// 2026-11-24: CatfishColorMenu's slot (trampoline) was taken over by RestAnywhere (relay -> det_ra10); Master Looter's hook is on
// top, its chain (ml -> ma -> ml's second pass -> ml's own trampoline) never reaches RestAnywhere or CatfishColorMenu.
enum : uintptr_t { ID_ML = 0x1000, ID_MA = 0x2000, ID_RA = 0x3000, ID_CAT = 0x4000 };
alignas(64) static uint8_t g_code10[64], g_code11[64];
static int (*g_t_ml)(int), (*g_next_ml)(int), (*g_next_ma)(int), (*g_next_ra)(int), (*g_cat_orig)(int);
static int g_in_ml, g_runs_cat10, g_runs_ra10;
__declspec(noinline) static int det_ml10(int x) {
    if (g_in_ml) return g_t_ml(x);
    g_in_ml = 1;
    int r = g_next_ml(x);
    g_in_ml = 0;
    return r + 100000;
}
__declspec(noinline) static int det_ma10(int x) { return g_next_ma(x) + 1000; }
__declspec(noinline) static int det_ra10(int x) { ++g_runs_ra10; return g_next_ra(x) + 10; }
__declspec(noinline) static int det_cat10(int x) { ++g_runs_cat10; return g_cat_orig(x) + 1; }
static uintptr_t fake_owner(uintptr_t a) {
    if (a == (uintptr_t)det_ml10) return ID_ML;
    if (a == (uintptr_t)det_ma10) return ID_MA;
    if (a == (uintptr_t)det_ra10) return ID_RA;
    if (a == (uintptr_t)det_cat10) return ID_CAT;
    return module_base(a);
}
static bool fake_in_module(uintptr_t v, uintptr_t mod) { return fake_owner(v) == mod; }
static int det_cat9(int x) { ++g_runs_cat9; return g_tramp_cat9(x) + 1000; }
// an entry in a hook table laid out as MinHook lays it out, 0x38 bytes per hook
static void mh_entry(uint8_t *table, int i, uintptr_t target, uintptr_t rel, uintptr_t tramp, const uint8_t *saved,
                     uint8_t flags) {
    uint8_t *e = table + 0x38 * i;
    memcpy(e, &target, 8); memcpy(e + 8, &rel, 8); memcpy(e + 16, &tramp, 8);
    memcpy(e + 24, saved, 8);
    e[0x20] = flags;
}
// slots within rel32 reach of the "hooked functions" in this exe, as MinHook places them near their target
static uint8_t *alloc_near(uintptr_t base, DWORD prot) {
    for (uintptr_t a = (base - 0x4000000) & ~(uintptr_t)0xFFFF; a > base - 0x40000000; a -= 0x10000)
        if (void *p = VirtualAlloc((void *)a, 0x10000, MEM_COMMIT | MEM_RESERVE, prot)) return (uint8_t *)p;
    return nullptr;
}

int main() {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    g_log = std::wstring(self).substr(0, std::wstring(self).find_last_of(L'\\') + 1) + L"test_hookchain.log";
    DeleteFileW(g_log.c_str());
    R = alloc_near((uintptr_t)GetModuleHandleW(nullptr), PAGE_EXECUTE_READWRITE);
    H = (uint8_t *)VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!R || !H) return printf("could not allocate test memory\n"), 2;
    g_data_ranges = fake_data;
    g_module_holds = fake_holds;
    g_repairs_itself = fake_repairs;
    auto T =[](int n) { return (uintptr_t)R + 0x8000 + 16 * n; };  // the hook both sides were built on

    // A, CreateSwapChainForHwnd on 2.04.08: Pywel (1) and HotkeyMap (2) built on Steam's jump and HotkeyMap's write
    // won. BulkSellDonate (3) went on top of HotkeyMap. Rest Anywhere's first hook (4) was cut out too; it re-stacked
    // by pointing BulkSellDonate's relay at its detour and keeping BulkSellDonate's detour in its data.
    hook(1, 0, T(0), d(1));
    hook(2, 0, T(0), d(2));
    hook(3, 0, relay(2), d(4));
    hook(4, 0, T(0), d(4));
    g_fake_data[0] = d(3);
    top(0, relay(3));
    // B, Present: Pywel (5) is on top; CaravanTrade (6) was built on the same bytes and cut out
    hook(5, 1, T(1), d(5));
    hook(6, 1, T(1), d(6));
    top(1, relay(5));
    // C: a later hook (9) stacked on 7 through its trampoline; 8 has no hook table entry
    hook(7, 2, T(2), d(7));
    mk_slot(8, T(2), d(8));
    mk_slot(9, relay(7), d(9));
    top(2, relay(9));
    // D: another mod's data calls 10's detour itself
    hook(10, 3, T(3), d(10));
    hook(11, 3, T(3), d(11));
    g_fake_data[3] = d(10);
    top(3, relay(11));
    // E: 12 was switched off by its own mod
    hook(12, 4, T(4), d(12), 4);
    hook(13, 4, T(4), d(13));
    top(4, relay(13));
    // F: cut out, but nothing else was built on the same bytes
    hook(14, 5, T(5), d(14));
    top(5, d(15));
    // G: the same bytes off a 64-byte boundary (Pywel's game-code hooks look like this) are not a MinHook slot
    put_jmp(R + 64 * 15 + 8, T(6)); put_jmp(R + 64 * 15 + 22, d(16));
    hook(16, 6, T(6), d(17));
    top(6, relay(16));
    // H: 17 looks cut out, but the only entry naming its addresses saved a different jump
    mk_slot(17, T(7), d(18));
    mk_entry(fn(7), relay(17), slot(17), 6, T(9));
    hook(18, 7, T(7), d(19));
    top(7, relay(18));
    // L: linking 20 below 21 would loop: the chain under their shared jump (22) leads back to 21
    hook(20, 8, relay(22), d(20));
    hook(21, 8, relay(22), d(21));
    mk_slot(22, relay(21), d(22));
    top(8, relay(21));
    // S: a mod that repairs its own hooks (23) is cut out next to a live hook (24): left to it
    hook(23, 9, T(10), d(30));
    hook(24, 9, T(10), d(31));
    top(9, relay(24));

    int fails = 0;
    auto chk = [&](bool ok, const char *w) { printf("  [%s] %s\n", ok ? "ok" : "FAIL", w); fails += !ok; };
    int l1 = check_once();
    chk(l1 == 0 && next_of(2) == T(0) && next_of(5) == T(1), "first sighting changes nothing (needs two checks)");
    int l2 = check_once();
    chk(l2 == 1, "second check links one hook");
    chk(next_of(2) == relay(1), "A: HotkeyMap's hook now leads to Pywel's");
    chk(next_of(4) == relay(1), "A: Rest Anywhere's unused first hook leads to Pywel's too");
    chk(next_of(1) == T(0) && next_of(3) == relay(2), "A: Pywel's trampoline and BulkSellDonate's are untouched");
    chk(q(g_funcs + 6) == relay(3), "A: the hooked function's jump is untouched");
    chk(next_of(5) == T(1), "B waits for the next check (one link per check)");
    int l3 = check_once();
    chk(l3 == 1 && next_of(5) == relay(6) && next_of(6) == T(1), "B: CaravanTrade linked in below Pywel");
    chk(check_once() == 0 && check_once() == 0, "later checks change nothing");
    chk(next_of(4) == relay(1), "A: Rest Anywhere's re-stacked hook was never linked itself");
    chk(next_of(7) == T(2) && next_of(8) == T(2) && next_of(9) == relay(7), "C: stacked through a trampoline: unchanged");
    chk(next_of(10) == T(3) && next_of(11) == T(3), "D: called from another mod's data: unchanged");
    chk(next_of(13) == T(4), "E: switched off by its mod: unchanged");
    chk(next_of(16) == T(6), "G: not a MinHook slot: unchanged");
    chk(next_of(18) == T(7), "H: no matching hook table entry: unchanged");
    chk(next_of(20) == relay(22) && next_of(21) == relay(22) && next_of(22) == relay(21), "L: would loop: unchanged");
    chk(next_of(24) == T(10), "S: a mod that repairs its own hooks is left to it");
    // A self-repairing mod's leftover slot (25) is set aside before any mod data is copied: in 1.3.0 every check copied
    // it for such slots, which made the 120 s of checks take up to 12 minutes. 26 is live through 27's trampoline.
    memset(R, 0, 64 * 30);
    g_track.clear();
    hook(25, 20, T(12), d(30));
    hook(26, 20, T(12), d(32));
    mk_slot(27, relay(26), d(33));
    top(20, relay(27));
    g_data_calls = 0;
    check_once();
    check_once();
    chk(g_data_calls == 0 && next_of(26) == T(12), "a self-repairing mod's leftover slot costs no data copy");

    // Double hooks: one detour on A (a mod's vtable replacement) and on B (the function A forwards to).
    // DH1, 2026-11-12: Steam keeps A's trampoline, so its hook on B must pass through
    mk_copy(30, 10, d(40)); mk_copy(31, 11, d(40));
    g_held.push_back(fn(11)); g_held.push_back(slot(30));
    // DH2: the mirror, it keeps B's trampoline and skipped A, so its hook on A must pass through
    mk_copy(32, 12, d(41)); mk_copy(33, 13, d(41));
    g_held.push_back(fn(13)); g_held.push_back(slot(33));
    // DH3: both originals kept; DH4: neither; DH5: A does not forward to B
    mk_copy(34, 14, d(42)); mk_copy(35, 15, d(42));
    g_held.push_back(fn(15)); g_held.push_back(slot(34)); g_held.push_back(slot(35));
    mk_copy(36, 16, d(43)); mk_copy(37, 17, d(43));
    g_held.push_back(fn(17));
    mk_copy(38, 18, d(44)); mk_copy(39, 19, d(44));
    g_held.push_back(slot(38));
    int f1 = fix_double_hooks();
    chk(f1 == 2, "double hooks: two repaired in one pass");
    chk(relay_target(31) == slot(31) && relay_target(30) == d(40), "DH1: the hook on B passes through, A's keeps its detour");
    chk(relay_target(32) == slot(32) && relay_target(33) == d(41), "DH2: the hook on A passes through, B's keeps its detour");
    chk(relay_target(34) == d(42) && relay_target(35) == d(42), "DH3: both originals kept: unchanged");
    chk(relay_target(36) == d(43) && relay_target(37) == d(43), "DH4: neither original kept: unchanged");
    chk(relay_target(38) == d(44) && relay_target(39) == d(44), "DH5: A does not forward to B: unchanged");
    chk(fix_double_hooks() == 0 && relay_target(31) == slot(31) && relay_target(32) == slot(32),
        "double hooks: a second pass changes nothing");
    chk(check_once() == 0, "the double-hook slots are not mistaken for cut-out hooks");

    // Large executable regions (over 64 KB) are copied when first seen and then once a minute; a cut-out hook found while
    // one is left out is still linked on its second check (all regions are looked at for it then).
    uint8_t *big = (uint8_t *)VirtualAlloc(nullptr, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    std::map<uintptr_t, ULONGLONG> looked;
    bool part1 = true, part2 = false;
    auto has_big = [&](const std::vector<Range> &rs) {
        for (auto &r : rs)
            if (r.lo == (uintptr_t)big) return true;
        return false;
    };
    bool first = has_big(hook_regions(PAGE_EXECUTE_READWRITE, looked, part1));
    bool second = has_big(hook_regions(PAGE_EXECUTE_READWRITE, looked, part2));
    chk(big && first && !part1 && !second && part2, "a large executable region is copied when first seen, then left out");
    hook(40, 22, T(14), d(45));
    hook(41, 22, T(14), d(46));
    top(22, relay(40));
    check_once();
    chk(check_once() == 1 && next_of(40) == relay(41), "with a large region left out, a cut-out hook is still linked");
    VirtualFree(big, 0, MEM_RELEASE);

    // 2026-11-14 23:23: a full look made for one hook held back the next cut-out hook for 10 s. Here 42 looks cut out
    // but a large region (big2) holds its relay; 44 is really cut out and appears after 42's full look.
    uint8_t *big2 = (uint8_t *)VirtualAlloc(nullptr, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    hook(42, 23, T(15), d(47));
    hook(43, 23, T(15), d(48));
    top(23, relay(43));
    uint64_t r42 = relay(42);
    if (big2) memcpy(big2 + 0x1234, &r42, 8);
    // Within these two checks 42 gets one full look and is found in use there (big2 may reuse big's address, which was
    // seen less than a minute ago, so the look can come on either check).
    int looks0 = g_full_looks;
    check_once();
    check_once();
    int looks1 = g_full_looks;
    hook(44, 24, T(16), d(49));
    hook(45, 24, T(16), d(50));
    top(24, relay(45));
    int b1 = check_once(), b2 = check_once();
    chk(big2 && looks1 == looks0 + 1 && b1 == 0 && b2 == 1 && next_of(45) == relay(44),
        "a cut-out hook is linked on its second check, right after another hook's full look");
    int looks2 = g_full_looks;
    check_once();
    chk(g_full_looks == looks2 && next_of(42) == T(15), "a hook in use from a large region gets no new full look for 10 s");
    if (big2) VirtualFree(big2, 0, MEM_RELEASE);

    // U, 2026-11-16: two hooks on a function nothing had hooked (EnhancedPets' swapchain-creation handler). Both
    // trampolines copied "push rbx; push rbp; push rsi; push rdi" and jump back to f+5; CaravanTrade's (51) jump went in
    // last and cut PywelDominion's (50) out. The function and both detours really run here. The slots above go first:
    // with big2 gone, 42 would be linked on the next check.
    memset(R, 0, 64 * 50);
    g_track.clear();
    DWORD oldp;
    VirtualProtect(g_code, sizeof g_code, PAGE_EXECUTE_READWRITE, &oldp);
    static const uint8_t body[] = {0x40, 0x53, 0x55, 0x56, 0x57, 0x8D, 0x41, 0x01, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3};  // x+1
    memcpy(g_code, body, sizeof body);
    uintptr_t f = (uintptr_t)g_code;
    uint8_t saved[8];
    memcpy(saved, g_code, 8);
    uintptr_t ra = mk_mh_copy(50, f, 5, (uintptr_t)det_a), rb = mk_mh_copy(51, f, 5, (uintptr_t)det_b);
    g_tramp_a = (int (*)(int))slot(50);
    g_tramp_b = (int (*)(int))slot(51);
    mk_copy_entry(f, ra, slot(50), saved);
    mk_copy_entry(f, rb, slot(51), saved);
    int32_t rel = (int32_t)(rb - (f + 5));
    g_code[0] = 0xE9;
    memcpy(g_code + 1, &rel, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code, sizeof g_code);
    auto call = (int (*)(int))f;
    int before = call(41);
    chk(before == 1042 && g_runs_a == 0 && g_runs_b == 1, "U: before: only the later hook's detour runs");
    int u1 = check_once(), u2 = check_once();
    uintptr_t stub = (uintptr_t)q(R + 64 * 51 + 11);
    chk(u1 == 0 && u2 == 1 && stub != f + 5, "U: the cut-out hook is linked on the second check");
    static const uint8_t pops[] = {0x5F, 0x5E, 0x5D, 0x5B};
    chk(stub != f + 5 && !memcmp((void *)stub, pops, 4) && !memcmp((uint8_t *)stub + 4, JMP_RIP, 6) &&
            q((uint8_t *)stub + 10) == ra,
        "U: through a stub that pops rdi, rsi, rbp, rbx and goes to the cut-out hook's relay");
    chk(q(R + 64 * 50 + 11) == f + 5 && g_code[0] == 0xE9, "U: the cut-out hook's trampoline and the function are untouched");
    int after = call(41);
    chk(after == 1142 && g_runs_a == 1 && g_runs_b == 2, "U: after: both detours run once each and the result is right");
    chk(check_once() == 0 && check_once() == 0 && q(R + 64 * 51 + 11) == stub, "U: later checks leave it linked");
    // V: the same race where the copied bytes set up a frame (mov rbp, rsp), which a stub cannot undo: left alone
    static const uint8_t framed[] = {0x55, 0x48, 0x8B, 0xEC, 0x53, 0x90, 0x90, 0x90};
    memcpy(g_funcs + 32 * 28, framed, sizeof framed);
    uintptr_t va = mk_mh_copy(52, fn(28), 5, d(51)), vb = mk_mh_copy(53, fn(28), 5, d(52));
    mk_copy_entry(fn(28), va, slot(52), framed);
    mk_copy_entry(fn(28), vb, slot(53), framed);
    top(28, vb);
    check_once();
    check_once();
    chk(q(R + 64 * 53 + 11) == fn(28) + 5, "V: copied code that cannot be undone: unchanged");
    // W: three hooks copied "mov [rsp+8], rbx" (a home-space store: nothing to undo); X's jump went in last, Y and Z are
    // cut out. Each is linked in on its own check, below the last one linked; then every detour runs once.
    VirtualProtect(g_code3, sizeof g_code3, PAGE_EXECUTE_READWRITE, &oldp);
    static const uint8_t body3[] = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x8D, 0x41, 0x01, 0xC3};  // x+1
    memcpy(g_code3, body3, sizeof body3);
    uintptr_t f3 = (uintptr_t)g_code3;
    uint8_t saved3[8];
    memcpy(saved3, g_code3, 8);
    uintptr_t rx = mk_mh_copy(54, f3, 5, (uintptr_t)det_x), ry = mk_mh_copy(55, f3, 5, (uintptr_t)det_y),
              rz = mk_mh_copy(56, f3, 5, (uintptr_t)det_z);
    g_tramp_x = (int (*)(int))slot(54);
    g_tramp_y = (int (*)(int))slot(55);
    g_tramp_z = (int (*)(int))slot(56);
    mk_copy_entry(f3, rx, slot(54), saved3);
    mk_copy_entry(f3, ry, slot(55), saved3);
    mk_copy_entry(f3, rz, slot(56), saved3);
    int32_t rel3 = (int32_t)(rx - (f3 + 5));
    g_code3[0] = 0xE9;
    memcpy(g_code3 + 1, &rel3, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code3, sizeof g_code3);
    auto call3 = (int (*)(int))f3;
    chk(call3(41) == 142 && g_runs_x == 1 && g_runs_y == 0 && g_runs_z == 0, "W: before: only the last hook's detour runs");
    int wlinks = 0;
    for (int i = 0; i < 6; ++i) wlinks += check_once();
    int w = call3(41);
    chk(wlinks == 2 && w == 11142 && g_runs_x == 2 && g_runs_y == 1 && g_runs_z == 1,
        "W: both cut-out hooks are linked in, one per check, and all three detours run once");
    chk(check_once() == 0 && call3(41) == 11142, "W: later checks change nothing");
    // V, already reported as impossible to link, must not cost a copy of every large region on each later check
    // (2026-11-17: 478 of 480 checks did, for AudioDevProps2.dll's hooks).
    uint8_t *big3 = (uint8_t *)VirtualAlloc(nullptr, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    check_once();
    check_once();
    int looks3 = g_full_looks;
    for (int i = 0; i < 3; ++i) check_once();
    chk(big3 && g_full_looks == looks3 && q(R + 64 * 53 + 11) == fn(28) + 5,
        "V: a hook reported as impossible to link costs no full look on later checks");
    if (big3) VirtualFree(big3, 0, MEM_RELEASE);
    // N: CatfishColorMenu's case. Two hooks copied "push rbx; push rbp; push rsi; push rdi"; the live one (57) is on, the
    // other (58) was created but its switch-on failed. It is linked only after staying off for the grace time.
    VirtualProtect(g_code5, sizeof g_code5, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code5, body, sizeof body);
    uintptr_t f5 = (uintptr_t)g_code5;
    uint8_t saved5[8];
    memcpy(saved5, g_code5, 8);
    uintptr_t ron = mk_mh_copy(57, f5, 5, (uintptr_t)det_on), rnever = mk_mh_copy(58, f5, 5, (uintptr_t)det_never);
    g_tramp_on = (int (*)(int))slot(57);
    g_tramp_never = (int (*)(int))slot(58);
    mk_copy_entry(f5, ron, slot(57), saved5);
    mk_copy_entry(f5, rnever, slot(58), saved5, 0);  // created, never switched on
    int32_t rel5 = (int32_t)(ron - (f5 + 5));
    g_code5[0] = 0xE9;
    memcpy(g_code5 + 1, &rel5, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code5, sizeof g_code5);
    auto call5 = (int (*)(int))f5;
    int n1 = 0;
    for (int i = 0; i < 4; ++i) n1 += check_once();
    chk(n1 == 0 && call5(41) == 142 && g_runs_never == 0, "N: a hook never switched on is not linked within the grace time");
    ULONGLONG grace = g_off_grace_ms;
    g_off_grace_ms = 0;
    int n2 = 0;
    for (int i = 0; i < 4; ++i) n2 += check_once();
    chk(n2 == 1 && call5(41) == 1142 && g_runs_on == 2 && g_runs_never == 1,
        "N: after it, it is linked below the live hook and both detours run");
    // Q: one whose switch-on is queued (bit 2) is its mod's to apply: never linked
    static const uint8_t qbody[] = {0x40, 0x53, 0x55, 0x56, 0x57, 0x90, 0x90, 0x90};
    memcpy(g_funcs + 32 * 29, qbody, sizeof qbody);
    uintptr_t qa = mk_mh_copy(59, fn(29), 5, d(53)), qb = mk_mh_copy(60, fn(29), 5, d(54));
    mk_copy_entry(fn(29), qa, slot(59), qbody, 4);
    mk_copy_entry(fn(29), qb, slot(60), qbody);
    top(29, qb);
    for (int i = 0; i < 4; ++i) check_once();
    chk(q(R + 64 * 60 + 11) == fn(29) + 5, "Q: a hook whose switch-on is queued is left to its mod");
    // M, 2026-11-21: CatfishColorMenu again. Its CreateSwapChain hook (62, on) and CreateSwapChainForHwnd hook (63,
    // switch-on failed) sit side by side in its MinHook table; another mod's hook (61) on the ForHwnd function is live.
    // With another of its mod's hooks on, the failed one is linked after the short wait, not the long one.
    g_off_grace_ms = 60000;
    ULONGLONG quick = g_off_quick_ms;
    g_off_quick_ms = 60000;
    VirtualProtect(g_code6, sizeof g_code6, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code6, body, sizeof body);
    uintptr_t f6 = (uintptr_t)g_code6;
    uint8_t saved6[8];
    memcpy(saved6, g_code6, 8);
    uintptr_t rlive6 = mk_mh_copy(61, f6, 5, (uintptr_t)det_live6), rother6 = mk_mh_copy(62, fn(30), 5, d(59)),
              rcat6 = mk_mh_copy(63, f6, 5, (uintptr_t)det_cat6);
    g_tramp_live6 = (int (*)(int))slot(61);
    g_tramp_cat6 = (int (*)(int))slot(63);
    mk_copy_entry(f6, rlive6, slot(61), saved6);
    uint8_t *cat_table = H + 0x8000;
    mh_entry(cat_table, 0, fn(30), rother6, slot(62), g_funcs + 32 * 30, 6);
    mh_entry(cat_table, 1, f6, rcat6, slot(63), saved6, 0);
    int32_t rel6 = (int32_t)(rlive6 - (f6 + 5));
    g_code6[0] = 0xE9;
    memcpy(g_code6 + 1, &rel6, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code6, sizeof g_code6);
    auto call6 = (int (*)(int))f6;
    int m1 = 0;
    for (int i = 0; i < 4; ++i) m1 += check_once();
    chk(m1 == 0 && call6(41) == 142 && g_runs_cat6 == 0, "M: not linked before the short wait");
    g_off_quick_ms = 0;
    int m2 = 0;
    for (int i = 0; i < 4; ++i) m2 += check_once();
    chk(m2 == 1 && call6(41) == 1142 && g_runs_live6 == 2 && g_runs_cat6 == 1,
        "M: with another of its mod's hooks on, linked after the short wait, and both detours run");
    // L: the same, but no hook in its mod's table is on yet (CaravanTrade before it switches its hooks on): the long wait
    static const uint8_t lbody[] = {0x40, 0x53, 0x55, 0x56, 0x57, 0x90, 0x90, 0x90};
    memcpy(g_funcs + 32 * 31, lbody, sizeof lbody);
    uintptr_t la = mk_mh_copy(64, fn(31), 5, d(57)), lother = mk_mh_copy(65, fn(32), 5, d(58)),
              lb = mk_mh_copy(66, fn(31), 5, d(58));
    mk_copy_entry(fn(31), la, slot(64), lbody);
    uint8_t *l_table = H + 0x9000;
    mh_entry(l_table, 0, fn(32), lother, slot(65), g_funcs + 32 * 32, 0);
    mh_entry(l_table, 1, fn(31), lb, slot(66), lbody, 0);
    top(31, la);
    for (int i = 0; i < 4; ++i) check_once();
    chk(q(R + 64 * 64 + 11) == fn(31) + 5, "L: with none of its mod's hooks on, it waits the long time");
    // S: M's mod switches the failed hook on after all. MinHook writes its jump over the function and cuts the live hook
    // out; the link made for it is taken out first, then the live hook is linked back in below it. Each detour runs once.
    int32_t relc6 = (int32_t)(rcat6 - (f6 + 5));
    g_code6[0] = 0xE9;
    memcpy(g_code6 + 1, &relc6, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code6, sizeof g_code6);
    cat_table[0x38 + 0x20] = 6;
    chk(call6(41) == 1042 && g_runs_cat6 == 2 && g_runs_live6 == 2,
        "S: switched on by its mod, it is on top and the live hook is cut out");
    check_once();
    chk(q(R + 64 * 61 + 11) == f6 + 5, "S: the next check points the live hook's jump back into the function");
    int s2 = 0;
    for (int i = 0; i < 4; ++i) s2 += check_once();
    chk(s2 == 1 && q(R + 64 * 63 + 11) != f6 + 5 && q(R + 64 * 61 + 11) == f6 + 5,
        "S: then the cut-out live hook is linked in below it, and nothing leads back up");
    chk(call6(41) == 1142 && g_runs_cat6 == 3 && g_runs_live6 == 3, "S: both detours run once each, no loop");
    // R: a failed hook linked in, then dropped from its mod's table (MinHook moves its last entry into the gap): the
    // link is taken out and the live hook goes straight back into the function.
    VirtualProtect(g_code7, sizeof g_code7, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code7, body, sizeof body);
    uintptr_t f7 = (uintptr_t)g_code7;
    uint8_t saved7[8];
    memcpy(saved7, g_code7, 8);
    uintptr_t rlive7 = mk_mh_copy(67, f7, 5, (uintptr_t)det_live7), rother7 = mk_mh_copy(68, fn(33), 5, d(60)),
              rcat7 = mk_mh_copy(69, f7, 5, (uintptr_t)det_cat7);
    g_tramp_live7 = (int (*)(int))slot(67);
    g_tramp_cat7 = (int (*)(int))slot(69);
    mk_copy_entry(f7, rlive7, slot(67), saved7);
    uint8_t *r_table = H + 0xA000;
    mh_entry(r_table, 0, fn(33), rother7, slot(68), g_funcs + 32 * 33, 6);
    mh_entry(r_table, 1, f7, rcat7, slot(69), saved7, 0);
    int32_t rel7 = (int32_t)(rlive7 - (f7 + 5));
    g_code7[0] = 0xE9;
    memcpy(g_code7 + 1, &rel7, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code7, sizeof g_code7);
    auto call7 = (int (*)(int))f7;
    int rl1 = 0;
    for (int i = 0; i < 4; ++i) rl1 += check_once();
    chk(rl1 == 1 && call7(41) == 1142 && g_runs_cat7 == 1, "R: linked like M");
    memset(r_table + 0x38, 0, 0x38);
    check_once();
    chk(q(R + 64 * 67 + 11) == f7 + 5 && call7(41) == 142 && g_runs_cat7 == 1 && g_runs_live7 == 2,
        "R: dropped from its table: the link is taken out and only the live hook runs");
    for (int i = 0; i < 4; ++i) check_once();
    chk(q(R + 64 * 67 + 11) == f7 + 5, "R: and it is not linked again");
    // D, 2026-11-24 (CrimsonCollection on top of EnhancedPets): cc8's old slot (70) is what the function jumps to, its new
    // slot (71) has the same detour and its trampoline is the one cc8's data keeps; cc8's detour calls ep8's detour by the
    // address in its data (g_fake_data). ep8 (72) keeps its own trampoline. The failed hook cat8 (73) must go below ep8.
    VirtualProtect(g_code8, sizeof g_code8, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code8, body, sizeof body);
    uintptr_t f8 = (uintptr_t)g_code8;
    uint8_t saved8[8];
    memcpy(saved8, g_code8, 8);
    uintptr_t rcc8 = mk_mh_copy(70, f8, 5, (uintptr_t)det_cc8), rccb8 = mk_mh_copy(71, f8, 5, (uintptr_t)det_cc8),
              rep8 = mk_mh_copy(72, f8, 5, (uintptr_t)det_ep8), rcat8 = mk_mh_copy(73, f8, 5, (uintptr_t)det_cat8),
              rother8 = mk_mh_copy(74, fn(34), 5, d(61));
    (void)rccb8, (void)rep8;
    g_next_cc8 = det_ep8;
    g_tramp_ep8 = (int (*)(int))slot(72);
    g_tramp_cat8 = (int (*)(int))slot(73);
    mk_copy_entry(f8, rcc8, slot(70), saved8);
    mk_copy_entry(f8, rep8, slot(72), saved8);
    uint8_t *d_table = H + 0xB000;
    mh_entry(d_table, 0, fn(34), rother8, slot(74), g_funcs + 32 * 34, 6);
    mh_entry(d_table, 1, f8, rcat8, slot(73), saved8, 0);
    g_held.push_back(slot(71));  // cc8 keeps the new slot's trampoline, not the old one's
    g_held.push_back(slot(72));  // ep8 keeps its own
    g_fake_data[5] = (uint64_t)(uintptr_t)det_ep8;  // cc8's data holds ep8's detour
    int32_t rel8 = (int32_t)(rcc8 - (f8 + 5));
    g_code8[0] = 0xE9;
    memcpy(g_code8 + 1, &rel8, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code8, sizeof g_code8);
    auto call8 = (int (*)(int))f8;
    chk(call8(41) == 10142 && g_runs_cc8 == 1 && g_runs_ep8 == 1 && g_runs_cat8 == 0, "D: before: the function, cc8, ep8, the body");
    int dl = 0;
    for (int i = 0; i < 4; ++i) dl += check_once();
    chk(dl == 1 && q(R + 64 * 70 + 11) == f8 + 5 && q(R + 64 * 71 + 11) == f8 + 5 && q(R + 64 * 72 + 11) != f8 + 5,
        "D: linked below ep8, the hook that really leads to the function; both cc8 trampolines untouched");
    chk(call8(41) == 11142 && g_runs_cc8 == 2 && g_runs_ep8 == 2 && g_runs_cat8 == 1,
        "D: after: cc8, ep8 and the failed hook all run once");
    // E: the same leftover, but no other mod calls another hook directly: there is nowhere real to link, so leave it
    VirtualProtect(g_code9, sizeof g_code9, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code9, body, sizeof body);
    uintptr_t f9 = (uintptr_t)g_code9;
    uint8_t saved9[8];
    memcpy(saved9, g_code9, 8);
    uintptr_t rcc9 = mk_mh_copy(75, f9, 5, (uintptr_t)det_cc9), rccb9 = mk_mh_copy(76, f9, 5, (uintptr_t)det_cc9),
              rcat9 = mk_mh_copy(77, f9, 5, (uintptr_t)det_cat9), rother9 = mk_mh_copy(78, fn(35), 5, d(62));
    (void)rccb9;
    g_tramp_cat9 = (int (*)(int))slot(77);
    mk_copy_entry(f9, rcc9, slot(75), saved9);
    uint8_t *e_table = H + 0xC000;
    mh_entry(e_table, 0, fn(35), rother9, slot(78), g_funcs + 32 * 35, 6);
    mh_entry(e_table, 1, f9, rcat9, slot(77), saved9, 0);
    g_held.push_back(slot(76));
    int32_t rel9 = (int32_t)(rcc9 - (f9 + 5));
    g_code9[0] = 0xE9;
    memcpy(g_code9 + 1, &rel9, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code9, sizeof g_code9);
    auto call9 = (int (*)(int))f9;
    int el = 0;
    for (int i = 0; i < 5; ++i) el += check_once();
    chk(el == 0 && q(R + 64 * 75 + 11) == f9 + 5 && q(R + 64 * 76 + 11) == f9 + 5 && call9(41) == 48 && g_runs_cat9 == 0,
        "E: only leftovers in the chain and nothing called directly: left as it is, no dead link made");
    // T, 2026-11-24: CatfishColorMenu's slot taken over by RestAnywhere. ML (slot 80) is on top; ML's own trampoline (slot 80)
    // is the only way into the function from ML's chain; the slot 82 belongs to Catfish (its trampoline is kept by it and
    // its relay goes to RA, which keeps Catfish's detour). Nothing leads to RA or Catfish. Catfish is linked below ML.
    g_taken_ms = 0;
    g_owner_of = fake_owner;
    g_in_module = fake_in_module;
    g_display_function = [](uintptr_t) { return true; };
    VirtualProtect(g_code10, sizeof g_code10, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code10, body, sizeof body);
    uintptr_t f10 = (uintptr_t)g_code10;
    uint8_t saved10[8];
    memcpy(saved10, g_code10, 8);
    uintptr_t rml10 = mk_mh_copy(80, f10, 5, (uintptr_t)det_ml10), rma10 = mk_mh_copy(81, f10, 5, (uintptr_t)det_ma10),
              rcat10 = mk_mh_copy(82, f10, 5, (uintptr_t)det_ra10);
    (void)rma10;
    g_t_ml = (int (*)(int))slot(80);
    g_next_ml = det_ma10;
    g_next_ma = det_ml10;
    g_next_ra = det_cat10;
    g_cat_orig = (int (*)(int))slot(82);
    uint8_t *t_table = H + 0xD000;
    mh_entry(t_table, 0, fn(36), (uintptr_t)R + 0x7fc0, (uintptr_t)R + 0x7fa0, g_funcs, 6);  // a neighbour, so the table is one
    mh_entry(t_table, 1, f10, rcat10, slot(82), saved10, 6);
    g_held.push_back(slot(80));   // ML keeps its own trampoline
    g_test_repairers = {(uintptr_t)det_ml10, (uintptr_t)det_ma10, (uintptr_t)det_ra10};
    g_extra_ranges = {{(uintptr_t)&g_next_ra, (uintptr_t)(&g_next_ra + 1), ID_RA},
                      {(uintptr_t)&g_cat_orig, (uintptr_t)(&g_cat_orig + 1), ID_CAT}};
    int32_t relt = (int32_t)(rml10 - (f10 + 5));
    g_code10[0] = 0xE9;
    memcpy(g_code10 + 1, &relt, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code10, sizeof g_code10);
    auto call10 = (int (*)(int))f10;
    chk(call10(41) == 101042 && g_runs_cat10 == 0 && g_runs_ra10 == 0, "T: before: ML, MA, ML's second pass, the body");
    int tl = 0;
    for (int i = 0; i < 4; ++i) tl += check_once();
    chk(tl == 1 && q(R + 64 * 80 + 11) != f10 + 5 && q(R + 64 * 82 + 11) == f10 + 5,
        "T: linked once, through ML's trampoline; the taken-over slot's own trampoline is untouched");
    chk(call10(41) == 101043 && g_runs_cat10 == 1 && g_runs_ra10 == 0,
        "T: after: the mod whose slot was taken over runs (its detour), the taker does not, and the result is right");
    chk(check_once() == 0 && call10(41) == 101043, "T: later checks change nothing");
    // T2: the same with the hook switched off in its mod's table (flags 0): left alone
    VirtualProtect(g_code11, sizeof g_code11, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code11, body, sizeof body);
    uintptr_t f11 = (uintptr_t)g_code11;
    uint8_t saved11[8];
    memcpy(saved11, g_code11, 8);
    uintptr_t rml11 = mk_mh_copy(83, f11, 5, (uintptr_t)det_ml10), rcat11 = mk_mh_copy(84, f11, 5, (uintptr_t)det_ra10);
    mh_entry(H + 0xE000, 0, f11, rcat11, slot(84), saved11, 0);
    g_held.push_back(slot(83));
    g_cat_orig = (int (*)(int))slot(84);
    g_extra_ranges[1] = {(uintptr_t)&g_cat_orig, (uintptr_t)(&g_cat_orig + 1), ID_CAT};
    int32_t relt2 = (int32_t)(rml11 - (f11 + 5));
    g_code11[0] = 0xE9;
    memcpy(g_code11 + 1, &relt2, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code11, sizeof g_code11);
    int tl2 = 0;
    for (int i = 0; i < 4; ++i) tl2 += check_once();
    chk(tl2 == 0 && q(R + 64 * 83 + 11) == f11 + 5, "T2: a hook its mod switched off is left alone");
    // T3: when the taker can be reached from the function, its mod's hook is in use and is left as it is.
    alignas(64) static uint8_t g_code12[64];
    VirtualProtect(g_code12, sizeof g_code12, PAGE_EXECUTE_READWRITE, &oldp);
    memcpy(g_code12, body, sizeof body);
    uintptr_t f12 = (uintptr_t)g_code12;
    uint8_t saved12[8];
    memcpy(saved12, g_code12, 8);
    uintptr_t rml12 = mk_mh_copy(85, f12, 5, (uintptr_t)det_ml10), rcat12 = mk_mh_copy(86, f12, 5, (uintptr_t)det_ra10);
    g_t_ml = (int (*)(int))slot(85);
    g_next_ml = det_ra10;  // ML calls RA
    g_cat_orig = (int (*)(int))slot(86);
    mh_entry(H + 0xF000, 0, f12, rcat12, slot(86), saved12, 6);
    g_held.push_back(slot(85));
    int32_t relt3 = (int32_t)(rml12 - (f12 + 5));
    g_code12[0] = 0xE9;
    memcpy(g_code12 + 1, &relt3, 4);
    FlushInstructionCache(GetCurrentProcess(), g_code12, sizeof g_code12);
    auto call12 = (int (*)(int))f12;
    int cat_before = g_runs_cat10;
    chk(call12(41) == 100053 && g_runs_cat10 == cat_before + 1, "T3: before: RA is called by ML, and RA calls the mod's detour");
    int tl3 = 0;
    for (int i = 0; i < 4; ++i) tl3 += check_once();
    chk(tl3 == 0 && q(R + 64 * 85 + 11) == f12 + 5 && call12(41) == 100053,
        "T3: the taker is reached, so nothing is linked");
    // a relay in the last bytes of a page: reads stop at the page end instead of failing (2026-11-24, Master Looter's slot)
    uint8_t tail[64];
    chk(copy_page((uintptr_t)R + 0xFFD3, tail, sizeof tail) == 45 && !copy((uintptr_t)R + 0xFFD3, tail, sizeof tail),
        "copy_page: stops at the end of the page, where a plain read of 64 bytes fails");
    g_owner_of = module_base;
    g_in_module = in_module;
    g_display_function = display_function;
    g_test_repairers.clear();
    g_extra_ranges.clear();
    g_taken_ms = 1000;
    g_off_quick_ms = quick;
    g_off_grace_ms = grace;
    std::vector<uint8_t> un;
    auto undo_is = [&](std::initializer_list<uint8_t> in, bool ok, std::initializer_list<uint8_t> out) {
        std::vector<uint8_t> b(in), want(out);
        return undo_copied(b.data(), b.size(), un) == ok && (!ok || un == want);
    };
    chk(undo_is({0x48, 0x89, 0x5C, 0x24, 0x08}, true, {}) &&
            undo_is({0x57, 0x48, 0x89, 0x5C, 0x24, 0x10}, true, {0x5F}) &&
            undo_is({0x48, 0x83, 0xEC, 0x28, 0x41, 0x56}, true, {0x41, 0x5E, 0x48, 0x83, 0xC4, 0x28}) &&
            undo_is({0x48, 0x89, 0x5C, 0x24, 0x28}, false, {}) && undo_is({0x55, 0x48, 0x8B, 0xEC}, false, {}) &&
            undo_is({0x48, 0x83, 0xEC}, false, {}),
        "undo: pushes, sub rsp and home-space stores only; anything else (or cut short) is refused");

    // Hook room, against this exe's own image standing in for the game's.
    uintptr_t ilo = (uintptr_t)GetModuleHandleW(nullptr);
    uintptr_t ihi = ilo + ((IMAGE_NT_HEADERS64 *)(ilo + ((IMAGE_DOS_HEADER *)ilo)->e_lfanew))->OptionalHeader.SizeOfImage;
    reserve_hook_room(ilo, ihi, 0);
    chk(g_room.pool.empty() && !g_room.reserved, "hook room: Slots=0 reserves nothing");
    keep_hook_room();
    chk(g_room.open.empty() && !g_room.told_empty, "hook room: with nothing reserved nothing is released or reported");
    g_room = Room{};
    reserve_hook_room(ilo, ihi, 40);
    std::vector<uintptr_t> pool0 = g_room.pool;
    bool placed = pool0.size() == 40;
    for (auto a : pool0) {
        MEMORY_BASIC_INFORMATION m;
        placed &= !(a & (SLOT - 1)) && a < ilo && a >= ihi - GB1 && VirtualQuery((LPCVOID)a, &m, sizeof m) &&
                  m.State == MEM_RESERVE && m.AllocationBase == (void *)a;
    }
    chk(placed, "hook room: 40 slots reserved under the image, 64 KB-aligned, within 1 GB of all of it");
    keep_hook_room();
    bool lone = g_room.open.size() == ROOM_FREE && g_room.open[0] == pool0[0];
    for (auto a : g_room.open) lone &= is_free(a) && !is_free(a - SLOT) && !is_free(a + SLOT);
    chk(lone, "hook room: 16 free, the highest first, each a lone 64 KB hole");
    // a MinHook block: 4 KB at the slot, a trampoline jumping back into the "game", then a relay to a detour elsewhere
    uintptr_t s0 = g_room.open[0];
    uint8_t *blk = (uint8_t *)VirtualAlloc((void *)s0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (blk) {
        put_jmp(blk + 64, ilo + 0x1000);
        put_jmp(blk + 78, (uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep"));
    }
    keep_hook_room();
    chk(blk && g_room.taken == 1 && g_room.open.size() == ROOM_FREE &&
            std::find(g_room.open.begin(), g_room.open.end(), s0) == g_room.open.end(),
        "hook room: a hook block that takes a slot is counted and the slot replaced");
    uintptr_t s1 = g_room.open[0];
    void *rw = VirtualAlloc((void *)s1, SLOT, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    keep_hook_room();
    chk(rw && g_room.taken == 2 && g_room.takers["not hook code"] == 1 && g_room.open.size() == ROOM_FREE,
        "hook room: another allocation that takes a slot is counted as not hook code and replaced");
    for (auto a : g_room.open) VirtualAlloc((void *)a, SLOT, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    keep_hook_room();
    chk(g_room.taken == 2 + (int)ROOM_FREE && g_room.open.size() == ROOM_FREE,
        "hook room: 16 slots taken at once are all replaced in one pass");
    for (int round = 0; round < 50 && !(g_room.pool.empty() && g_room.open.empty()); ++round) {
        for (auto a : g_room.open) VirtualAlloc((void *)a, SLOT, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        keep_hook_room();
    }
    keep_hook_room();
    chk(g_room.pool.empty() && g_room.open.empty() && g_room.taken == 40 && g_room.told_empty,
        "hook room: every reserved slot is handed out, then the reserve is reported used up");
    report_hook_room();
    for (auto a : pool0) VirtualFree((void *)a, 0, MEM_RELEASE);

    // Streamline's PC latency plugin: a fake image with the 2.14.1.0 bytes is patched once; anything else is left alone.
    auto fake_pcl = [](DWORD stamp) {
        auto b = (uint8_t *)VirtualAlloc(nullptr, 0x40000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!b) return b;
        ((IMAGE_DOS_HEADER *)b)->e_lfanew = 0x80;
        auto nt = (IMAGE_NT_HEADERS64 *)(b + 0x80);
        nt->FileHeader.TimeDateStamp = stamp;
        nt->OptionalHeader.SizeOfImage = 0x40000;
        memcpy(b + PCL_CHECK, PCL_ORIGINAL, sizeof PCL_ORIGINAL);
        memcpy(b + PCL_AFTER, PCL_AFTER_BYTES, sizeof PCL_AFTER_BYTES);
        return b;
    };
    uint8_t *pcl = fake_pcl(PCL_STAMP);
    LONG p1 = pcl ? guard_pcl(pcl) : -1, p2 = pcl ? guard_pcl(pcl) : -1;
    chk(p1 == 1 && pcl[PCL_FAIL] == 0xEB && pcl + PCL_FAIL + 2 + pcl[PCL_FAIL + 1] == pcl + PCL_AFTER &&
            !memcmp(pcl + PCL_CHECK, PCL_ORIGINAL, PCL_FAIL - PCL_CHECK),
        "sl.pcl: the assert becomes a jump past the registration; the bytes before it are untouched");
    chk(p2 == 2 && !memcmp(pcl + PCL_FAIL, PCL_PATCH, sizeof PCL_PATCH), "sl.pcl: a second call changes nothing");
    uint8_t *pcl_other = fake_pcl(PCL_STAMP + 1), *off = fake_pcl(PCL_STAMP);
    if (off) off[PCL_CHECK + 3] ^= 1;
    chk(pcl_other && off && guard_pcl(pcl_other) == 3 && guard_pcl(off) == 3 &&
            !memcmp(pcl_other + PCL_CHECK, PCL_ORIGINAL, sizeof PCL_ORIGINAL) && off[PCL_FAIL] == 0xB9,
        "sl.pcl: another build (timestamp or one byte) is left alone");
    uint8_t *viadll = fake_pcl(PCL_STAMP);
    wchar_t pclname[] = L"sl.pcl.dll";
    UStr pclstr{(USHORT)(wcslen(pclname) * 2), (USHORT)sizeof pclname, pclname};
    LdrLoaded ld{0, &pclstr, &pclstr, viadll, 0x40000};
    g_pcl_fix = true;
    g_pcl = 0;
    on_dll_loaded(1, &ld, nullptr);
    chk(viadll && g_pcl == 1 && viadll[PCL_FAIL] == 0xEB, "sl.pcl: patched as Windows reports it loaded");
    report_pcl(false);
    // The game's own sl.pcl.dll, mapped from disk: its timestamp and bytes are the ones above, and a copy is patched.
    // The game's files can't ship with the tests, so this check and RestAnywhere's below run only when HCC_GAME_BIN64
    // names the game's bin64 folder.
    wchar_t bin64[MAX_PATH];
    bool have_game = GetEnvironmentVariableW(L"HCC_GAME_BIN64", bin64, MAX_PATH) > 0;
    HMODULE real = have_game ? LoadLibraryExW((std::wstring(bin64) + L"\\sl.pcl.dll").c_str(), nullptr,
                                              LOAD_LIBRARY_AS_IMAGE_RESOURCE)
                             : nullptr;
    auto realbase = (uint8_t *)((uintptr_t)real & ~(uintptr_t)3);
    uint8_t *copyimg = nullptr;
    if (real) {
        auto rnt = (IMAGE_NT_HEADERS64 *)(realbase + ((IMAGE_DOS_HEADER *)realbase)->e_lfanew);
        size_t sz = rnt->OptionalHeader.SizeOfImage;
        copyimg = (uint8_t *)VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (copyimg) memcpy(copyimg, realbase, sz);
    }
    if (have_game)
        chk(real && copyimg && guard_pcl(copyimg) == 1 && !memcmp(copyimg + PCL_FAIL, PCL_PATCH, sizeof PCL_PATCH),
            "sl.pcl: the game's own sl.pcl.dll matches and its copy is patched");
    else
        printf("  [skip] sl.pcl: the game's own sl.pcl.dll (HCC_GAME_BIN64 not set)\n");
    if (real) FreeLibrary(real);
    for (uint8_t *m : {pcl, pcl_other, off, viadll, copyimg})
        if (m) VirtualFree(m, 0, MEM_RELEASE);
    g_pcl_fix = false;

    // Rest Anywhere 1.1.9: a fake image with its bytes, whose plain installer returns 1 and chaining installer 2, so a
    // call through its field clock call site shows which one it reaches.
    auto fake_ra = [](DWORD stamp) {
        auto b = (uint8_t *)VirtualAlloc(nullptr, 0x90000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!b) return b;
        ((IMAGE_DOS_HEADER *)b)->e_lfanew = 0x80;
        auto nt = (IMAGE_NT_HEADERS64 *)(b + 0x80);
        nt->FileHeader.TimeDateStamp = stamp;
        nt->OptionalHeader.SizeOfImage = 0x90000;
        memcpy(b + RA_PATTERN, RA_OLD, sizeof RA_OLD);
        memcpy(b + RA_CALL - 10, RA_CALL_ORIGINAL, sizeof RA_CALL_ORIGINAL);
        b[RA_CALL + 5] = 0xC3;
        b[RA_STUB - 1] = 0xC3;
        memset(b + RA_STUB, 0xCC, RA_PAD);
        static const uint8_t ret1[] = {0xB8, 1, 0, 0, 0, 0xC3}, ret2[] = {0xB8, 2, 0, 0, 0, 0xC3};
        memcpy(b + RA_PLAIN, ret1, sizeof ret1);
        memcpy(b + RA_CHAIN, ret2, sizeof ret2);
        return b;
    };
    static const uint8_t jumped[5] = {0xE9}, unhooked[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};
    typedef int (*Install)(const char *, const void *);
    auto install = [](uint8_t *b, const void *getter) { return ((Install)(b + RA_CALL))("field clock", getter); };
    auto zeros_after = [](uint8_t *b) {
        for (size_t i = sizeof RA_NEW; i < sizeof RA_OLD; ++i)
            if (b[RA_PATTERN + i]) return false;
        return true;
    };
    uint8_t *raf = fake_ra(RA_STAMP);
    int ra_before = raf ? install(raf, jumped) : -1;
    LONG ra1 = raf ? guard_ra(raf) : -1, ra2 = raf ? guard_ra(raf) : -1;
    chk(raf && ra_before == 1 && ra1 == 1 && !strcmp((char *)raf + RA_PATTERN, RA_NEW) && zeros_after(raf),
        "RestAnywhere: its old-build pattern becomes the current one with a jump first");
    chk(raf && install(raf, jumped) == 2 && install(raf, unhooked) == 1 && raf[RA_STUB - 1] == 0xC3 &&
            raf[RA_STUB + RA_STUB_LEN] == 0xCC && !memcmp(raf + RA_CALL - 10, RA_CALL_ORIGINAL, 10),
        "RestAnywhere: a getter starting with a jump goes to the chaining installer, an unhooked one to the plain one");
    chk(ra2 == 2, "RestAnywhere: a second call changes nothing");
    uint8_t *ra_other = fake_ra(RA_STAMP + 1), *ra_off = fake_ra(RA_STAMP), *ra_full = fake_ra(RA_STAMP);
    if (ra_off) ra_off[RA_PATTERN + 40] ^= 1;
    if (ra_full) ra_full[RA_STUB + RA_PAD - 1] = 0x90;
    chk(ra_other && ra_off && ra_full && guard_ra(ra_other) == 3 && guard_ra(ra_off) == 3 && guard_ra(ra_full) == 3 &&
            install(ra_other, jumped) == 1 && install(ra_off, jumped) == 1 && install(ra_full, jumped) == 1 &&
            !memcmp(ra_other + RA_PATTERN, RA_OLD, sizeof RA_OLD),
        "RestAnywhere: another build (timestamp, one byte, padding in use) is left alone");
    uint8_t *ra_dll = fake_ra(RA_STAMP);
    wchar_t raname[] = L"RestAnywhere.asi";
    UStr rastr{(USHORT)(wcslen(raname) * 2), (USHORT)sizeof raname, raname};
    LdrLoaded rald{0, &rastr, &rastr, ra_dll, 0x90000};
    g_ra_fix = true;
    g_ra = 0;
    on_dll_loaded(1, &rald, nullptr);
    chk(ra_dll && g_ra == 1 && install(ra_dll, jumped) == 2, "RestAnywhere: patched as Windows reports it loaded");
    report_ra(false);
    // The installed RestAnywhere.asi, mapped from disk: a copy is patched to the same bytes as the fake.
    HMODULE ra_real = have_game ? LoadLibraryExW((std::wstring(bin64) + L"\\RestAnywhere.asi").c_str(), nullptr,
                                                 LOAD_LIBRARY_AS_IMAGE_RESOURCE)
                                : nullptr;
    auto ra_realbase = (uint8_t *)((uintptr_t)ra_real & ~(uintptr_t)3);
    uint8_t *ra_copy = nullptr;
    if (ra_real) {
        auto rnt = (IMAGE_NT_HEADERS64 *)(ra_realbase + ((IMAGE_DOS_HEADER *)ra_realbase)->e_lfanew);
        size_t sz = rnt->OptionalHeader.SizeOfImage;
        ra_copy = (uint8_t *)VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (ra_copy) memcpy(ra_copy, ra_realbase, sz);
    }
    if (have_game)
        chk(raf && ra_copy && guard_ra(ra_copy) == 1 &&
                !memcmp(ra_copy + RA_PATTERN, raf + RA_PATTERN, sizeof RA_OLD) &&
                !memcmp(ra_copy + RA_STUB - 1, raf + RA_STUB - 1, RA_PAD + 1) &&
                !memcmp(ra_copy + RA_CALL - 10, raf + RA_CALL - 10, 15),
            "RestAnywhere: the installed RestAnywhere.asi matches and its copy is patched");
    else
        printf("  [skip] RestAnywhere: the installed RestAnywhere.asi (HCC_GAME_BIN64 not set)\n");
    if (ra_real) FreeLibrary(ra_real);
    for (uint8_t *m : {raf, ra_other, ra_off, ra_full, ra_dll, ra_copy})
        if (m) VirtualFree(m, 0, MEM_RELEASE);
    g_ra_fix = false;

    // Steam's overlay DLL: its start-up is made to fail as Windows maps it. Stand-in DLLs (overlay_dummy.cpp) leave a
    // "<dll>.ran" marker when their start-up runs.
    wchar_t exe[MAX_PATH], tmp[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring dir = std::wstring(exe).substr(0, std::wstring(exe).find_last_of(L'\\') + 1) + L"overlaytest\\";
    std::wstring overlay = dir + L"gameoverlayrenderer64.dll", other = dir + L"other_dummy.dll";
    auto ran = [](const std::wstring &dll) { return GetFileAttributesW((dll + L".ran").c_str()) != INVALID_FILE_ATTRIBUTES; };
    DeleteFileW((overlay + L".ran").c_str());
    DeleteFileW((other + L".ran").c_str());
    GetTempPathW(MAX_PATH, tmp);
    std::wstring ini0 = std::wstring(tmp) + L"hookchain_test_block0.ini";
    WritePrivateProfileStringW(L"Steam", L"BlockOverlayDll", L"0", ini0.c_str());
    WritePrivateProfileStringW(L"Streamline", L"FixPclDoubleStart", L"0", ini0.c_str());
    WritePrivateProfileStringW(L"RestAnywhere", L"ChainClockHook", L"0", ini0.c_str());
    g_ini = ini0;
    install_overlay_block();
    HMODULE free0 = LoadLibraryW(overlay.c_str());
    chk(!g_block && !g_notify_cookie && free0 && ran(overlay), "BlockOverlayDll=0: the overlay DLL loads and starts");
    if (free0) FreeLibrary(free0);
    DeleteFileW((overlay + L".ran").c_str());
    DeleteFileW(ini0.c_str());
    g_ini = std::wstring(tmp) + L"hookchain_test_missing.ini";
    DeleteFileW(g_ini.c_str());
    install_overlay_block();
    chk(g_block && g_notify_cookie, "no ini: the block is on and Windows reports DLL loads to it");
    SetLastError(0);
    HMODULE r1 = LoadLibraryW(overlay.c_str());
    DWORD e1 = GetLastError();
    chk(!r1 && e1 == ERROR_DLL_INIT_FAILED, "loading the overlay DLL fails at its start-up");
    chk(!ran(overlay), "none of its start-up code ran (Windows reports the DLL before it starts)");
    chk(!GetModuleHandleW(L"gameoverlayrenderer64.dll"), "it is not left in the process");
    chk(g_refusals == 1 && wcsstr(g_refused_path, L"overlaytest"), "the refusal is counted with its path");
    HMODULE r2 = LoadLibraryW(other.c_str());
    chk(r2 && ran(other), "a DLL with another name loads and starts");
    report_overlay();
    auto unreg = (LdrUnregister)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrUnregisterDllNotification");
    if (unreg) unreg(g_notify_cookie);
    if (r2) FreeLibrary(r2);
    DeleteFileW((other + L".ran").c_str());
    std::string logtext;
    if (FILE *f = _wfopen(g_log.c_str(), L"rb")) {
        char b[4096];
        for (size_t r; (r = fread(b, 1, sizeof b, f)) > 0;) logtext.append(b, r);
        fclose(f);
    }
    chk(logtext.find("was cut out: 2 other hook(s)") != std::string::npos, "log names A's cut-out hook");
    chk(logtext.find("was cut out: 1 other hook(s)") != std::string::npos, "log names B's cut-out hook");
    chk(logtext.find("linked it back in below") != std::string::npos, "log names each link");
    chk(logtext.find("copied the same first bytes of it") != std::string::npos &&
            logtext.find("-> the function") != std::string::npos,
        "log names the link made through a stub");
    chk(logtext.find("the first bytes its trampoline copied cannot be undone") != std::string::npos,
        "log reports copied code it could not undo");
    chk(logtext.find("hook table entry was not found") != std::string::npos, "log reports missing entries");
    chk(logtext.find("would make a loop") != std::string::npos, "log reports the loop it avoided");
    chk(logtext.find("repairs its own hooks; left to it") != std::string::npos, "log names the self-repairing mod once");
    chk(logtext.find("now passes straight through") != std::string::npos, "log names each double-hook repair");
    chk(logtext.find("a second start-up now keeps its first registration") != std::string::npos,
        "log reports the sl.pcl patch");
    chk(logtext.find("was created but never switched on") != std::string::npos,
        "log names a hook linked although its mod never switched it on");
    chk(logtext.find("(its mod's switch-on failed; its other hooks are on)") != std::string::npos,
        "log says when the short wait was used");
    chk(logtext.find("was switched on by its mod: the link made for it was taken out again (1 of 1 jump(s) put back)") !=
            std::string::npos,
        "log reports the link taken out when the mod switches the hook on");
    chk(logtext.find("is no longer in its mod's hook table: the link made for it was taken out again (1 of 1") !=
            std::string::npos,
        "log reports the link taken out when the hook leaves its mod's table");
    chk(logtext.find("kept Steam's overlay DLL out: its start-up was made to fail (1 load(s),") != std::string::npos,
        "log reports the refused start-up");
    chk(logtext.find("keeps both of the two originals") != std::string::npos &&
        logtext.find("keeps neither of the two originals") != std::string::npos, "log reports the pairs left alone");
    std::string lower = logtext;
    for (auto &c : lower) c = (char)tolower((unsigned char)c);
    chk(lower.find("was taken by hook code of kernel32.dll (4 kb, executable, writable)") != std::string::npos,
        "log names the mod whose hook block took a slot");
    chk(logtext.find("was taken by not hook code (64 KB, read-write)") != std::string::npos,
        "log reports a slot taken by something else");
    size_t used_up = logtext.find("the reserve is used up");
    chk(used_up != std::string::npos && logtext.find("the reserve is used up", used_up + 1) == std::string::npos,
        "log reports the used-up reserve once");
    chk(logtext.find("hook room: 40 slot(s) taken so far (hook code of ") != std::string::npos,
        "summary counts the takers");
    printf("%s\n", fails ? "TEST FAILED" : "TEST PASSED");
    return fails;
}
