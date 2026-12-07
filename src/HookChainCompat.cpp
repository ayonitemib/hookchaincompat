// HookChainCompat.asi - puts mods' hooks back into the chain when another mod's hook on the same function cuts them out.
//
// PywelDominion, HotkeyMap, Rest Anywhere, Crimson Collection, BulkSellDonate and CaravanTrade each hook the same dxgi
// functions at startup with their own copy of MinHook. MinHook copies a function's first bytes when a hook is created
// and writes its jump later, so two mods hooking one function in the same moment build on the same bytes and the later
// write cuts the earlier hook out of the chain. The Fyreon87 mods re-stack themselves when that happens; the others do
// not. A cut-out hook simply never runs: on 2026-11-10 (2.04.08, HotkeyMap 1.0.0) PywelDominion's
// CreateSwapChainForHwnd hook was the one cut out, so it logged NO_PAIRED_QUEUE and showed no menu.
//
// For the first 120 s this checks every MinHook slot whose trampoline is a single jump to T, i.e. a hook put on a
// function another hook already had. A slot is cut out when its mod's own hook table says it is enabled but nothing
// leads to it: the hooked function does not jump to its relay, no other trampoline or relay does, and no other mod's
// data points at its relay or detour (a mod that re-stacked itself keeps such a pointer, so its old slot counts as in
// use). Every other MinHook trampoline that jumps to the same T was built on the same bytes, and the one still in the
// chain is among them; pointing each at the cut-out hook's relay puts that hook back just above T:
// ... -> that mod -> the cut-out hook -> T. The only writes are those 8-byte jump targets, each one atomic, one hook
// per check so each link sees the result of the last. The same race on a function nothing had hooked yet leaves two
// trampolines that copied its first bytes; that link goes through a stub that undoes the copied code (see check_once).
// Every link is logged to HookChainCompat.log. Mods that repair
// their own hooks (they carry Rest Anywhere's "wrote its own jump over this mod's" re-stack code) are left to it:
// relinking one races its own repair and can run its detour twice.
//
// It also repairs double hooks: every 2 s for the first 120 s, then whenever a module loads (every 2 s if Steam's
// overlay DLL is allowed in). BulkSellDonate 0.4.20 puts its own functions into the swapchain
// vtable and forwards to dxgi's; hooks made after that land on its function (A) instead of dxgi's (B). Steam's
// overlay DLL (loaded even with the overlay off) hooks both A and B with one detour but keeps one "original" pointer,
// so a call entering its other hook runs the wrong trampoline: through A it loops A -> B -> Steam -> A until the
// stack overflows (2026-11-12: the game hung at "Preparing startup"), or the other way round it skips A entirely.
// When one detour hooks A and B, A's module keeps B's address (A forwards to B), and the detour's module keeps only
// one of the two trampolines, the hook whose trampoline is not kept is pointed straight at that trampoline. The
// detour then runs once, through the hook it does keep, and every call reaches A's body and then B's.
//
// That repair is not always in time: Steam's DLL hooks at a different moment each launch, often inside the very call
// that then loops. So, unless HookChainCompat.ini says [Steam] BlockOverlayDll=0, Steam's overlay DLL is kept out of
// the game altogether (see "Steam's overlay DLL" below).
//
// It also keeps Streamline's PC latency plugin from ending the game when it starts a second time (see "Streamline's PC
// latency plugin" below), and lets Rest Anywhere's field clock hook chain onto another mod's (see "Rest Anywhere's field
// clock hook" below).
//
// It also keeps room for hook code near the game (see "Room for late hook code" below): MinHook can only put a hook's
// trampoline within 1 GB of the hooked function, and by the time the world has loaded the game has filled that window,
// so a mod that hooks the game late (PywelDominion 8.0.5, ~1.5 min in) finds no room and its hooks are never created.
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

struct Range { uintptr_t lo, hi, owner; };  // owner: base of the module the range belongs to, 0 for none
struct Snap { uintptr_t base, owner; std::vector<uint8_t> b; };
// A MinHook slot: trampoline "jmp [rip+0]; dq next" at a 64-byte boundary, relay "jmp [rip+0]; dq detour" right after.
struct Slot { uintptr_t at, next, detour; };
struct Track {
    uintptr_t entry = 0;
    int seen = 0, links = 0;
    bool looked = false, told = false;
    ULONGLONG big_held_until = 0;  // found in use from a large region: not looked at there again until then
    ULONGLONG off_since = 0;       // first seen created but not switched on (copy hooks, see check_once)
    ULONGLONG mod_on_since = 0;    // ... and since when another hook in its mod's hook table has been on
    ULONGLONG taken_next = 0;      // a slot another mod took over (see taken_over_detour) is looked at again then
    int taken_seen = 0;
};

static std::wstring g_log;
static uintptr_t g_self_lo;
static std::map<uintptr_t, Track> g_track;
static const uint8_t JMP_RIP[6] = {0xFF, 0x25, 0, 0, 0, 0};

static void logf(const char *fmt, ...) {
    FILE *f = _wfopen(g_log.c_str(), L"a");
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "%02d:%02d:%02d ", st.wHour, st.wMinute, st.wSecond);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static bool copy(uintptr_t a, void *out, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), (LPCVOID)a, out, n, &got) && got == n;
}

static uint64_t q(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static uintptr_t module_base(uintptr_t a) {
    HMODULE m = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)a, &m);
    return (uintptr_t)m;
}

static void where(uintptr_t a, char *out, size_t cap) {
    uintptr_t m = module_base(a);
    if (!m) {
        snprintf(out, cap, "0x%llx", (unsigned long long)a);
        return;
    }
    wchar_t full[MAX_PATH];
    GetModuleFileNameW((HMODULE)m, full, MAX_PATH);
    const wchar_t *s = wcsrchr(full, L'\\');
    snprintf(out, cap, "%ls+0x%llx", s ? s + 1 : full, (unsigned long long)(a - m));
}

static void module_of_name(uintptr_t a, char *out, size_t cap) {
    where(a, out, cap);
    if (char *plus = strstr(out, "+0x")) *plus = 0;
}

// Committed private regions with exactly this protection, at most max bytes each.
static std::vector<Range> regions(DWORD protect, size_t max) {
    std::vector<Range> out;
    MEMORY_BASIC_INFORMATION m;
    for (uintptr_t a = 0x10000; VirtualQuery((LPCVOID)a, &m, sizeof m);) {
        uintptr_t end = (uintptr_t)m.BaseAddress + m.RegionSize;
        if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE && m.Protect == protect && m.RegionSize <= max)
            out.push_back({(uintptr_t)m.BaseAddress, end, 0});
        if (end <= a) break;
        a = end;
    }
    return out;
}

// Hook code (trampolines and relays) sits in small blocks: on 2026-11-14 all 568 relay jumps were in 63 executable
// regions of 64 KB or less, while 166 other 1 MB executable regions held none and made every check copy 167 MB. A region
// over 64 KB is included when first seen and then once a minute (per caller, through `looked`); `partial` says whether
// any was left out this time.
static std::vector<Range> hook_regions(DWORD protect, std::map<uintptr_t, ULONGLONG> &looked, bool &partial) {
    ULONGLONG now = GetTickCount64();
    std::vector<Range> out;
    partial = false;
    for (auto &r : regions(protect, 4u << 20)) {
        if (r.hi - r.lo > 0x10000) {
            auto it = looked.find(r.lo);
            if (it != looked.end() && now - it->second < 60000) {
                partial = true;
                continue;
            }
            looked[r.lo] = now;
        }
        out.push_back(r);
    }
    return out;
}

static std::vector<Snap> snapshot(const std::vector<Range> &rs) {
    std::vector<Snap> out;
    for (auto &r : rs) {
        Snap s{r.lo, r.owner, std::vector<uint8_t>(r.hi - r.lo)};
        if (copy(r.lo, s.b.data(), s.b.size())) out.push_back(std::move(s));
    }
    return out;
}

static std::vector<Slot> slots(const std::vector<Snap> &ss) {
    std::vector<Slot> out;
    for (auto &s : ss)
        for (size_t o = 0; o + 28 <= s.b.size(); o += 64)
            if (!memcmp(&s.b[o], JMP_RIP, 6) && !memcmp(&s.b[o + 14], JMP_RIP, 6))
                out.push_back({s.base + o, (uintptr_t)q(&s.b[o + 6]), (uintptr_t)q(&s.b[o + 20])});
    return out;
}

// Do any 8 bytes in ss hold v, other than at skip or in ranges belonging to module skip_owner?
static bool held(const std::vector<Snap> &ss, uint64_t v, uintptr_t skip, uintptr_t skip_owner = 0) {
    for (auto &s : ss) {
        if (skip_owner && s.owner == skip_owner) continue;
        const uint8_t *b = s.b.data(), *end = b + s.b.size();
        for (const uint8_t *p = b; end - p >= 8; ++p) {
            p = (const uint8_t *)memchr(p, (uint8_t)v, (end - p) - 7);
            if (!p) break;
            if (q(p) == v && s.base + (p - b) != skip) return true;
        }
    }
    return false;
}

// Writable sections of the loaded ASI mods: where a mod that re-stacks keeps the next detour it calls.
static std::vector<Range> asi_data() {
    std::vector<Range> out;
    HANDLE sn = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (sn == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{sizeof me};
    for (BOOL ok = Module32FirstW(sn, &me); ok; ok = Module32NextW(sn, &me)) {
        size_t n = wcslen(me.szModule);
        auto base = (uintptr_t)me.modBaseAddr;
        if (n < 4 || _wcsicmp(me.szModule + n - 4, L".asi") || base == g_self_lo) continue;
        auto nt = (IMAGE_NT_HEADERS64 *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
        auto sec = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
            if (sec->Characteristics & IMAGE_SCN_MEM_WRITE)
                out.push_back({base + sec->VirtualAddress, base + sec->VirtualAddress + sec->Misc.VirtualSize, base});
    }
    CloseHandle(sn);
    return out;
}

// The module snapshot above is slow with 250 modules loaded; take it again only when a module came or went.
static std::vector<Range> asi_data_cached() {
    static std::vector<Range> ranges;
    static DWORD last = ~0u;
    DWORD bytes = 0;
    K32EnumProcessModules(GetCurrentProcess(), nullptr, 0, &bytes);
    if (bytes != last) {
        ranges = asi_data();
        last = bytes;
    }
    return ranges;
}
static std::vector<Range> (*g_data_ranges)() = asi_data_cached;

// Timing of the watch thread's work, for the log.
struct Stat {
    int n = 0;
    double total = 0, max = 0;
    void add(double ms) {
        ++n;
        total += ms;
        if (ms > max) max = ms;
    }
    double avg() const { return n ? total / n : 0; }
};
static Stat g_relink_stat, g_double_stat, g_entry_stat;

static double ms_since(LARGE_INTEGER t0) {
    LARGE_INTEGER t1, f;
    QueryPerformanceCounter(&t1);
    QueryPerformanceFrequency(&f);
    return (t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
}

// Sections of a loaded module with any of these characteristics, copied.
static std::vector<Snap> module_sections(uintptr_t base, DWORD want) {
    std::vector<Range> rs;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    if (!copy(base, &dos, sizeof dos) || !copy(base + dos.e_lfanew, &nt, sizeof nt)) return {};
    uintptr_t sh = base + dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    for (int i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER s;
        if (copy(sh + i * sizeof s, &s, sizeof s) && (s.Characteristics & want))
            rs.push_back({base + s.VirtualAddress, base + s.VirtualAddress + s.Misc.VirtualSize, base});
    }
    return snapshot(rs);
}

// Does the module at base keep the 8-byte value v in its writable data?
static bool module_holds_scan(uintptr_t base, uint64_t v) {
    return base && held(module_sections(base, IMAGE_SCN_MEM_WRITE), v, 0);
}
static bool (*g_module_holds)(uintptr_t, uint64_t) = module_holds_scan;

// Does the mod owning this detour repair its own hooks (Rest Anywhere's re-stack code)? Looked up once per module.
static bool repairs_itself_scan(uintptr_t detour) {
    static std::map<uintptr_t, bool> cache;
    uintptr_t base = module_base(detour);
    if (!base) return false;
    auto it = cache.find(base);
    if (it != cache.end()) return it->second;
    static const char mark[] = "wrote its own jump over this mod's";
    bool found = false;
    for (auto &s : module_sections(base, IMAGE_SCN_MEM_READ)) {
        const uint8_t *b = s.b.data(), *end = b + s.b.size();
        for (const uint8_t *p = b; !found && end - p >= (ptrdiff_t)sizeof mark - 1; ++p) {
            p = (const uint8_t *)memchr(p, mark[0], end - p - (sizeof mark - 2));
            if (!p) break;
            found = !memcmp(p, mark, sizeof mark - 1);
        }
        if (found) break;
    }
    return cache[base] = found;
}
static bool (*g_repairs_itself)(uintptr_t) = repairs_itself_scan;

static uintptr_t scan_pair(uintptr_t lo, uintptr_t hi, uint64_t a, uint64_t b) {
    __try {
        for (uintptr_t p = lo; p + 16 <= hi; p += 8)
            if (*(const volatile uint64_t *)p == a && *(const volatile uint64_t *)(p + 8) == b) return p;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return 0;
}

// Is e (0x21 bytes) a MinHook table entry {target, relay, trampoline, backup[8], flags} for a hook whose trampoline
// jumps to next? MinHook turns a function's first jump into that trampoline, so the saved bytes are that jump.
static bool entry_matches(const uint8_t *e, uintptr_t next) {
    uintptr_t target = (uintptr_t)q(e);
    if (!module_base(target)) return false;
    int32_t r;
    memcpy(&r, e + 25, 4);
    if (e[24] == 0xE9) return target + 5 + r == next;
    return e[24] == 0xEB && target + 2 + (int8_t)e[25] == next;
}

// The same for a hook on a function nothing had hooked yet: the saved bytes are the function's own first bytes, the ones
// its trampoline copied.
static bool copy_entry_matches(const uint8_t *e, uintptr_t fn, const uint8_t *copied) {
    return (uintptr_t)q(e) == fn && !memcmp(e + 24, copied, 5);
}

// The hook's entry in its mod's MinHook table (flags bit 1 = enabled). Skips this thread's own stack, where the two
// addresses being searched for can sit side by side.
template <class Match> static uintptr_t find_entry(uintptr_t relay, uintptr_t tramp, Match match) {
    ULONG_PTR st_lo, st_hi;
    GetCurrentThreadStackLimits(&st_lo, &st_hi);
    for (auto &r : regions(PAGE_READWRITE, 16u << 20)) {
        if (r.lo < st_hi && r.hi > st_lo) continue;
        for (uintptr_t from = r.lo; uintptr_t hit = scan_pair(from, r.hi, relay, tramp); from = hit + 8) {
            uint8_t e[0x21];
            if (hit - 8 >= r.lo && copy(hit - 8, e, sizeof e) && match(e)) return hit - 8;
        }
    }
    return 0;
}

// Does the code at a jump straight to to (E9, FF 25, or mov rax imm64 + jmp rax)?
static bool jumps_to(uintptr_t a, uintptr_t to) {
    uint8_t b[12];
    if (!copy(a, b, sizeof b)) return false;
    int32_t r;
    memcpy(&r, b + 1, 4);
    if (b[0] == 0xE9) return a + 5 + r == to;
    if (b[0] == 0xFF && b[1] == 0x25) {
        memcpy(&r, b + 2, 4);
        uint64_t v;
        return copy(a + 6 + r, &v, 8) && v == to;
    }
    return b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0 && q(b + 2) == to;
}

// Following slot-to-slot jumps down from next, does the chain come back to relay or a sibling's relay? Linking would
// then make a loop.
static bool loops_back(const std::vector<Slot> &all, uintptr_t next, uintptr_t relay, const std::vector<Slot> &sib) {
    uintptr_t at = next;
    for (int hop = 0; hop < 32; ++hop) {
        if (at == relay) return true;
        for (auto &s : sib)
            if (at == s.at + 14) return true;
        const Slot *below = nullptr;
        for (auto &s : all)
            if (s.at + 14 == at) below = &s;
        if (!below) return false;
        at = below->next;
    }
    return true;
}

// Points the "jmp [rip+0]; dq target" at jmp to to, if it still goes to from. When the 8 bytes at +6 sit in one cache
// line, lock cmpxchg changes them in one step even while another thread runs through the jump.
static bool retarget(uintptr_t jmp, uint64_t from, uint64_t to) {
    uintptr_t at = jmp + 6;
    MEMORY_BASIC_INFORMATION m;
    if ((at & 63) > 56 || !VirtualQuery((LPCVOID)at, &m, sizeof m) || m.State != MEM_COMMIT) return false;
    DWORD old = m.Protect;
    if (old != PAGE_EXECUTE_READWRITE && !VirtualProtect((LPVOID)at, 8, PAGE_EXECUTE_READWRITE, &old)) return false;
    bool ok = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)at, (LONG64)to, (LONG64)from) == from;
    if (old != PAGE_EXECUTE_READWRITE) VirtualProtect((LPVOID)at, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), (LPCVOID)jmp, 14);
    return ok;
}

// A hook whose trampoline holds copied code: [copied first bytes][jump back into fn][jmp [rip+0]; dq detour], laid out
// from the relay's 64-byte boundary (Steam's overlay DLL hooks like this; so does MinHook on an unhooked function).
// jmp is the jump back into fn, to back; abs says it is "jmp [rip+0]; dq back", whose target can be changed in one write.
struct CopyHook { uintptr_t relay, detour, tramp, fn, jmp, back; bool abs; };

static std::vector<CopyHook> copy_hooks(const std::vector<Snap> &code) {
    std::vector<CopyHook> out;
    for (auto &s : code) {
        const uint8_t *b = s.b.data();
        size_t n = s.b.size();
        for (size_t i = 0; i + 14 <= n; ++i) {
            const uint8_t *p = (const uint8_t *)memchr(b + i, 0xFF, n - 13 - i);
            if (!p) break;
            i = p - b;
            if (memcmp(p, JMP_RIP, 6)) continue;
            uintptr_t R = s.base + i, S = R & ~(uintptr_t)63, D = (uintptr_t)q(p + 6), jmp = 0, back = 0;
            if (S < s.base || !module_base(D)) continue;
            // The 8-byte target of a jmp [rip+0] can hold an E9 byte, so that form is tried first.
            bool abs = R >= S + 19 && !memcmp(b + i - 14, JMP_RIP, 6);
            if (abs) {
                jmp = R - 14;
                back = (uintptr_t)q(b + i - 8);
            } else if (R >= S + 10 && b[i - 5] == 0xE9) {
                int32_t r;
                memcpy(&r, b + i - 4, 4);
                jmp = R - 5;
                back = R + r;
            }
            if (!jmp) continue;  // at least 5 copied bytes: the hook's own jump took that much of fn
            uintptr_t fn = back - (jmp - S);
            if (module_base(fn) && module_base(fn) == module_base(back)) out.push_back({R, D, S, fn, jmp, back, abs});
        }
    }
    return out;
}

// Code that undoes what a trampoline's copied first bytes did, when that is only pushes, sub rsp and stores into the
// caller's home space (rsp+8..rsp+0x27 at the call): pops and add rsp, in reverse order. False for anything else.
static bool undo_copied(const uint8_t *b, size_t n, std::vector<uint8_t> &undo) {
    std::vector<std::vector<uint8_t>> steps;
    int depth = 0;  // bytes the copied code has moved rsp down so far
    for (size_t i = 0; i < n;) {
        uint8_t rex = (b[i] & 0xF0) == 0x40 ? b[i] : 0;
        size_t o = i + (rex ? 1 : 0);
        if (o >= n) return false;
        uint8_t op = b[o];
        if (op >= 0x50 && op <= 0x57 && (!rex || rex == 0x40 || rex == 0x41)) {  // push r64
            steps.push_back(rex == 0x41 ? std::vector<uint8_t>{0x41, (uint8_t)(op + 8)} : std::vector<uint8_t>{(uint8_t)(op + 8)});
            depth += 8;
            i = o + 1;
        } else if (rex == 0x48 && op == 0x83 && o + 2 < n && b[o + 1] == 0xEC && (int8_t)b[o + 2] > 0) {  // sub rsp, imm8
            steps.push_back({0x48, 0x83, 0xC4, b[o + 2]});
            depth += (int8_t)b[o + 2];
            i = o + 3;
        } else if (rex == 0x48 && op == 0x81 && o + 5 < n && b[o + 1] == 0xEC) {  // sub rsp, imm32
            int32_t v;
            memcpy(&v, b + o + 2, 4);
            if (v <= 0) return false;
            steps.push_back({0x48, 0x81, 0xC4, b[o + 2], b[o + 3], b[o + 4], b[o + 5]});
            depth += v;
            i = o + 6;
        } else if ((rex == 0x48 || rex == 0x4C) && op == 0x89 && o + 3 < n && (b[o + 1] & 0xC7) == 0x44 &&
                   b[o + 2] == 0x24) {  // mov [rsp+disp8], r64: nothing to undo if it lands in the home space
            int at = (int8_t)b[o + 3] - depth;
            if (at < 8 || at > 0x20) return false;
            i = o + 4;
        } else {
            return false;
        }
    }
    undo.clear();
    for (auto it = steps.rbegin(); it != steps.rend(); ++it) undo.insert(undo.end(), it->begin(), it->end());
    return true;
}

// Undo code followed by a jump to relay, in a 64-byte block of this mod's own executable memory (top-down, away from
// the game's 1 GB window). It stays in a small executable region, so later checks see that relay as in use.
static uintptr_t make_stub(const std::vector<uint8_t> &undo, uintptr_t relay) {
    static uint8_t *block;
    static size_t used;
    if (!block)
        block = (uint8_t *)VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
    if (!block || used + 64 > 0x10000 || undo.size() + 14 > 64) return 0;
    uint8_t *s = block + used;
    used += 64;
    memcpy(s, undo.data(), undo.size());
    memcpy(s + undo.size(), JMP_RIP, 6);
    memcpy(s + undo.size() + 6, &relay, 8);
    FlushInstructionCache(GetCurrentProcess(), s, 64);
    return (uintptr_t)s;
}

static int g_full_looks;  // copies of all large executable regions made by check_once
static ULONGLONG g_off_grace_ms = 20000;  // how long a copy hook must stay created-but-off before it is linked
static ULONGLONG g_off_quick_ms = 2000;   // the same, while another hook in its mod's hook table is on
static ULONGLONG g_taken_ms = 1000;       // how often a slot another mod took over is looked at

// Is another hook in the same MinHook table as the entry at `entry` switched on? MinHook keeps its entries in one array,
// 0x38 bytes apart (target, relay, trampoline, saved bytes, flags at +0x20, then the IP maps). A neighbour counts only
// while its target is in a module and its relay is a "jmp [rip+0]" to a detour in owner, the mod the entry belongs to.
static bool other_entry_on(uintptr_t entry, uintptr_t owner) {
    for (int dir = 0; dir < 2; ++dir)
        for (uintptr_t k = 1; k <= 16; ++k) {
            uintptr_t at = dir ? entry + k * 0x38 : entry - k * 0x38;
            uint8_t e[0x21], r[14];
            if (!copy(at, e, sizeof e) || !module_base((uintptr_t)q(e))) break;
            if (!copy((uintptr_t)q(e + 8), r, sizeof r) || memcmp(r, JMP_RIP, 6) || module_base((uintptr_t)q(r + 6)) != owner)
                break;
            if (e[0x20] & 2) return true;
        }
    return false;
}

// A hook linked in while its own mod still had it switched off (see cut_out in check_once). The mod could still switch
// it on itself: MinHook then writes its jump over the function's first bytes and cuts out the hook it was linked below.
// That hook's trampoline still jumps to this one's stub, not back into the function, so it is no longer seen as a hook
// that can be linked back in, and stays lost. So every check first looks at these: once the mod has switched the hook
// on, queued a switch-on or dropped it from its table, the jumps pointed at its stub go back where they went before
// (and the hook cut out by the switch-on is linked in below it as usual).
struct OffLink {
    uintptr_t tramp, entry, fn, relay, stub;
    std::vector<uint8_t> copied;                        // the first bytes its trampoline copied
    std::vector<std::pair<uintptr_t, uint64_t>> jumps;  // trampoline jumps pointed at the stub, and where they went
    std::string what;                                   // "<mod>'s hook on <function>", for the log
};
static std::vector<OffLink> g_off_links;

static void watch_off_links() {
    for (size_t i = 0; i < g_off_links.size();) {
        OffLink &l = g_off_links[i];
        uint8_t e[0x21];
        bool in_table = copy(l.entry, e, sizeof e) && copy_entry_matches(e, l.fn, l.copied.data());
        const char *why = !in_table                                  ? "is no longer in its mod's hook table"
                          : (e[0x20] & 2) || jumps_to(l.fn, l.relay) ? "was switched on by its mod"
                          : (e[0x20] & 4)                            ? "has a switch-on queued by its mod"
                                                                     : nullptr;
        if (!why) {
            ++i;
            continue;
        }
        size_t back = 0;
        for (auto &j : l.jumps) back += retarget(j.first, l.stub, j.second);
        logf("%s %s: the link made for it was taken out again (%zu of %zu jump(s) put back)", l.what.c_str(), why, back,
             l.jumps.size());
        Track &t = g_track[l.tramp];
        t.seen = 0;
        t.off_since = t.mod_on_since = 0;
        if (!in_table) {
            t.looked = false;
            t.entry = 0;
        }
        g_off_links.erase(g_off_links.begin() + i);
    }
}

// The module an address is in, and whether an address is in a given module (the tests replace both).
static uintptr_t (*g_owner_of)(uintptr_t) = module_base;
static bool in_module(uintptr_t v, uintptr_t mod) {
    static std::map<uintptr_t, uintptr_t> ends;
    auto it = ends.find(mod);
    if (it == ends.end()) {
        IMAGE_DOS_HEADER dos;
        IMAGE_NT_HEADERS64 nt;
        uintptr_t end = 0;
        if (copy(mod, &dos, sizeof dos) && copy(mod + dos.e_lfanew, &nt, sizeof nt)) end = mod + nt.OptionalHeader.SizeOfImage;
        it = ends.emplace(mod, end).first;
    }
    return v >= mod && v < it->second;
}
static bool (*g_in_module)(uintptr_t, uintptr_t) = in_module;

// Only display functions (dxgi, d3d12, Streamline's interposer) are looked at for slots another mod took over.
static bool display_function(uintptr_t fn) {
    char name[160];
    module_of_name(fn, name, sizeof name);
    for (const char *n : {"dxgi.dll", "d3d12.dll", "D3D12Core.dll", "sl.interposer.dll"})
        if (!_stricmp(name, n)) return true;
    return false;
}
static bool (*g_display_function)(uintptr_t) = display_function;

// The addresses the RIP-relative loads (mov reg,[rip+x]) and calls or jumps ([rip+x]) in the first n bytes at a read.
static std::vector<uintptr_t> rip_refs(uintptr_t a, size_t n) {
    std::vector<uint8_t> b(n);
    std::vector<uintptr_t> out;
    while (n > 64 && !copy(a, b.data(), n)) n /= 2;  // the end of a module's code can be nearer than n
    if (n <= 64 && !copy(a, b.data(), n)) return out;
    b.resize(n);
    for (size_t i = 0; i + 7 <= n; ++i) {
        // The padding after the function: the code behind it is another function's.
        if (i >= 0x10 && b[i] == 0xCC && (b[i - 1] == 0xC3 || b[i + 1] == 0xCC)) break;
        size_t len;
        if ((b[i] == 0x48 || b[i] == 0x4C) && b[i + 1] == 0x8B && (b[i + 2] & 0xC7) == 0x05)
            len = 7;
        else if (b[i] == 0xFF && (b[i + 1] == 0x15 || b[i + 1] == 0x25))
            len = 6;
        else
            continue;
        int32_t d;
        memcpy(&d, &b[i + len - 4], 4);
        out.push_back(a + i + len + d);
    }
    return out;
}

// Where the jump at a goes, or 0: E9, FF 25 [rip], mov rax,imm64 + jmp rax.
static uintptr_t jump_target(uintptr_t a) {
    uint8_t b[12];
    if (!copy(a, b, sizeof b)) return 0;
    int32_t r;
    if (b[0] == 0xE9) {
        memcpy(&r, b + 1, 4);
        return a + 5 + r;
    }
    if (b[0] == 0xFF && b[1] == 0x25) {
        memcpy(&r, b + 2, 4);
        uint64_t v;
        return copy(a + 6 + r, &v, 8) ? (uintptr_t)v : 0;
    }
    if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) return (uintptr_t)q(b + 2);
    return 0;
}

// Copies at most n bytes at a, only up to the end of its page: a hook's slot can sit in the last bytes of one.
static size_t copy_page(uintptr_t a, uint8_t *out, size_t n) {
    n = (std::min)(n, (size_t)(0x1000 - (a & 0xFFF)));
    return copy(a, out, n) ? n : 0;
}

static bool private_code(uintptr_t a) {
    MEMORY_BASIC_INFORMATION m;
    return VirtualQuery((LPCVOID)a, &m, sizeof m) && m.State == MEM_COMMIT && m.Type == MEM_PRIVATE &&
           (m.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
}

// The addresses control can reach from the hooked function fn: its own jump, then the pointers each detour loads and the
// jumps in each relay, trampoline and stub. Only pointers to hooks on fn (copies, extra) or to private code are followed. body
// says a way back into the function was found, so a hook that is not among the addresses really is off the path, even if
// some mod still keeps its detour's address.
static std::set<uintptr_t> reached_from(uintptr_t fn, const std::vector<CopyHook> &copies, const std::set<uintptr_t> &extra,
                                        bool &body) {
    std::set<uintptr_t> hooks = extra, seen;
    for (auto &c : copies)
        if (c.fn == fn) hooks.insert({c.relay, c.detour, c.tramp});
    std::vector<uintptr_t> todo;
    if (uintptr_t t = jump_target(fn)) todo.push_back(t);
    body = false;
    while (!todo.empty() && seen.size() < 256) {
        uintptr_t a = todo.back();
        todo.pop_back();
        if (!seen.insert(a).second) continue;
        if (private_code(a)) {
            // A relay, trampoline or stub: the first jmp [rip+0] in it is where it goes.
            uint8_t b[64];
            size_t got = copy_page(a, b, sizeof b);
            for (size_t j = 0; j + 14 <= got; ++j)
                if (!memcmp(b + j, JMP_RIP, 6)) {
                    uintptr_t t = (uintptr_t)q(b + j + 6);
                    if (t > fn && t < fn + 0x40)
                        body = true;
                    else
                        todo.push_back(t);
                    break;
                }
        } else if (hooks.count(a) || module_base(a)) {
            for (uintptr_t at : rip_refs(a, 0x400)) {
                uint64_t v;
                if (copy(at, &v, 8) && (hooks.count((uintptr_t)v) || private_code((uintptr_t)v))) todo.push_back((uintptr_t)v);
            }
        }
    }
    return seen;
}

// A re-stacking mod (the taker) can point another mod's slot's relay at its own detour and call that mod's detour by the
// address it keeps. Returns that detour, or 0. The slot belongs to the mod that keeps the slot's trampoline, and the
// taker's data holds a pointer to a function of that mod whose code loads the place the trampoline is kept, which tells it
// from the taker's other pointers.
static uintptr_t taken_over_detour(const CopyHook &p, const std::vector<Snap> &data) {
    uintptr_t taker = g_owner_of(p.detour), keeper = 0;
    std::set<uintptr_t> kept;
    for (auto &s : data) {
        if (s.owner == taker) continue;
        for (size_t i = 0; i + 8 <= s.b.size(); i += 8)
            if (q(s.b.data() + i) == p.tramp) {
                if (keeper && keeper != s.owner) return 0;
                keeper = s.owner;
                kept.insert(s.base + i);
            }
    }
    if (!keeper) return 0;
    for (auto &s : data) {
        if (s.owner != taker) continue;
        for (size_t i = 0; i + 8 <= s.b.size(); i += 8) {
            uintptr_t v = (uintptr_t)q(s.b.data() + i);
            if (!g_in_module(v, keeper)) continue;
            for (uintptr_t at : rip_refs(v, 0x200))
                if (kept.count(at)) return v;
        }
    }
    return 0;
}

// One check of every slot; links at most one cut-out hook and returns 1 if it did.
static int check_once() {
    watch_off_links();
    static std::map<uintptr_t, ULONGLONG> looked;
    bool partial;
    auto code = snapshot(hook_regions(PAGE_EXECUTE_READWRITE, looked, partial));
    std::vector<Snap> data, full;
    bool have_data = false, have_full = false;
    // Is the hook whose trampoline is at `at` cut out (nothing leads to its relay or detour) while its mod's hook table
    // (the entry `match` accepts) says it is on, on the second check in a row? target gets the hooked function. With
    // allow_off, one that was created but never switched on counts too (was_off says so); see below.
    auto cut_out = [&](uintptr_t at, uintptr_t relay, uintptr_t detour, auto match, uintptr_t &target, bool allow_off,
                       bool &was_off) {
        uintptr_t owner = module_base(detour);
        Track &t = g_track[at];
        // It re-stacks itself when written over; relinking its old hook would race that and could run it twice. Its
        // leftover slots look cut out on every check, so set them aside before any searching.
        if (g_repairs_itself(detour)) {
            static std::map<uintptr_t, bool> told_mods;
            if (!told_mods[owner]) {
                char mod[160];
                module_of_name(detour, mod, sizeof mod);
                logf("%s repairs its own hooks; left to it", mod);
            }
            told_mods[owner] = true;
            t.seen = 0;
            return false;
        }
        // Something still leads here: a trampoline or relay, ...
        if (held(code, relay, 0) || held(code, detour, relay + 6)) {
            t.seen = 0;
            return false;
        }
        if (!have_data) {
            data = snapshot(g_data_ranges());
            have_data = true;
        }
        // ... or another mod that re-stacked and now calls this detour or relay itself.
        if (held(data, relay, 0, owner) || held(data, detour, 0, owner)) {
            t.seen = 0;
            return false;
        }
        if (!t.looked) {
            LARGE_INTEGER t0;
            QueryPerformanceCounter(&t0);
            t.entry = find_entry(relay, at, match);
            g_entry_stat.add(ms_since(t0));
            t.looked = true;
        }
        uint8_t e[0x21];
        if (!t.entry || !copy(t.entry, e, sizeof e)) {
            char mod[160];
            module_of_name(detour, mod, sizeof mod);
            if (!t.told) logf("a %s hook at 0x%llx looks cut out but its hook table entry was not found; left alone",
                              mod, (unsigned long long)at);
            t.told = true;
            return false;
        }
        target = (uintptr_t)q(e);
        // The hooked function jumps straight to it.
        if (jumps_to(target, relay)) {
            t.seen = 0;
            return false;
        }
        // Switched off: left alone, except a copy hook that was never switched on while another mod's hook copied the
        // same bytes, with no switch-on queued (bit 2). 2026-11-18: CatfishColorMenu's switch-on fails whenever the
        // function changes between its create and enable, in half of all launches. It is linked once it has stayed off
        // for 2 s while another hook in its mod's table is on (that mod has done its switching on, and this one failed),
        // otherwise after 20 s: a mod that switches its hooks on seconds after creating them (CaravanTrade, 4-11 s) has
        // none on yet. Should the mod switch it on after all, watch_off_links undoes the link first.
        was_off = !(e[0x20] & 2);
        if (was_off) {
            ULONGLONG now = GetTickCount64();
            if (!allow_off || (e[0x20] & 4)) {
                t.seen = 0;
                t.off_since = t.mod_on_since = 0;
                return false;
            }
            if (!t.off_since) t.off_since = now;
            if (!other_entry_on(t.entry, owner))
                t.mod_on_since = 0;
            else if (!t.mod_on_since)
                t.mod_on_since = now;
            if (now - t.off_since < g_off_grace_ms && (!t.mod_on_since || now - t.mod_on_since < g_off_quick_ms)) {
                t.seen = 0;
                return false;
            }
        } else {
            t.off_since = t.mod_on_since = 0;
        }
        // Last, and only for a hook that passed everything else: is a trampoline or relay in one of the large regions
        // left out of this check leading here? They are copied for it on each check, so a cut-out hook is linked after
        // two checks in a row. 1.3.3-1.4.0 copied them at most every 10 s for all hooks, and on 2026-11-14 23:23 PywelDominion's
        // swapchain hook was linked back 11 s late, after the game had made its swapchain (NO_PAIRED_QUEUE, no Investment
        // button). A hook found in use from one waits 10 s before the next look.
        if (partial) {
            ULONGLONG now = GetTickCount64();
            if (now < t.big_held_until) {
                t.seen = 0;
                return false;
            }
            if (!have_full) {
                full = snapshot(regions(PAGE_EXECUTE_READWRITE, 4u << 20));
                have_full = true;
                ++g_full_looks;
            }
            if (held(full, relay, 0) || held(full, detour, relay + 6)) {
                t.seen = 0;
                t.big_held_until = now + 10000;
                return false;
            }
        }
        // A hook being installed looks like this for a moment: act only when two checks in a row agree.
        return ++t.seen >= 2;
    };

    auto all = slots(code);
    for (auto &p : all) {
        uintptr_t relay = p.at + 14, target = 0;
        if (!module_base(p.detour)) continue;
        std::vector<Slot> sib;
        for (auto &s : all)
            if (s.at != p.at && s.next == p.next) sib.push_back(s);
        if (sib.empty()) {  // nothing else was built on the same bytes
            g_track[p.at].seen = 0;
            continue;
        }
        bool off = false;
        if (!cut_out(p.at, relay, p.detour, [&](const uint8_t *e) { return entry_matches(e, p.next); }, target, false,
                     off))
            continue;
        Track &t = g_track[p.at];
        char mod[160], fn[160], det[160], below[160];
        module_of_name(p.detour, mod, sizeof mod);
        where(target, fn, sizeof fn);
        where(p.detour, det, sizeof det);
        if (t.links >= 3 || loops_back(all, p.next, relay, sib)) {
            if (!t.told) logf("%s's hook on %s was cut out but %s; left as it is", mod, fn,
                              t.links >= 3 ? "it was cut out again after 3 links" : "linking it would make a loop");
            t.told = true;
            continue;
        }
        logf("%s's hook on %s (detour %s) was cut out: %zu other hook(s) were built on the same bytes and the later "
             "one's jump replaced it", mod, fn, det, sib.size());
        for (auto &s : sib) {
            module_of_name(s.detour, below, sizeof below);
            if (retarget(s.at, s.next, relay))
                logf("  linked it back in below %s's hook: %s -> %s -> the hook before both", below, below, mod);
            else
                logf("  could not relink below %s's hook (its trampoline changed or is not writable)", below);
        }
        t.seen = 0;
        ++t.links;
        return 1;
    }

    // The same race on a function nothing had hooked yet: both trampolines copied its first bytes and jump back to the
    // same place, so the in-chain one cannot simply be pointed at the cut-out hook's relay (its copied code has already
    // run). Its jump back goes instead to a stub that undoes that code and then enters the cut-out hook:
    // ... -> that mod -> the cut-out hook -> the function. 2026-11-16: CaravanTrade cut PywelDominion 8.2.1's
    // swapchain-creation hook out this way on every launch (it copies the bytes, then writes its jump seconds later).
    auto copies = copy_hooks(code);
    // A mod that re-stacked itself (CrimsonCollection) leaves its old slot behind: the function can still jump to that
    // slot's relay, but the detour calls the next hook by the address it keeps and never goes through the old trampoline,
    // so a link made there leads nowhere (2026-11-24: CatfishColorMenu was linked into CrimsonCollection's old trampoline
    // and never ran). Such a slot shares its detour with a slot whose trampoline the mod keeps in its data.
    auto leftover = [&](const CopyHook &s) {
        uintptr_t m = module_base(s.detour);
        if (g_module_holds(m, s.tramp)) return false;
        for (auto &o : copies)
            if (o.tramp != s.tramp && o.fn == s.fn && o.detour == s.detour && g_module_holds(m, o.tramp)) return true;
        return false;
    };
    // The hooks on p's function built on the same bytes that are in the chain; when only leftovers are, the hook that
    // another mod's data calls directly and whose trampoline its own mod keeps (EnhancedPets, that day).
    auto pick_live = [&](const CopyHook &p, const std::vector<CopyHook> &sib) {
        std::vector<CopyHook> live;
        for (auto &s : sib)
            if ((jumps_to(p.fn, s.relay) || held(code, s.relay, 0) || (have_full && held(full, s.relay, 0))) && !leftover(s))
                live.push_back(s);
        if (live.empty())
            for (auto &s : sib)
                if (g_module_holds(module_base(s.detour), s.tramp) && held(data, s.detour, 0, module_base(s.detour)))
                    live.push_back(s);
        return live;
    };
    for (auto &p : copies) {
        size_t n = p.jmp - p.tramp;
        uint8_t copied[32], other[32];
        if (n > sizeof copied || !copy(p.tramp, copied, n)) continue;
        std::vector<CopyHook> sib;
        for (auto &s : copies)
            if (s.tramp != p.tramp && s.back == p.back && s.jmp - s.tramp == n && copy(s.tramp, other, n) &&
                !memcmp(copied, other, n))
                sib.push_back(s);
        if (sib.empty()) {
            g_track[p.tramp].seen = 0;
            continue;
        }
        Track &t = g_track[p.tramp];
        std::vector<uint8_t> undo;
        bool undoable = undo_copied(copied, n, undo);
        // A slot of one mod's hook whose relay a mod that re-stacks itself (RestAnywhere) pointed at its own detour:
        // CatfishColorMenu's swap-chain hook, 2026-11-24. The re-stacking mods are still left to themselves; the hook
        // underneath is not. It is linked when its mod's hook table says it is on and nothing reachable from the function
        // leads to it: Master Looter's jump was on top, and its chain (Master Looter -> ModActivator -> Master Looter's own
        // second pass) never gets to RestAnywhere.
        if (undoable && t.links < 3 && g_repairs_itself(p.detour) && g_display_function(p.fn) &&
            GetTickCount64() >= t.taken_next && !g_module_holds(g_owner_of(p.detour), p.tramp)) {
            t.taken_next = GetTickCount64() + g_taken_ms;
            if (!have_data) {
                data = snapshot(g_data_ranges());
                have_data = true;
            }
            uintptr_t own = taken_over_detour(p, data);
            if (own && !g_repairs_itself(own)) {
                if (!t.looked) {
                    t.entry = find_entry(p.relay, p.tramp, [&](const uint8_t *e) { return copy_entry_matches(e, p.fn, copied); });
                    t.looked = true;
                }
                uint8_t e[0x21];
                bool on = t.entry && copy(t.entry, e, sizeof e) && copy_entry_matches(e, p.fn, copied) && (e[0x20] & 2);
                bool body = false;
                std::set<uintptr_t> reach = on ? reached_from(p.fn, copies, {own}, body) : std::set<uintptr_t>();
                if (on && body && !reach.count(own) && !reach.count(p.relay) && !reach.count(p.detour))
                    ++t.taken_seen;
                else
                    t.taken_seen = 0;
                std::vector<CopyHook> live;
                if (t.taken_seen >= 2) live = pick_live(p, sib);
                uintptr_t stub = live.empty() ? 0 : make_stub(undo, own);
                if (stub) {
                    char mod[160], taker[160], fn[160], det[160], below[160];
                    module_of_name(own, mod, sizeof mod);
                    module_of_name(p.detour, taker, sizeof taker);
                    where(p.fn, fn, sizeof fn);
                    where(own, det, sizeof det);
                    logf("%s's hook on %s (detour %s) was taken over by %s, and nothing leads to %s any more", mod, fn, det,
                         taker, taker);
                    bool linked = false;
                    for (auto &s : live) {
                        module_of_name(s.detour, below, sizeof below);
                        if (s.abs && retarget(s.jmp, s.back, stub)) {
                            linked = true;
                            logf("  linked it back in below %s's hook: %s -> %s -> the function", below, below, mod);
                        } else {
                            logf("  could not relink below %s's hook (its jump back is not a jmp [rip] or it changed)", below);
                        }
                    }
                    t.taken_seen = 0;
                    if (linked) {
                        ++t.links;
                        return 1;
                    }
                }
            }
        }
        // One that can never be linked is reported once, then skipped: checking it again copied every large region on
        // every check (2026-11-17: AudioDevProps2.dll's hooks on combase, 478 of 480 checks, the 120 s took 5.5 min).
        if (t.told && (t.links >= 3 || !undoable)) continue;
        uintptr_t target = 0;
        bool off = false;
        if (!cut_out(p.tramp, p.relay, p.detour,
                     [&](const uint8_t *e) { return copy_entry_matches(e, p.fn, copied); }, target, true, off))
            continue;
        char mod[160], fn[160], det[160], below[160];
        module_of_name(p.detour, mod, sizeof mod);
        where(target, fn, sizeof fn);
        where(p.detour, det, sizeof det);
        // Only the hook still in the chain is pointed at the stub. Another cut-out hook built on the same bytes keeps its
        // own jump back, so it is still found and linked in below this one on a later check (2026-11-17: Pywel,
        // CatfishColorMenu and CaravanTrade on one function; pointing both others at CaravanTrade lost CatfishColorMenu).
        std::vector<CopyHook> live = pick_live(p, sib);
        const char *why = t.links >= 3   ? "it was cut out again after 3 links"
                          : live.empty() ? "none of the hooks built on the same bytes is in the chain"
                          : !undoable    ? "the first bytes its trampoline copied cannot be undone"
                                         : nullptr;
        uintptr_t stub = why ? 0 : make_stub(undo, p.relay);
        if (!why && !stub) why = "no memory for the code that would link it";
        if (why) {
            if (!t.told) logf("%s's hook on %s was cut out but %s; left as it is", mod, fn, why);
            t.told = true;
            continue;
        }
        if (off)
            logf("%s's hook on %s (detour %s) was created but never switched on (its mod's switch-on failed%s), and %zu "
                 "other hook(s) copied the same first bytes of it", mod, fn, det,
                 t.mod_on_since ? "; its other hooks are on" : "", sib.size());
        else
            logf("%s's hook on %s (detour %s) was cut out: %zu other hook(s) copied the same first bytes of it and the "
                 "later one's jump replaced it", mod, fn, det, sib.size());
        OffLink link{p.tramp, t.entry, p.fn, p.relay, stub, std::vector<uint8_t>(copied, copied + n), {},
                     std::string(mod) + "'s hook on " + fn};
        for (auto &s : live) {
            module_of_name(s.detour, below, sizeof below);
            if (s.abs && retarget(s.jmp, s.back, stub)) {
                link.jumps.push_back({s.jmp, s.back});
                logf("  linked it back in below %s's hook: %s -> %s -> the function", below, below, mod);
            } else {
                logf("  could not relink below %s's hook (its jump back is not a jmp [rip] or it changed)", below);
            }
        }
        if (off && !link.jumps.empty()) g_off_links.push_back(std::move(link));
        t.seen = 0;
        ++t.links;
        return 1;
    }
    return 0;
}

// One detour hooked on a function A and on the function B that A forwards to, keeping only one of the two
// trampolines: the other hook passes straight through to its own trampoline. Returns how many were repaired.
static int fix_double_hooks() {
    static std::map<uintptr_t, ULONGLONG> looked_rwx, looked_rx;
    bool partial;
    std::vector<Range> rs = hook_regions(PAGE_EXECUTE_READWRITE, looked_rwx, partial),
                       rx = hook_regions(PAGE_EXECUTE_READ, looked_rx, partial);
    rs.insert(rs.end(), rx.begin(), rx.end());
    auto hooks = copy_hooks(snapshot(rs));
    static std::map<std::pair<uintptr_t, uintptr_t>, bool> told;
    int fixed = 0;
    for (auto &a : hooks)
        for (auto &b : hooks) {
            if (a.detour != b.detour || a.fn == b.fn || !g_module_holds(module_base(a.fn), b.fn)) continue;
            uintptr_t dmod = module_base(a.detour);
            bool ha = g_module_holds(dmod, a.tramp), hb = g_module_holds(dmod, b.tramp);
            char dm[160], fa[160], fb[160];
            module_of_name(a.detour, dm, sizeof dm);
            where(a.fn, fa, sizeof fa);
            where(b.fn, fb, sizeof fb);
            if (ha == hb) {
                if (!told[{a.relay, b.relay}])
                    logf("%s hooks %s and %s (which the first forwards to) through one detour and keeps %s of the "
                         "two originals; left alone", dm, fa, fb, ha ? "both" : "neither");
                told[{a.relay, b.relay}] = true;
                continue;
            }
            const CopyHook &stray = ha ? b : a;
            uint64_t now = 0;
            if (copy(stray.relay + 6, &now, 8) && now == stray.tramp) continue;  // done earlier in this pass
            if (retarget(stray.relay, stray.detour, stray.tramp)) {
                logf("%s hooks %s and %s (which the first forwards to) through one detour but keeps only one "
                     "original; its hook on %s now passes straight through", dm, fa, fb, ha ? fb : fa);
                ++fixed;
            } else {
                logf("%s hooks %s and %s through one detour but keeps only one original; could not make its hook "
                     "on %s pass through", dm, fa, fb, ha ? fb : fa);
            }
        }
    return fixed;
}

// Steam's overlay DLL ---------------------------------------------------------------------------------------------
// Steam puts its gameoverlayrenderer64.dll into the game at start-up, right after the mods load (2026-11-12: a plain
// LoadLibrary with no parent module, 63 ms after the last ASI and seconds before steamclient64), even with the overlay
// switched off for the game. That DLL hooks whatever the swapchain vtable holds, so with BulkSellDonate 0.4.20 it
// hooks both BulkSellDonate's functions and dxgi's, keeps one "original" each, and the game's first draw or resize can
// loop until the stack overflows. Windows reports a DLL to registered code once it is mapped, before its start-up
// runs; its entry point is then made to return FALSE, so its start-up fails and Windows unloads it before any of its
// code has run (it has no TLS callbacks). Only that LoadLibrary fails. Achievements, cloud saves and the Steam
// connection live in steamclient64, not in it.
struct UStr { USHORT Length, MaximumLength; PWSTR Buffer; };
struct LdrLoaded { ULONG Flags; const UStr *FullDllName, *BaseDllName; PVOID DllBase; ULONG SizeOfImage; };
typedef VOID(CALLBACK *LdrNotify)(ULONG, const LdrLoaded *, PVOID);
typedef LONG(NTAPI *LdrRegister)(ULONG, LdrNotify, PVOID, PVOID *);
typedef LONG(NTAPI *LdrUnregister)(PVOID);

static std::wstring g_ini;
static bool g_block;
static PVOID g_notify_cookie;
static volatile LONG g_refusals;
static wchar_t g_refused_path[MAX_PATH];

static bool named(const UStr *s, const wchar_t *want) {
    size_t n = wcslen(want);
    return s && s->Buffer && s->Length / 2 == n && !_wcsnicmp(s->Buffer, want, n);
}

static bool overlay_block_enabled() {
    return GetPrivateProfileIntW(L"Steam", L"BlockOverlayDll", 1, g_ini.c_str()) != 0;
}

// Streamline's PC latency plugin ------------------------------------------------------------------------------------
// sl.pcl.dll 2.14.1.0 (it ships with the game) registers an ETW provider in its start-up and ends the process with
// __fastfail(5) if that provider is registered already. Streamline runs the start-up again when another mod's D3D12
// device goes away after the game's own start-up: on 2026-11-18 CaravanTrade released its probe swapchain about 5 s
// late, because PywelDominion 8.7.0 was busy with it, and two of three launches died at sl.pcl+0x3a71f. The assert's
// "mov ecx,5; int 29h" becomes a jump past the registration, so a second start-up keeps the first registration. The
// first start-up is unchanged: its handle is still 0, so it takes the normal path.
static const DWORD PCL_STAMP = 0x6A9AFD1E;
static const uint32_t PCL_CHECK = 0x3a701, PCL_FAIL = 0x3a71a, PCL_AFTER = 0x3a78a;
static const uint8_t PCL_ORIGINAL[32] = {0x48, 0x39, 0x1D, 0xB8, 0x59, 0x01, 0x00,   // cmp [handle], rbx
                                         0x48, 0x8B, 0x05, 0x99, 0x59, 0x01, 0x00,   // mov rax, [provider]
                                         0x0F, 0x10, 0x40, 0xF0, 0x0F, 0x11, 0x44, 0x24, 0x30,
                                         0x74, 0x07,                                 // je register
                                         0xB9, 0x05, 0x00, 0x00, 0x00, 0xCD, 0x29};  // mov ecx, 5; int 29h
static const uint8_t PCL_AFTER_BYTES[7] = {0x48, 0x39, 0x1D, 0x0F, 0x84, 0x01, 0x00};  // cmp [thread], rbx
static const uint8_t PCL_PATCH[7] = {0xEB, (uint8_t)(PCL_AFTER - (PCL_FAIL + 2)), 0x90, 0x90, 0x90, 0x90, 0x90};
static bool g_pcl_fix;
static volatile LONG g_pcl;  // 0 not seen yet, 1 patched, 2 was patched already, 3 another build, 4 could not write

// Runs under the loader lock too: it only checks and writes memory.
static LONG guard_pcl(uint8_t *base) {
    auto nt = (const IMAGE_NT_HEADERS64 *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    if (nt->FileHeader.TimeDateStamp != PCL_STAMP || nt->OptionalHeader.SizeOfImage < PCL_AFTER + sizeof PCL_AFTER_BYTES)
        return 3;
    uint8_t *fail = base + PCL_FAIL;
    size_t head = PCL_FAIL - PCL_CHECK;
    if (memcmp(base + PCL_CHECK, PCL_ORIGINAL, head) || memcmp(base + PCL_AFTER, PCL_AFTER_BYTES, sizeof PCL_AFTER_BYTES))
        return 3;
    if (!memcmp(fail, PCL_PATCH, sizeof PCL_PATCH)) return 2;
    if (memcmp(fail, PCL_ORIGINAL + head, sizeof PCL_PATCH)) return 3;
    DWORD old;
    if (!VirtualProtect(fail, sizeof PCL_PATCH, PAGE_EXECUTE_READWRITE, &old)) return 4;
    memcpy(fail, PCL_PATCH, sizeof PCL_PATCH);
    VirtualProtect(fail, sizeof PCL_PATCH, old, &old);
    FlushInstructionCache(GetCurrentProcess(), fail, sizeof PCL_PATCH);
    return 1;
}

// Logs the outcome once; patches from here only if sl.pcl.dll was mapped before the notification was in place, or
// Windows would not report DLL loads.
static void report_pcl(bool first) {
    static bool told;
    if (!g_pcl_fix || told) return;
    if (!g_pcl && (first || !g_notify_cookie))
        if (HMODULE m = GetModuleHandleW(L"sl.pcl.dll")) InterlockedExchange(&g_pcl, guard_pcl((uint8_t *)m));
    switch (g_pcl) {
    case 0: return;
    case 1: logf("sl.pcl.dll (Streamline PC latency 2.14.1.0): a second start-up now keeps its first registration "
                 "instead of stopping the game"); break;
    case 2: logf("sl.pcl.dll was patched already"); break;
    case 3: logf("sl.pcl.dll is not the build this fix was made for; left as it is"); break;
    default: logf("sl.pcl.dll could not be written to; left as it is"); break;
    }
    told = true;
}

// Rest Anywhere's field clock hook --------------------------------------------------------------------------------
// RestAnywhere 1.1.9 finds the game's field clock getter (game+0x231BE00 in 2.05.01) by its first bytes and hooks it
// with an installer that refuses a function already starting with a jump. PywelRealEstate 1.3.2 hooks that getter
// first (2026-11-25: 7 s after Rest Anywhere loaded), so Rest Anywhere found nothing for 4 min and switched resting
// off. Rest Anywhere has a second installer that chains onto another mod's jump (its request sender hook takes it when
// HuntersGrip is there first). Its pattern for older game builds (no hit since 2.05) becomes the current one with that
// jump in place of the first instruction, and its call to the first installer goes through a stub in its own int3
// padding that takes the chaining one when the getter starts with a jump. With the getter unhooked it is found and
// hooked as before. Patched as Windows reports the module, before its start-up runs: its search thread is not running.
static const DWORD RA_STAMP = 0x6B05544B;
static const uint32_t RA_PATTERN = 0x85dc0, RA_CALL = 0x2996, RA_STUB = 0x1181, RA_PLAIN = 0x59e0, RA_CHAIN = 0x5db0;
static const char RA_OLD[] = "48 89 5C 24 ?? 57 48 83 EC ?? 48 8B 01 48 8B FA 48 8D 54 24 ?? 48 8B D9 FF 50 ?? 0F B7 54 24 ?? "
                             "81 FA FF FF 00 00";
static const char RA_NEW[] = "E9 ?? ?? ?? ?? 57 48 83 EC ?? 48 8B 01 48 8B FA 48 8D 54 24 ?? 48 8B D9 FF 50 ?? B8 FF FF 00 00";
static const uint8_t RA_CALL_ORIGINAL[15] = {0x48, 0x8B, 0xD6,                                // mov rdx, rsi (the getter)
                                             0x48, 0x8D, 0x0D, 0x8A, 0x36, 0x08, 0x00,        // lea rcx, "field clock"
                                             0xE8, 0x45, 0x30, 0x00, 0x00};                   // call plain installer
static const size_t RA_STUB_LEN = 14, RA_PAD = 15;
static bool g_ra_fix;
static volatile LONG g_ra;  // as g_pcl

static void put_rel32(uint8_t *p, uintptr_t from_end, uintptr_t to) {
    int32_t r = (int32_t)(to - from_end);
    memcpy(p, &r, 4);
}

static bool write_code(void *at, const void *bytes, size_t n, DWORD prot) {
    DWORD old;
    if (!VirtualProtect(at, n, prot, &old)) return false;
    memcpy(at, bytes, n);
    VirtualProtect(at, n, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, n);
    return true;
}

// Runs under the loader lock too: it only checks and writes memory.
static LONG guard_ra(uint8_t *base) {
    auto nt = (const IMAGE_NT_HEADERS64 *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    if (nt->FileHeader.TimeDateStamp != RA_STAMP || nt->OptionalHeader.SizeOfImage < RA_PATTERN + sizeof RA_OLD) return 3;
    uint8_t *call = base + RA_CALL, *stub = base + RA_STUB;
    char *pat = (char *)base + RA_PATTERN;
    const size_t head = sizeof RA_CALL_ORIGINAL - 5;
    if (memcmp(call - head, RA_CALL_ORIGINAL, head) || stub[-1] != 0xC3) return 3;  // ret before the padding
    uint8_t want_stub[RA_STUB_LEN] = {0x80, 0x3A, 0xE9,  // cmp byte [rdx], 0E9h
                                      0x0F, 0x84, 0, 0, 0, 0, 0xE9};  // je chaining installer; jmp plain installer
    put_rel32(want_stub + 5, RA_STUB + 9, RA_CHAIN);
    put_rel32(want_stub + 10, RA_STUB + RA_STUB_LEN, RA_PLAIN);
    uint8_t want_call[5] = {0xE8};
    put_rel32(want_call + 1, RA_CALL + 5, RA_STUB);
    char want_pat[sizeof RA_OLD] = {};
    memcpy(want_pat, RA_NEW, sizeof RA_NEW);
    if (!memcmp(pat, want_pat, sizeof want_pat) && !memcmp(call, want_call, 5) && !memcmp(stub, want_stub, RA_STUB_LEN))
        return 2;
    bool pad = true;
    for (size_t i = 0; i < RA_PAD; ++i) pad = pad && stub[i] == 0xCC;
    if (!pad || memcmp(call, RA_CALL_ORIGINAL + head, 5) || memcmp(pat, RA_OLD, sizeof RA_OLD)) return 3;
    // The stub and the call first, so the new pattern can only ever be acted on through the stub.
    if (!write_code(stub, want_stub, RA_STUB_LEN, PAGE_EXECUTE_READWRITE) ||
        !write_code(call, want_call, 5, PAGE_EXECUTE_READWRITE) || !write_code(pat, want_pat, sizeof want_pat, PAGE_READWRITE))
        return 4;
    return 1;
}

static void report_ra(bool first) {
    static bool told;
    if (!g_ra_fix || told) return;
    if (!g_ra && (first || !g_notify_cookie))
        if (HMODULE m = GetModuleHandleW(L"RestAnywhere.asi")) InterlockedExchange(&g_ra, guard_ra((uint8_t *)m));
    switch (g_ra) {
    case 0: return;
    case 1: logf("RestAnywhere 1.1.9: its field clock hook now chains onto a hook another mod put on the clock getter "
                 "first (PywelRealEstate does), instead of finding nothing and switching resting off"); break;
    case 2: logf("RestAnywhere.asi was patched already"); break;
    case 3: logf("RestAnywhere.asi is not the 1.1.9 build this fix was made for; left as it is"); break;
    default: logf("RestAnywhere.asi could not be written to; left as it is"); break;
    }
    told = true;
}

static int hook_room_slots() {
    return std::min(std::max((int)GetPrivateProfileIntW(L"HookRoom", L"Slots", 512, g_ini.c_str()), 0), 1024);
}

// Runs under the loader lock, so no file I/O: the watch thread does the logging.
static VOID CALLBACK on_dll_loaded(ULONG reason, const LdrLoaded *d, PVOID) {
    if (reason != 1 || !d) return;
    if (g_pcl_fix && named(d->BaseDllName, L"sl.pcl.dll")) {
        InterlockedExchange(&g_pcl, guard_pcl((uint8_t *)d->DllBase));
        return;
    }
    if (g_ra_fix && named(d->BaseDllName, L"RestAnywhere.asi")) {
        InterlockedExchange(&g_ra, guard_ra((uint8_t *)d->DllBase));
        return;
    }
    if (!g_block || !named(d->BaseDllName, L"gameoverlayrenderer64.dll")) return;
    auto base = (uint8_t *)d->DllBase;
    auto nt = (IMAGE_NT_HEADERS64 *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    DWORD ep = nt->OptionalHeader.AddressOfEntryPoint;
    static const uint8_t fail[] = {0x31, 0xC0, 0xC3};  // xor eax, eax; ret: its DllMain returns FALSE
    DWORD old;
    if (!ep || !VirtualProtect(base + ep, sizeof fail, PAGE_EXECUTE_READWRITE, &old)) return;
    memcpy(base + ep, fail, sizeof fail);
    VirtualProtect(base + ep, sizeof fail, old, &old);
    FlushInstructionCache(GetCurrentProcess(), base + ep, sizeof fail);
    if (d->FullDllName && d->FullDllName->Buffer) {
        size_t n = d->FullDllName->Length / 2 < MAX_PATH ? d->FullDllName->Length / 2 : MAX_PATH - 1;
        wmemcpy(g_refused_path, d->FullDllName->Buffer, n);
        g_refused_path[n] = 0;
    }
    InterlockedIncrement(&g_refusals);
}

static void install_overlay_block() {
    g_block = overlay_block_enabled();
    g_pcl_fix = GetPrivateProfileIntW(L"Streamline", L"FixPclDoubleStart", 1, g_ini.c_str()) != 0;
    g_ra_fix = GetPrivateProfileIntW(L"RestAnywhere", L"ChainClockHook", 1, g_ini.c_str()) != 0;
    if (!g_block && !g_pcl_fix && !g_ra_fix) return;
    auto reg = (LdrRegister)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    if (reg && reg(0, on_dll_loaded, nullptr, &g_notify_cookie) < 0) g_notify_cookie = nullptr;
}

// Logs each refused start-up, and once if the overlay DLL is in the game anyway (seen on two checks in a row: a
// refused copy is still mapped for a moment while Windows unloads it).
static void report_overlay() {
    static LONG told;
    static int seen;
    if (!g_block) return;
    LONG n = g_refusals;
    if (n != told) {
        logf("kept Steam's overlay DLL out: its start-up was made to fail (%ld load(s), %ls); [Steam] "
             "BlockOverlayDll=0 in HookChainCompat.ini lets it load",
             n, g_refused_path);
        told = n;
    }
    if (GetModuleHandleW(L"gameoverlayrenderer64.dll")) {
        if (++seen == 2)
            logf("Steam's overlay DLL is in the game anyway (it loaded before HookChainCompat could stop it); its "
                 "hooks can still loop");
    } else if (seen < 2) {
        seen = 0;
    }
}

// Room for late hook code. MinHook puts a hook's trampoline in a free 64 KB slot within 1 GB of the hooked function,
// searching down from it first. The game's image is at 0x140000000 and the world load fills that whole window: on
// 2026-11-14 (2.05) 2,046 of its 2,048 MB were in use, the 49 blocks just under the image all belonged to mods that
// hook at start-up, and PywelDominion 8.0.5, which hooks the game ~1.5 min in, got none: it logged
// NATIVE_WORLD_CLOCK_HOOK_CREATE_FAILED and "[SETTLEMENT] BLOCKED hook_create" (it worked when a hole happened to be
// free). So slots right under the image are reserved at load (address space only, nothing committed) and ROOM_FREE of
// them are kept free; a taken one is replaced from the reserve.
static const uintptr_t SLOT = 0x10000, GB1 = 0x40000000;
static const size_t ROOM_FREE = 16;  // some hook libraries take one slot per hook (SpouseOverhaul's holds 9)
struct Room {
    uintptr_t lo = 0, hi = 0;           // the game's image
    std::vector<uintptr_t> pool, open;  // reserved slots (highest first), and the ones released and still free
    size_t reserved = 0;
    int taken = 0;
    bool told_empty = false;
    std::map<std::string, int> takers;
};
static Room g_room;

static void reserve_hook_room(uintptr_t lo, uintptr_t hi, int slots) {
    g_room.lo = lo;
    g_room.hi = hi;
    uintptr_t floor = hi > GB1 + SLOT ? hi - GB1 : SLOT;  // a slot at or above this is within 1 GB of all of the image
    for (uintptr_t a = (lo & ~(SLOT - 1)) - SLOT; a >= floor && (int)g_room.pool.size() < slots; a -= SLOT)
        if (VirtualAlloc((void *)a, SLOT, MEM_RESERVE, PAGE_NOACCESS) == (void *)a) g_room.pool.push_back(a);
    g_room.reserved = g_room.pool.size();
}

static bool is_free(uintptr_t a) {
    MEMORY_BASIC_INFORMATION m;
    return VirtualQuery((LPCVOID)a, &m, sizeof m) && m.State == MEM_FREE;
}

static const char *prot_word(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_EXECUTE_READWRITE: return "executable, writable";
    case PAGE_EXECUTE_READ: return "executable";
    case PAGE_READWRITE: return "read-write";
    case PAGE_READONLY: return "read-only";
    case PAGE_NOACCESS: return "no access";
    default: return "other protection";
    }
}

// Who took slot a: hook code is a private executable block with a jump (a relay) to a module outside the game.
static std::string room_taker(uintptr_t a, char *what, size_t cap) {
    MEMORY_BASIC_INFORMATION m{}, r;
    VirtualQuery((LPCVOID)a, &m, sizeof m);
    size_t size = 0;
    for (uintptr_t p = (uintptr_t)m.AllocationBase;
         VirtualQuery((LPCVOID)p, &r, sizeof r) && r.AllocationBase == m.AllocationBase && r.State != MEM_FREE;
         p += r.RegionSize)
        size += r.RegionSize;
    std::string who = "not hook code";
    if (m.State == MEM_COMMIT && m.Type == MEM_PRIVATE && (m.Protect & 0xF0) && m.RegionSize <= SLOT) {
        std::vector<uint8_t> b(m.RegionSize);
        if (copy((uintptr_t)m.BaseAddress, b.data(), b.size()))
            for (size_t o = 0; o + 14 <= b.size(); ++o) {
                if (memcmp(&b[o], JMP_RIP, 6)) continue;
                uintptr_t t = (uintptr_t)q(&b[o + 6]);
                if ((t >= g_room.lo && t < g_room.hi) || !module_base(t)) continue;
                char n[MAX_PATH];
                module_of_name(t, n, sizeof n);
                who = std::string("hook code of ") + n;
                break;
            }
    }
    snprintf(what, cap, "%s (%zu KB, %s)", who.c_str(), size / 1024,
             m.State == MEM_RESERVE ? "reserved only" : prot_word(m.Protect));
    return who;
}

// Free 64 KB-aligned starts with at least 4 KB free (what MinHook needs) within 1 GB of all game code, other than ours.
static int free_slots_near_game() {
    uintptr_t lo = g_room.hi > GB1 + SLOT ? g_room.hi - GB1 : SLOT, hi = g_room.lo + GB1;
    int n = 0;
    MEMORY_BASIC_INFORMATION m;
    for (uintptr_t a = lo; a < hi && VirtualQuery((LPCVOID)a, &m, sizeof m);) {
        uintptr_t b = (uintptr_t)m.BaseAddress, e = b + m.RegionSize;
        if (m.State == MEM_FREE)
            for (uintptr_t s = (b + SLOT - 1) & ~(SLOT - 1); s + 0x1000 <= e && s < hi; s += SLOT)
                if (s >= lo && std::find(g_room.open.begin(), g_room.open.end(), s) == g_room.open.end()) ++n;
        if (e <= a) break;
        a = e;
    }
    return n;
}

static void keep_hook_room() {
    for (size_t i = 0; i < g_room.open.size();) {
        uintptr_t a = g_room.open[i];
        if (is_free(a)) {
            ++i;
            continue;
        }
        g_room.open.erase(g_room.open.begin() + i);
        char what[MAX_PATH + 64];
        ++g_room.takers[room_taker(a, what, sizeof what)];
        ++g_room.taken;
        logf("hook room: slot 0x%llx was taken by %s; other free slots within 1 GB of the game code: %d; %zu free, %zu "
             "in reserve",
             (unsigned long long)a, what, free_slots_near_game(), g_room.open.size(), g_room.pool.size());
    }
    while (g_room.open.size() < ROOM_FREE) {
        // No two free slots side by side: each is a 64 KB hole, room for a hook block but too small for most of the
        // game's own allocations.
        auto open_at = [](uintptr_t a) { return std::find(g_room.open.begin(), g_room.open.end(), a) != g_room.open.end(); };
        auto it = std::find_if(g_room.pool.begin(), g_room.pool.end(),
                               [&](uintptr_t a) { return !open_at(a - SLOT) && !open_at(a + SLOT); });
        if (it == g_room.pool.end()) break;
        uintptr_t a = *it;
        g_room.pool.erase(it);
        if (VirtualFree((void *)a, 0, MEM_RELEASE)) g_room.open.push_back(a);
    }
    if (g_room.reserved && g_room.pool.empty() && g_room.open.size() < ROOM_FREE && !g_room.told_empty) {
        logf("hook room: the reserve is used up; %zu free slot(s) left. A larger [HookRoom] Slots in "
             "HookChainCompat.ini keeps more",
             g_room.open.size());
        g_room.told_empty = true;
    }
}

static void report_hook_room() {
    if (!g_room.reserved) return;
    std::string by;
    for (auto &t : g_room.takers) by += (by.empty() ? "" : ", ") + t.first + " " + std::to_string(t.second);
    logf("hook room: %d slot(s) taken so far%s%s%s; %zu free, %zu in reserve", g_room.taken, by.empty() ? "" : " (",
         by.c_str(), by.empty() ? "" : ")", g_room.open.size(), g_room.pool.size());
}

static DWORD WINAPI watch_thread(LPVOID) {
    logf("HookChainCompat 1.6.5 active: relinking cut-out hooks for 120 s and repairing double hooks");
    report_pcl(true);
    report_ra(true);
    if (!g_room.reserved)
        logf("hook room: none kept ([HookRoom] Slots=0, or no free address space under the game's code)");
    else
        logf("hook room: reserved %zu x 64 KB of address space at 0x%llx-0x%llx (nothing committed); %zu kept free for "
             "mods that hook the game late",
             g_room.reserved, (unsigned long long)g_room.pool.back(), (unsigned long long)(g_room.pool.front() + SLOT),
             ROOM_FREE);
    keep_hook_room();
    if (!g_block)
        logf("[Steam] BlockOverlayDll=0: Steam's overlay DLL may load (with BulkSellDonate 0.4.20 the game can hang)");
    else if (!g_notify_cookie)
        logf("Windows would not report DLL loads to HookChainCompat; Steam's overlay DLL cannot be kept out");
    else
        logf("keeping Steam's overlay DLL out: its start-up will fail when Steam puts it into the game");
    int linked = 0, slow = 0;
    for (int i = 0; i < 480; ++i) {
        report_overlay();
        report_pcl(false);
        report_ra(false);
        keep_hook_room();
        LARGE_INTEGER t0;
        double dbl = 0;
        // With Steam's overlay DLL kept out the double-hook repair is only a backstop: every 2 s is enough.
        if (!g_block || i % 8 == 0) {
            QueryPerformanceCounter(&t0);
            fix_double_hooks();
            g_double_stat.add(dbl = ms_since(t0));
        }
        QueryPerformanceCounter(&t0);
        linked += check_once();
        double rel = ms_since(t0);
        g_relink_stat.add(rel);
        if (rel + dbl > 500 && slow++ < 5)
            logf("slow check: relinking %.0f ms, double hooks %.0f ms", rel, dbl);
        Sleep(250);
    }
    logf("done relinking: linked %d cut-out hook(s) back in; %s", linked,
         g_block ? "double hooks are checked again whenever a module loads" : "still watching for double hooks every 2 s");
    logf("timing: relinking check avg %.1f ms (max %.0f) over %d checks, %d with all large regions copied; double-hook "
         "check avg %.1f ms (max %.0f) over %d; hook-table searches %d (avg %.0f ms, max %.0f)",
         g_relink_stat.avg(), g_relink_stat.max, g_relink_stat.n, g_full_looks, g_double_stat.avg(), g_double_stat.max,
         g_double_stat.n, g_entry_stat.n, g_entry_stat.avg(), g_entry_stat.max);
    report_hook_room();
    // A double-hook check copies every private code region (0.3-0.4 s); every 2 s all session it made the game stutter
    // (2026-11-14). After start-up new hook code comes with a new module, so check when one loads, unless Steam's
    // overlay DLL is allowed in (it hooks at any time).
    DWORD modules = 0;
    for (;;) {
        report_overlay();
        report_pcl(false);
        report_ra(false);
        DWORD bytes = 0;
        K32EnumProcessModules(GetCurrentProcess(), nullptr, 0, &bytes);
        if (!g_block || bytes != modules) {
            fix_double_hooks();
            modules = bytes;
        }
        // The hook room is refilled every 250 ms all session: a mod can take several slots at once (one per hook).
        for (int k = 0; k < 8; ++k) {
            keep_hook_room();
            Sleep(250);
        }
    }
}

#ifndef HCCOMPAT_TEST
BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(mod);
    wchar_t host[MAX_PATH], self[MAX_PATH];
    GetModuleFileNameW(nullptr, host, MAX_PATH);
    const wchar_t *hn = wcsrchr(host, L'\\');
    if (!hn || _wcsicmp(hn + 1, L"CrimsonDesert.exe") != 0) return TRUE;
    GetModuleFileNameW(mod, self, MAX_PATH);
    std::wstring dir = std::wstring(self).substr(0, std::wstring(self).find_last_of(L'\\') + 1);
    g_log = dir + L"HookChainCompat.log";
    g_ini = dir + L"HookChainCompat.ini";
    g_self_lo = (uintptr_t)mod;
    install_overlay_block();  // now, not in the thread: Steam puts its DLL in 63 ms after the last mod loads
    auto game = (uintptr_t)GetModuleHandleW(nullptr);
    auto nt = (const IMAGE_NT_HEADERS64 *)(game + ((const IMAGE_DOS_HEADER *)game)->e_lfanew);
    reserve_hook_room(game, game + nt->OptionalHeader.SizeOfImage, hook_room_slots());
    HANDLE h = CreateThread(nullptr, 0, watch_thread, nullptr, 0, nullptr);
    if (h) CloseHandle(h);
    return TRUE;
}
#endif
