# HookChainCompat

Repairs Crimson Desert mods that silently stop working because another mod hooked the same function.

Most Crimson Desert mods are `.asi` DLLs, and each one carries its own copy of
[MinHook](https://github.com/TsudaKageyu/minhook). Several of them hook the same DirectX functions
at start-up. MinHook creates a hook in two steps: it copies the function's first bytes into a
trampoline, then later writes its jump over the function. When two mods hook one function at the
same moment, both build on the same bytes, and the later jump cuts the earlier hook out of the
chain. Neither mod reports an error. The cut-out mod's code simply never runs: its menu doesn't
open, or its feature does nothing.

HookChainCompat loads as one more `.asi`. It finds those cut-out hooks in the running process and
links them back in:

```text
15:54:42 CatfishColorMenu.asi's hook on dxgi.dll+0x2c160 (detour CatfishColorMenu.asi+0x5400) was cut out: 3 other hook(s) copied the same first bytes of it and the later one's jump replaced it
15:54:42   linked it back in below RestAnywhere.asi's hook: RestAnywhere.asi -> CatfishColorMenu.asi -> the function
```

## What it fixes

- **Cut-out hooks.** For the first 120 s, every 250 ms, it relinks any MinHook hook that its own
  mod still has switched on but that nothing leads to any more.
- **Double hooks.** When one detour hooks both a function and the function it forwards to, but keeps
  only one "original" pointer, calls loop until the stack overflows (the game hung at start-up). The
  hook whose original pointer isn't kept is pointed straight at its trampoline, so the detour runs once.
- **Steam's overlay DLL.** Steam injects `gameoverlayrenderer64.dll` even with the overlay off, and
  its hooks caused that loop. A loader notification makes the DLL's start-up fail before any of its
  code runs (switch: `[Steam] BlockOverlayDll`).
- **Hook room.** MinHook needs a free 64 KB slot within 1 GB of the hooked code, and the game fills
  that window by the time the world loads, so mods that hook late failed. It reserves address space
  under the game at start-up and keeps 16 slots free (`[HookRoom] Slots`).
- Two fixes for one exact build each, NVIDIA Streamline's `sl.pcl.dll` 2.14.1.0 (a second start-up
  ended the game) and RestAnywhere 1.1.9 (its clock hook failed when another mod hooked first). Any
  other build is left alone and the log says so.

## How relinking works

A MinHook slot holds a trampoline (`jmp [rip+0]; dq next`) and right after it a relay
(`jmp [rip+0]; dq detour`). When mods A and B both built on the same `next` (T) and B's jump won:

```text
before:  function -> B's relay -> B's detour -> B's trampoline -> T        A's relay: nothing leads here
after:   function -> B's relay -> B's detour -> B's trampoline -> A's relay -> A's detour -> A's trampoline -> T
```

A hook counts as cut out only when all of these hold:

- its entry in its own mod's MinHook table says it is enabled;
- no function, trampoline or relay jumps to its relay;
- no other mod's data points at its relay or detour (a mod that re-stacks itself keeps such a pointer).

A hook must look cut out on two checks in a row, and each check makes at most one link. That way every
link sees the result of the last one. A link is a single atomic 8-byte write of a jump target, and a
link that would close a loop is refused. Mods that repair their own hooks are left to do it. If a
mod later switches the hook on itself, the link is taken out again. If the race hit a function
nothing had hooked yet, both trampolines hold copied code. The link then goes through a small stub
that undoes what the copied code did, when that is only pushes, `sub rsp` and stores into the
caller's home space.

## Field data

`docs/field-log.txt` is the unedited log of every launch on one heavily modded install (65 launches
from 2026-11-10 to 2026-12-01; the log names 41 different `.asi` mods). `python tools/log_stats.py docs/field-log.txt` prints:

| Measure | Value |
| --- | --- |
| Cut-out hooks linked back in | 176 |
| Double-hook repairs | 11 |
| Launches with Steam's overlay DLL kept out | 60 of 60 since the block was added (1.3.0) |
| Relinking check, median of per-launch averages | 233.6 ms before 1.3.3, 143.9 ms from 1.3.3 on |

Version 1.3.3 copies private code regions larger than 64 KB only when first seen and once a minute.
On 2026-11-14 every check copied 167 MB, while all 568 relay jumps sat in 63 regions of 64 KB or less.

## Install

You need an ASI loader. Build (below), then copy `out\HookChainCompat.asi` and
`out\HookChainCompat.ini` next to the game's other `.asi` mods. Everything it does is logged to
`HookChainCompat.log` beside it. It changes no game or mod files, only memory in the running game.

## Limits

- Crimson Desert only: it stays inactive in any other process.
- It understands x64 MinHook slots and tables only. Other hooking libraries are invisible to it.
- Relinking runs for the first 120 s. Double hooks are checked again whenever a module loads.
- The Streamline and RestAnywhere fixes match one build each by timestamp and bytes. RestAnywhere has
  since moved past 1.1.9, so that fix is now inactive.

## Development

```bat
build.cmd test
```

This needs Visual Studio 2022 or later with the C++ x64 tools; `build.cmd` finds them through vswhere.
The tests build real MinHook-shaped slots, tables and copied-code trampolines in executable memory
in the test process. They run the checks over them and call through the result, counting how often
each detour runs. That's 113 checks. Two of them compare against the game's own `sl.pcl.dll` and
`RestAnywhere.asi`, which can't be shipped here: set `HCC_GAME_BIN64` to the game's `bin64` folder
to run them. Otherwise they print `[skip]`.

No MinHook code is included; HookChainCompat reads MinHook's in-memory layout. The mods named here
are other authors' work.

## License

MIT
