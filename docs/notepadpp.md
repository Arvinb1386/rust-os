# Notepad++ x64 on Rust OS — Win32 compatibility push

Real-app compatibility test: Notepad++ 8.9.9.1 (official x64 portable zip) running as a
ring-3 task under Rust OS's Win32 compatibility layer.

## Tooling

- `scripts/fetch_notepadpp.py` — downloads the official portable zip into
  `build/notepadpp/` (cached, never committed) and extracts it.
- `scripts/pe_imports.py` — parses the PE32+ import tables of `notepad++.exe`, diffs
  every imported function against the kernel stub tables (`StubDef` + `sd(...)`
  entries under `src/win32/`), and writes `docs/notepadpp-imports.md`.
- `scripts/smoke_test.py` stages the cached tree at `/apps/notepadpp` on the smoke
  disk (re-signed with the dev key) and `--only-notepadpp` runs just the app check
  (`smoke_only=notepadpp` on the kernel cmdline).

## Import inventory

`notepad++.exe` (8.6 MB image, statically linked CRT + Scintilla) imports
**633 functions across 21 DLLs**. At the start of this work 471 of them were missing;
after this change the import binder resolves all 633 (see
`docs/notepadpp-imports.md`).

## What was added

- **Relocated stub layout** (`src/win32/stubs.rs`): every builtin DLL stub table now
  owns a 64 KiB (16-page) block inside the `0x6E00_0000` stub region, plus two new
  blocks for the extra DLLs (`EXTRA_STUB_BASE`). Kernel32 was already filling its two
  pages.
- **New DLLs registered as builtins** (`src/win32/dll.rs`, `api.rs`): `comdlg32`,
  `shlwapi`, `uxtheme`, `version`, `dwmapi`, `imm32`, `dbghelp`, `msimg32`, `sensapi`,
  `wininet`, `wintrust`; by-ordinal imports for `comctl32`/`oleaut32`/`shell32` are
  resolved through `stubs::ordinal_lookup`.
- **`src/win32/extras.rs`** (new, ~3.6k lines): one stub table + dispatcher for the
  additional entry points of kernel32/user32/gdi32/advapi32/comctl32/shell32/ole32/
  crypt32 and the helper DLLs above. Real behaviour includes:
  - `MultiByteToWideChar` / `WideCharToMultiByte`, `LCMapStringW/A/Ex`,
    `CompareStringW/Ex/Ordinal`, `GetStringType*`, CP info / locale basics;
  - local time (`SYSTEMTIME`), `GetDateFormat*` / `GetTimeFormat*`,
    `FileTimeToSystemTime` / `FileTimeToLocalFileTime`, `GetVersionExW`;
  - wide-string file APIs (`CreateDirectoryW`, `DeleteFileW`, `GetFileAttributesW/ExW`,
    `FindFirstFileW/ExW`, `MoveFileExW`, `CopyFileW`, `GetCurrentDirectoryW`,
    `SetCurrentDirectoryW`, `GetFullPathNameW`, `GetLongPathNameW`, `GetTempPathW`,
    `GetFileSizeEx`, `SetFilePointerEx`, `GetDiskFreeSpaceExW`), environment block;
  - `shlwapi` path functions (`PathRemoveFileSpecW`, `PathAppendW`, `PathCombineW`,
    `PathFindFileNameW`, `PathFindExtensionW`, `PathStripPathW`, `PathIsRelativeW`,
    `PathMatchSpecW`, `StrStrIW`, colour HLS helpers) and `PathFileExistsW`;
  - `comdlg32` (`GetOpenFileNameW`/`GetSaveFileNameW`/`ChooseFontW`/`ChooseColorW`/
    `PrintDlgW`), `uxtheme` no-ops, `version` (returns 0), `dwmapi`
    (`DwmGetColorizationColor`), `imm32`, `dbghelp!ImageNtHeader`;
  - user32 extras: window styles (`Get/SetWindowLongPtrW` incl. `GWLP_USERDATA`),
    properties (`SetPropW`/`GetPropW`/`RemovePropW`), timers (`SetTimer`/`KillTimer`
    feeding `WM_TIMER` into the message queue), capture, `GetSysColor(Brush)`,
    `GetClassNameW`, `FindWindow(W/ExW)`, enum/window/rect helpers, clipboard
    requests, monitor/work-area queries, `MapWindowPoints`, `WindowFromPoint` family;
  - gdi32 extras: fonts (`CreateFontIndirectW`/`CreateFontW`/`GetObjectW`), text
    metrics and extents (`GetTextMetricsW`, `GetTextExtentPoint32W`,
    `GetTextExtentExPoint*`, `ExtTextOutW`), `GetDeviceCaps`, regions/pens/bitmaps
    as handles.
- **Custom child window classes** (`src/win32/gui.rs`): `CreateWindowExW` with
  `WS_CHILD` and an application-registered class (e.g. `"Scintilla"`) now creates a
  backed child window with its own surface instead of failing with
  `ERROR_CLASS_DOES_NOT_EXIST`.
- **Runtime fixes found along the way**
  - `src/cpu.rs`: enable `CR4.OSFXSR`/`OSXMMEXCPT` — MSVC's `memset`/`memcpy` use
    SSE2 (`movq xmm0, r11`), which raised `#UD` without them.
  - `src/program.rs`: PE entries start with `rsp % 16 == 8` (Windows x64 ABI), which
    MSVC's aligned (`movaps`) stack slots depend on.
  - `src/win_abi.rs`: TLS directory parsing read `SizeOfZeroFill` as 8 bytes (it is a
    4-byte field) and `GetModuleFileName`/`GetCommandLine` now report drive-letter
    Windows paths (`C:\apps\...`) instead of boot-volume paths.
  - `src/win32/thread.rs`: `CreateThread` took `lpStartAddress`/`lpParameter`/
    `lpCreateFlags`/`lpThreadId` from the wrong argument slots.
  - `src/task/win_sync.rs`: the critical-section table was 32 entries and silently
    deadlocked on exhaustion; now 256 entries with an untracked fallback.
  - `src/window.rs`: window-table limits raised (16 total / 6 per task) and a small
    record of created window titles for headless checks.

## How far Notepad++ gets (local UEFI run, `smoke_only=notepadpp`)

1. Loads the 8.6 MB PE32+ image, binds all 633 imports, runs the static CRT init
   (~13k Win32 calls: heap, locale, command line, environment, TLS).
2. Reads its configuration directory, copies/loads `langs.xml` / model XMLs.
3. Initialises GDI objects, dark-mode colours, DPI metrics (~42k Win32 calls).
4. Registers its `"Notepad++"` window class and creates its main window
   (`CreateWindowExW`, style `0x2cf0000`).
5. **Then exits with an unhandled access violation** inside
   `Notepad_plus_Window::init` → `staticCheckMenuAndTB()` (dereferences a null
   Scintilla view/gateway pointer, `mov 0x28(%rcx)` with `rcx = 0` at
   `0x140003bd4`). The window closes again when the task dies, so the smoke check
   reports:

   `SMOKE: notepadpp SKIP reason=window-closed-before-stable phase=created-then-exited windows_created=[Notepad++[320x200]] ...`

The import surface is complete; the remaining blocker is behavioural (the app
expects a live Scintilla view object during its window-init path and the C++
exception it raises is not unwound by the current SEH dispatcher).

## Verification

`python scripts/build_iso.py --fast` then
`python scripts/smoke_test.py --mode both --skip-build` runs the full suite
(UEFI + BIOS) with `fail=0`; the Notepad++ check reports the progress line above
instead of failing the suite.

## Round 2 — the window stays up (RUST-38)

The access violation in `staticCheckMenuAndTB()` was a Win32 semantics gap, not a
Scintilla one: **`CreateWindowExW` never delivered `WM_NCCREATE` / `WM_CREATE`**.
Notepad++ builds its whole editor inside `WM_CREATE` (`Notepad_plus::init` sets
`_pEditView` and creates the Scintilla views, tab bar, toolbars and dock
containers), so the main window came back with a null view pointer.

Fixes in this round:

- **Synchronous create messages** (`src/win32/gui.rs`): `CreateWindowEx` now
  redirects into the new window's procedure for `WM_NCCREATE` (with a real
  `CREATESTRUCTW`, `lpCreateParams` = the app's `this`) and then `WM_CREATE`,
  regaining control through a new `CREATE_RET_TRAMPOLINE`
  (`stubs.rs`, `id::CREATE_RET_TRAMPOLINE` → `uid::CREATE_STEP`). Returning
  `FALSE` from `WM_NCCREATE` or `-1` from `WM_CREATE` destroys the window and
  makes `CreateWindowEx` return `NULL`, as on Windows.
- **Scintilla editor control** (`src/win32/sci.rs`, `WKind::SciChild`): the
  `"Scintilla"` class is served by the kernel — a per-window document (text,
  caret, anchor, read-only, colours), the `SCI_*` message subset Notepad++ uses
  (`SCI_SETTEXT/GETTEXT/GETLENGTH/GETCURRENTPOS/SETSEL/GETLINECOUNT/…`), a
  keyboard path (`WM_CHAR` → typing/backspace) and a direct-call entry point
  (`SCI_GETDIRECTFUNCTION` returns a stub that re-enters the same handler), so
  `_pScintillaFunc(...)` calls work. The compositor paints the text and the
  caret inside the parent window (`draw_sci`).
- **Common controls** (`WKind::Blank`): `SysTabControl32`, `tooltips_class32`,
  `ToolbarWindow32`, `ReBarWindow32`, `SysListView32`, `msctls_statusbar32`, …
  are creatable child windows instead of `ERROR_CLASS_DOES_NOT_EXIST` (N++ threw
  `TabBarPlus::init : CreateWindowEx() function return null` without them).
- **`LoadIconWithScaleDown`** (comctl32 ordinal 381) fills the `HICON` out
  parameter and returns `S_OK`; previously it returned `S_OK` without writing,
  which made N++ pop the "IconList::addIcon : LoadIcon() function return null"
  box and block on it.
- **`CreateDialogParamW` / `CreateDialogIndirectParamW`** create a modeless
  dialog window (template-decoded when given a pointer) instead of returning
  `NULL`, so the docking panels do not raise "CreateDialogParam() return NULL".
- Custom child windows (`Splitter`, `splitterContainer`, …) no longer allocate a
  compositor surface of their own; parents may be non-top-level windows
  (`can_parent`), and the kernel window table was raised to 24 windows / 12 per
  task so dialogs fit.
- **Smoke check semantics** (`src/selftest/win32.rs`): `SMOKE: notepadpp PASS`
  now requires the process to stay alive **and** keep its window for ≥3 s after
  startup (`stable_ms=`), otherwise the check fails with
  `reason=exited-after-window` / `window-disappeared`. `smoke_hold=<sec>`
  prolongs the hold for screenshots; a `SMOKE: notepadpp HOLD` marker is printed
  when the window is first up.

Screenshots: `scripts/screenshot_notepadpp.py` (smoke boot + `screendump`) and
`scripts/desktop_notepadpp.py` (real desktop with a `notepadpp` service entry).
Both write PNGs; the desktop run shows the Notepad++ window with its title bar
and the editor area plus the docking dialogs the app creates.

### Still open

1. **C++ exception catch** (`__CxxFrameHandler3`): a thrown `std::runtime_error`
   still terminates the process (the two user-mode handlers are called and both
   answer `ExceptionContinueSearch`; the kernel then has no catch path of its
   own). Notepad++ only stops throwing now because the startup path is complete;
   any later throw is fatal.
2. The **menu bar** is not drawn: N++ loads `IDR_M30_MENU` from its PE resource
   section via the class `lpszMenuName`; menu resources are not decoded yet.
3. Toolbars/status bar are created as blank child windows and dialogs show as
   separate compositor windows rather than docking panels inside the frame.
4. Scintilla styling (lexers, fonts, selection colours) and mouse/keyboard focus
   routing are minimal: text, caret and typing work, rich rendering does not.

## Desktop boot freeze with Notepad++ as a service (RUST-43)

Symptom reported from a real VirtualBox desktop: with `/etc/services` containing
`notepadpp /apps/notepadpp/notepad++.exe` the machine froze on the boot splash
("Launching desktop..."), while `idle /bin/idle` alone booted to the desktop.

Root cause: the kernel main context (which runs the compositor loop) and ring-3
syscalls both touch the same kernel spinlocks, and most of them (`disk::DISKS`,
`net::NET`, the NIC locks, `console::CONSOLE`, the `sync::Mutex` users and the TLS
config cell) did **not** disable interrupts while held. A timer tick can preempt
the kernel main loop in the middle of such a critical section and switch to a
ring-3 task; that task's syscall enters through an interrupt gate, so it runs with
`IF = 0`, spins on the same lock and can never be preempted, while the preempted
holder (parked in the scheduler) can only resume from a timer tick. When
Notepad++ loads its 8.6 MB image via syscalls while the desktop is still doing
FAT32 I/O, the two paths collide and the machine locks up.

Fix: all kernel spinlocks now save/restore RFLAGS with `cli` (`sync::IrqSpin` /
`sync::Mutex` / `task::IrqLock`); `disk::DiskLock`, `net::NetLock`, the e1000/pcnet/
rtl8139/virtio-net locks, `console::SpinLock` and the TLS config cell were replaced
by `IrqSpin` and the `spin::Mutex` users by the IRQ-safe `sync::Mutex`.
