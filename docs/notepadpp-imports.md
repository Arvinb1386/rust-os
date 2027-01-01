# Notepad++ x64 portable — PE import inventory

Binary: `build/notepadpp/extracted/notepad++.exe`

| DLL | functions | missing | builtin |
|---|---:|---:|---|
| advapi32.dll | 27 | 0 | yes |
| bcrypt.dll | 7 | 0 | yes |
| comctl32.dll | 24 | 0 | yes |
| comdlg32.dll | 2 | 0 | yes |
| crypt32.dll | 8 | 0 | yes |
| dbghelp.dll | 1 | 0 | yes |
| dwmapi.dll | 2 | 0 | yes |
| gdi32.dll | 67 | 0 | yes |
| imm32.dll | 9 | 0 | yes |
| kernel32.dll | 197 | 0 | yes |
| msimg32.dll | 1 | 0 | yes |
| ole32.dll | 14 | 0 | yes |
| oleaut32.dll | 2 | 0 | yes |
| sensapi.dll | 2 | 0 | yes |
| shell32.dll | 12 | 0 | yes |
| shlwapi.dll | 18 | 0 | yes |
| user32.dll | 219 | 0 | yes |
| uxtheme.dll | 16 | 0 | yes |
| version.dll | 3 | 0 | yes |
| wininet.dll | 1 | 0 | yes |
| wintrust.dll | 1 | 0 | yes |

Total imports: 633; missing/unimplemented: 0

## advapi32.dll

- imported: 27, implemented: 27, missing: 0
- missing: (none)

## bcrypt.dll

- imported: 7, implemented: 7, missing: 0
- missing: (none)

## comctl32.dll

- imported: 24, implemented: 17, missing: 0
- by ordinal: `#17` -> `InitCommonControls`, `#345` -> `#345`, `#381` -> `#381`, `#410` -> `SetWindowSubclass`, `#411` -> `GetWindowSubclass`, `#412` -> `RemoveWindowSubclass`, `#413` -> `DefSubclassProc`
- missing: (none)

## comdlg32.dll

- imported: 2, implemented: 2, missing: 0
- missing: (none)

## crypt32.dll

- imported: 8, implemented: 8, missing: 0
- missing: (none)

## dbghelp.dll

- imported: 1, implemented: 1, missing: 0
- missing: (none)

## dwmapi.dll

- imported: 2, implemented: 2, missing: 0
- missing: (none)

## gdi32.dll

- imported: 67, implemented: 67, missing: 0
- missing: (none)

## imm32.dll

- imported: 9, implemented: 9, missing: 0
- missing: (none)

## kernel32.dll

- imported: 197, implemented: 197, missing: 0
- missing: (none)

## msimg32.dll

- imported: 1, implemented: 1, missing: 0
- missing: (none)

## ole32.dll

- imported: 14, implemented: 14, missing: 0
- missing: (none)

## oleaut32.dll

- imported: 2, implemented: 0, missing: 0
- by ordinal: `#4` -> `SysAllocStringLen`, `#6` -> `SysFreeString`
- missing: (none)

## sensapi.dll

- imported: 2, implemented: 2, missing: 0
- missing: (none)

## shell32.dll

- imported: 12, implemented: 11, missing: 0
- by ordinal: `#165` -> `SHAddFromPropSheetExtArray`
- missing: (none)

## shlwapi.dll

- imported: 18, implemented: 18, missing: 0
- missing: (none)

## user32.dll

- imported: 219, implemented: 219, missing: 0
- missing: (none)

## uxtheme.dll

- imported: 16, implemented: 16, missing: 0
- missing: (none)

## version.dll

- imported: 3, implemented: 3, missing: 0
- missing: (none)

## wininet.dll

- imported: 1, implemented: 1, missing: 0
- missing: (none)

## wintrust.dll

- imported: 1, implemented: 1, missing: 0
- missing: (none)

