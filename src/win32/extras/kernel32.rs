//! Extra kernel32 entry points for the extra Win32 stub dispatch table.

use super::*;

// --- kernel32 extras ------------------------------------------------------------

fn wide_to_console(buf: u64, len: u64) -> u64 {
    let units = read_wide_units(buf, len as i32, 32768).unwrap_or_default();
    let text = String::from_utf16_lossy(&units);
    let bytes = text.as_bytes();
    api::write_console_bytes(bytes);
    units.len() as u64
}

fn expand_env_w(src: u64) -> Option<String> {
    let s = wstr(src, 4096)?;
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = (i + 1..chars.len()).find(|&j| chars[j] == '%') {
                let name: String = chars[i + 1..end].iter().collect();
                if let Some(val) = api::env_value(&name) {
                    out.push_str(val);
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    Some(out)
}

pub(super) fn kernel32_dispatch(id: u32, frame: &InterruptFrame, a: &[u64; 4]) -> Option<u64> {
    use eid::*;
    let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
    let pid = task::current_id();
    let v: u64 = match id {
        K_ACQUIRESRWLOCKEXCLUSIVE | K_RELEASESRWLOCKEXCLUSIVE | K_SLEEPCONDITIONVARIABLESRW => {
            if id == K_SLEEPCONDITIONVARIABLESRW {
                api::dispatch_sleep_pub(a1 as u32 as u64);
            }
            0
        }
        K_TRYACQUIRESRWLOCKEXCLUSIVE => 1,
        K_AREFILEAPISANSI => 1,
        K_CANCELIO => 1,
        K_CLOSETHREADPOOLWORK | K_SUBMITTHREADPOOLWORK => 0,
        K_CREATETHREADPOOLWORK => 0x7A00,
        K_COMPAREFILETIME => {
            let x = read_i64_ptr(a0).unwrap_or(0);
            let y = read_i64_ptr(a1).unwrap_or(0);
            (x.cmp(&y) as i64 as u64) as u64
        }
        K_COMPARESTRINGEX => {
            let flags = a1 as u32;
            compare_string(flags, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32)
        }
        K_COMPARESTRINGORDINAL => {
            let flags = if arg(frame, 4) != 0 { 1 } else { 0 };
            compare_string(flags, a0, a1 as i32, a2, a3 as i32)
        }
        K_COMPARESTRINGW => compare_string(a1 as u32, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32),
        K_COPYFILEW | K_COPYFILEEXW => crate::win32::fs::copy_file_w(a0, a1),
        K_CREATEFILEMAPPINGW | K_OPENFILEMAPPINGW | K_MAPVIEWOFFILE | K_UNMAPVIEWOFFILE => 0,
        K_CREATEMUTEXW => EXTRA.with(|e| {
            e.mutex_seq = e.mutex_seq.wrapping_add(1);
            0x0004_D000u64 + (e.mutex_seq as u64 & 0xFFF)
        }),
        K_RELEASEMUTEX => 1,
        K_CREATETOOLHELP32SNAPSHOT => u64::MAX,
        K_DECODEPOINTER | K_ENCODEPOINTER => a0,
        K_ENUMSYSTEMLOCALESW => 1,
        K_EXPANDENVIRONMENTSTRINGSW => {
            let Some(s) = expand_env_w(a0) else { return Some(0); };
            let need = s.chars().count() + 1;
            if a1 == 0 || (a2 as usize) < need {
                return Some(need as u64);
            }
            api::wr_wide(a1, a2 as usize, &s);
            need as u64
        }
        K_FILETIMETOLOCALFILETIME => {
            if a0 != 0 && a1 != 0 {
                if let Some(ft) = read_i64_ptr(a0) {
                    api::wr_bytes(a1, &ft.to_le_bytes());
                }
            }
            1
        }
        K_FILETIMETOSYSTEMTIME => {
            let Some(ft) = read_i64_ptr(a0) else { return Some(0); };
            let unix = ((ft / 10_000_000) - 11_644_473_600).max(0) as u64;
            let st = unix_to_systemtime(unix);
            write_systemtime(a1, &st) as u64
        }
        K_FINDFIRSTFILEW | K_FINDFIRSTFILEEXW => {
            crate::win32::fs::find_first_file_w(a0, a1)
        }
        K_FINDNEXTFILEW => crate::win32::fs::find_next_file_a(a0, a1),
        K_FINDFIRSTSTREAMW => u64::MAX,
        K_FINDRESOURCEW | K_LOADRESOURCE | K_LOCKRESOURCE | K_SIZEOFRESOURCE => 0,
        K_FORMATMESSAGEA | K_FORMATMESSAGEW => {
            api::set_last_error(317);
            0
        }
        K_FREEENVIRONMENTSTRINGSW => 1,
        K_FREELIBRARYANDEXITTHREAD => {
            crate::win32::dll::free_library(pid, a0).ok();
            0
        }
        K_FREELIBRARYWHENCALLBACKRETURNS => 0,
        K_GETAPPLICATIONRESTARTSETTINGS => 0,
        K_GETCPINFO => {
            let mut b = [0u8; 20];
            b[0..4].copy_from_slice(&1u32.to_le_bytes());
            b[4] = b'?';
            if a1 != 0 {
                api::wr_bytes(a1, &b);
            }
            1
        }
        K_GETCONSOLEOUTPUTCP => 437,
        K_GETCURRENTDIRECTORYW => crate::win32::fs::get_current_directory_w(a0, a1),
        K_GETDATEFORMATW | K_GETDATEFORMATEX => {
            let Some(st) = systemtime_from_mem(a2) else { return Some(0); };
            let out = if id == K_GETDATEFORMATEX { a3 } else { a3 };
            let s = format_datetime(&st, true);
            let need = s.chars().count() + 1;
            if out == 0 || (arg(frame, 5) as usize) < need {
                return Some(need as u64);
            }
            api::wr_wide(out, arg(frame, 5) as usize, &s);
            need as u64
        }
        K_GETDISKFREESPACEEXW => {
            crate::win32::fs::disk_free_space_ex_w(a0, a1, a2, arg(frame, 4))
        }
        K_GETENVIRONMENTSTRINGSW => {
            let mut units: Vec<u16> = Vec::new();
            for (k, v) in api::env_list() {
                for ch in format!("{}={}", k, v).encode_utf16() {
                    units.push(ch);
                }
                units.push(0);
            }
            units.push(0);
            let bytes_len = units.len() * 2;
            let ptr = api::heap_alloc(bytes_len as u64 + 8);
            if ptr == 0 {
                return Some(0);
            }
            for (i, u) in units.iter().enumerate() {
                api::wr_bytes(ptr + (i as u64) * 2, &u.to_le_bytes());
            }
            ptr
        }
        K_GETFILEATTRIBUTESEXW => crate::win32::fs::get_file_attributes_ex_w(a0, a1 as u32, a2),
        K_GETFILEATTRIBUTESW => crate::win32::fs::get_file_attributes_w(a0),
        K_GETFILEINFORMATIONBYHANDLEEX => {
            if a2 != 0 && a1 > 0 {
                let z = vec![0u8; (a1 as usize).min(256)];
                api::wr_bytes(a2, &z);
            }
            1
        }
        K_GETFILESIZEEX => crate::win32::fs::get_file_size_ex(a0, a1),
        K_GETFINALPATHNAMEBYHANDLEW => crate::win32::fs::get_final_path_name_by_handle_w(a0, a1, a2),
        K_GETFULLPATHNAMEW => crate::win32::fs::get_full_path_name_w(a0, a1, a2, a3),
        K_GETLOCALTIME => {
            let st = unix_to_systemtime(crate::rtc::unix_timestamp());
            write_systemtime(a0, &st) as u64
        }
        K_GETLOCALEINFOA | K_GETLOCALEINFOEX | K_GETLOCALEINFOW => {
            api::set_last_error(87);
            0
        }
        K_GETLONGPATHNAMEW => crate::win32::fs::get_long_path_name_w(a0, a1, a2),
        K_GETMODULEFILENAMEW => {
            let max = a2 as usize;
            let mut b = [0u8; 8];
            if !api::rd_bytes(crate::win_abi::PEB_ADDR + crate::win_abi::PEB_OFF_MODULE_PATH_W as u64, &mut b) {
                return Some(0);
            }
            let ptr = u64::from_le_bytes(b);
            let Some(path) = wstr(ptr, 512) else {
                api::set_last_error(126);
                return Some(0);
            };
            if max == 0 || a1 == 0 {
                api::set_last_error(122);
                return Some(0);
            }
            api::wr_wide(a1, max, &path);

            api::wide_units(&path) as u64
        }
        K_GETMODULEHANDLEEXW => {
            let base = if a1 == 0 {
                api::image_base()
            } else {
                match wstr(a1, 256) {
                    Some(name) => {
                        if let Some(b) = crate::win32::dll::builtin_base(&name) {
                            b
                        } else if let Some(b) = crate::win32::dll::find_module(pid, &name) {
                            b
                        } else {
                            0
                        }
                    }
                    None => 0,
                }
            };
            if base == 0 {
                api::set_last_error(126);
                return Some(0);
            }
            if a2 != 0 {
                api::wr_bytes(a2, &base.to_le_bytes());
            }
            1
        }
        K_GETNATIVESYSTEMINFO => system_info(a0),
        K_GETOEMCP => 437,
        K_GETPRODUCTINFO => {
            if a3 != 0 {
                api::wr_u32(a3, 1);
            }
            1
        }
        K_GETSTARTUPINFOW => {
            let mut si = [0u8; 104];
            si[0..4].copy_from_slice(&104u32.to_le_bytes());
            api::wr_bytes(a0, &si);
            0
        }
        K_GETSTRINGTYPEW | K_GETSTRINGTYPEEXW | K_GETSTRINGTYPEEXA => {
            let dst = if id == K_GETSTRINGTYPEEXA {
                arg(frame, 5)
            } else if id == K_GETSTRINGTYPEEXW {
                arg(frame, 5)
            } else {
                a2
            };
            let count = if id == K_GETSTRINGTYPEW { a1 as usize } else { a2 as usize };
            if dst != 0 {
                let z = vec![0u8; count.min(4096) * 2];
                api::wr_bytes(dst, &z);
            }
            1
        }
        K_GETTEMPPATHW => crate::win32::fs::get_temp_path_w(a0, a1),
        K_GETTIMEFORMATW | K_GETTIMEFORMATEX => {
            let Some(st) = systemtime_from_mem(a2) else { return Some(0); };
            let s = format_datetime(&st, false);
            let need = s.chars().count() + 1;
            let cap = arg(frame, 5) as usize;
            if a3 == 0 || cap < need {
                return Some(need as u64);
            }
            api::wr_wide(a3, cap, &s);
            need as u64
        }
        K_GETTIMEZONEINFORMATION => {
            if a0 != 0 {
                let mut raw = [0u8; 172];
                for (i, ch) in "UTC".encode_utf16().enumerate() {
                    raw[4 + i * 2..4 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
                }
                api::wr_bytes(a0, &raw);
            }
            0
        }
        K_GETUSERDEFAULTLCID => 0x0409,
        K_GETVERSIONEXW => {
            let size = api::rd_u32(a0).unwrap_or(284) as usize;
            let mut b = vec![0u8; size.clamp(148, 284)];
            b[0..4].copy_from_slice(&(size as u32).to_le_bytes());
            b[4..8].copy_from_slice(&10u32.to_le_bytes());
            b[8..12].copy_from_slice(&0u32.to_le_bytes());
            b[12..16].copy_from_slice(&19045u32.to_le_bytes());
            b[16..20].copy_from_slice(&2u32.to_le_bytes());
            if b.len() >= 284 {
                b[276..278].copy_from_slice(&0u16.to_le_bytes());
                b[280..284].copy_from_slice(&1u32.to_le_bytes());
            }
            api::wr_bytes(a0, &b);
            1
        }
        K_GLOBALALLOC => api::heap_alloc(a1.max(1)),
        K_GLOBALFREE => api::heap_free(a0),
        K_GLOBALLOCK => a0,
        K_GLOBALSIZE => api::heap_alloc_size(a0).unwrap_or(0),
        K_GLOBALUNLOCK => 0,
        K_HEAPSIZE => api::heap_alloc_size(a0).unwrap_or(0),
        K_INITONCEBEGININITIALIZE => {
            let state = api::rd_u32(a0).unwrap_or(0);
            if state == 0 {
                let _ = api::wr_u32(a0, 1);
            }
            if a2 != 0 {
                api::wr_u32(a2, 0);
            }
            if a3 != 0 {
                api::wr_u64(a3, 0);
            }
            1
        }
        K_INITONCECOMPLETE => {
            let _ = api::wr_u32(a0, 1);
            1
        }
        K_INITIALIZESLISTHEAD => {
            let z = [0u8; 16];
            api::wr_bytes(a0, &z);
            0
        }
        K_ISDEBUGGERPRESENT => 0,
        K_ISVALIDCODEPAGE | K_ISVALIDLOCALE => 1,
        K_LCMAPSTRINGA => {
            let flags = a1 as u32;
            let Some(bytes) = read_ansi_bytes(a2, a3 as i32, 8192) else { return Some(0); };
            let text: String = bytes.iter().map(|&b| b as char).collect();
            let mapped = if flags & 0x100 != 0 {
                text.to_lowercase()
            } else if flags & 0x200 != 0 {
                text.to_uppercase()
            } else {
                text
            };
            let out: Vec<u8> = mapped.chars().map(|c| if (c as u32) < 256 { c as u8 } else { b'?' }).collect();
            let dst = arg(frame, 4);
            let cap = arg(frame, 5) as usize;
            if dst == 0 || cap == 0 {
                return Some(out.len() as u64);
            }
            let n = out.len().min(cap);
            api::wr_bytes(dst, &out[..n]);
            n as u64
        }
        K_LCMAPSTRINGW => lcmap_string(a1 as u32, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32),
        K_LCMAPSTRINGEX => lcmap_string(a1 as u32, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32),
        K_LOCALALLOC => api::heap_alloc(a1.max(1)),
        K_LOADLIBRARYEXW => {
            if a0 == 0 {
                api::set_last_error(87);
                0
            } else if let Some(name) = wstr(a0, 260) {
                match crate::win32::dll::load_library(pid, &name) {
                    Ok(base) => base,
                    Err(e) => {
                        api::set_last_error(e.code());
                        0
                    }
                }
            } else {
                api::set_last_error(87);
                0
            }
        }
        K_MULDIV => {
            let r = (a0 as i32 as i64 * a1 as i32 as i64) / (a2 as i32 as i64).max(1);
            r as i32 as i64 as u64
        }
        K_MULTIBYTETOWIDECHAR => multibyte_to_wide(a0 as u32, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32),
        K_WIDECHARTOMULTIBYTE => wide_char_to_multi_byte(a0 as u32, a2, a3 as i32, arg(frame, 4), arg(frame, 5) as i32),
        K_OPENPROCESS => 0,
        K_PROCESS32FIRSTW | K_PROCESS32NEXTW => 0,
        K_QUERYFULLPROCESSIMAGENAMEW => 0,
        K_QUEUEUSERAPC => 0,
        K_READCONSOLEW => 0,
        K_READDIRECTORYCHANGESW => 0,
        K_REGISTERAPPLICATIONRESTART | K_UNREGISTERAPPLICATIONRESTART => 0,
        K_REPLACEFILEW => 0,
        K_RTLUNWIND => 0,
        K_SETCURRENTDIRECTORYW => crate::win32::fs::set_current_directory_w(a0),
        K_SETENVIRONMENTVARIABLEW => 1,
        K_SETFILEATTRIBUTESW => {
            match crate::win32::fs::path_w(a0) {
                Ok(p) => {
                    if crate::program::metadata(&p).is_ok() { 1 } else { api::set_last_error(2); 0 }
                }
                Err(e) => {
                    api::set_last_error(e);
                    0
                }
            }
        }
        K_SETFILEPOINTEREX => crate::win32::fs::set_file_pointer_ex(a0, a1 as i64, a2, a3 as u32),
        K_SETFILETIME => crate::win32::fs::set_file_time_handle(a0, a1 as i64, a2 as i64, a3 as i64),
        K_SETSTDHANDLE => 1,
        K_SLEEPEX => {
            api::dispatch_sleep_pub(a0 as u32 as u64);
            0
        }
        K_SYSTEMTIMETOTZSPECIFICLOCALTIME => {
            if a1 != 0 && a2 != 0 {
                let mut buf = [0u8; 16];
                api::rd_bytes(a1, &mut buf);
                api::wr_bytes(a2, &buf);
            }
            1
        }
        K_WAITFORSINGLEOBJECTEX => 0,
        K_WRITECONSOLEW => wide_to_console(a1, a2),
        K_LSTRCMPIA => {
            let x = astr(a0, 4096).unwrap_or_default().to_lowercase();
            let y = astr(a1, 4096).unwrap_or_default().to_lowercase();
            cmp_str(&x, &y) as i64 as u64
        }
        K_LSTRCMPIW => {
            let x = wstr(a0, 4096).unwrap_or_default().to_lowercase();
            let y = wstr(a1, 4096).unwrap_or_default().to_lowercase();
            cmp_str(&x, &y) as i64 as u64
        }
        K_LSTRCPYNA => {
            let s = astr(a1, 4096).unwrap_or_default();
            let max = a2 as usize;
            let out: String = s.chars().take(max.saturating_sub(1)).collect();
            api::wr_cstr(a0, max.max(1), &out);
            a0
        }
        K_LSTRCPYNW => {
            let s = wstr(a1, 4096).unwrap_or_default();
            let max = a2 as usize;
            let out: String = s.chars().take(max.saturating_sub(1)).collect();
            api::wr_wide(a0, max.max(1), &out);
            a0
        }
        _ => return None,
    };
    Some(v)
}
