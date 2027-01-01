//! Extra misc entry points for the extra Win32 stub dispatch table.

use super::*;

// --- other DLLs: advapi32 / comctl32 / shell32 / ole / crypt32 / helper DLLs -----

fn hresult(code: u32) -> u64 {
    code as i32 as i64 as u64
}

pub(super) fn misc_dispatch(id: u32, frame: &InterruptFrame, a: &[u64; 4]) -> Option<u64> {
    use eid::*;
    let (a0, a1, a2, a3) = (a[0], a[1], a[2], a[3]);
    let pid = task::current_id();
    let v: u64 = match id {
        // --- advapi32 ---
        A_REGGETVALUEW => {
            api::set_last_error(2);
            2
        }
        A_CHECKTOKENMEMBERSHIP => {
            if a1 != 0 {
                api::wr_u32(a1, 1);
            }
            1
        }
        A_FREESID => 0,
        A_GETTOKENINFORMATION | A_OPENPROCESSTOKEN => 0,
        A_ISTEXTUNICODE => {
            if a0 == 0 || a1 == 0 {
                return Some(0);
            }
            let len = (a1 as i32).unsigned_abs() as usize * 2;
            let mut buf = vec![0u8; len.min(512)];
            api::rd_bytes(a0, &mut buf);
            let mut has_wide = false;
            let mut has_ascii = false;
            let mut i = 0;
            while i + 1 < buf.len() {
                let u = u16::from_le_bytes([buf[i], buf[i + 1]]);
                if u == 0 {
                    break;
                }
                if u < 128 {
                    has_ascii = true;
                } else {
                    has_wide = true;
                }
                i += 2;
            }
            (has_wide && !has_ascii) as u64
        }
        A_ALLOCATEANDINITIALIZESID
        | A_CONVERTSTRINGSECURITYDESCRIPTORTOSECURITYDESCRIPTORW
        | A_CRYPTACQUIRECONTEXTW
        | A_CRYPTCREATEHASH
        | A_CRYPTDESTROYHASH
        | A_CRYPTGETHASHPARAM
        | A_CRYPTHASHDATA
        | A_CRYPTRELEASECONTEXT
        | A_GETSIDSUBAUTHORITY
        | A_GETSIDSUBAUTHORITYCOUNT => 0,

        // --- comctl32 ---
        C_IMAGELIST_CREATE => EXTRA.with(|e| {
            let h = 0x0009_0000u64 + (e.image_lists.len() as u64);
            e.image_lists.push((pid, h, a0 as i32, a1 as i32));
            h
        }),
        C_IMAGELIST_DESTROY => {
            EXTRA.with(|e| e.image_lists.retain(|l| !(l.0 == pid && l.1 == a0)));
            1
        }
        C_IMAGELIST_ADDMASKED | C_IMAGELIST_REPLACEICON | C_IMAGELIST_REMOVE
        | C_IMAGELIST_DRAW | C_IMAGELIST_GETICON => 1,
        C_IMAGELIST_GETICONSIZE | C_IMAGELIST_SETICONSIZE => 1,
        C_IMAGELIST_GETIMAGEINFO => 1,
        C_IMAGELIST_BEGINDRAG | C_IMAGELIST_DRAGENTER | C_IMAGELIST_DRAGMOVE
        | C_IMAGELIST_DRAGSHOWNOLOCK | C_IMAGELIST_ENDDRAG => 1,
        C__TRACKMOUSEEVENT => 1,
        C_345 => 0,
        // comctl32 #381 LoadIconWithScaleDown(hinst, name, cx, cy, &hicon)
        C_381 => {
            let phico = arg(frame, 4);
            if phico != 0 {
                api::wr_u64(phico, 0x6000);
            }
            0
        }
        C_410 | C_412 => 1,
        C_411 | C_413 => 0,
        xid::C_SETWINDOWSUBCLASS => 1,
        xid::C_GETWINDOWSUBCLASS => 0,
        xid::C_REMOVEWINDOWSUBCLASS => 1,
        xid::C_DEFSUBCLASSPROC => 0,

        // --- shell32 ---
        S_SHELL_NOTIFYICONW => 1,
        S_DRAGQUERYFILEW | S_DRAGQUERYPOINT | S_DRAGFINISH => {
            if id == S_DRAGQUERYPOINT && a1 != 0 {
                let raw = [0u8; 8];
                api::wr_bytes(a1, &raw);
                return Some(1);
            }
            0
        }
        S_165 | S_SHCREATEITEMFROMPARSINGNAME | S_SHOPENFOLDERANDSELECTITEMS => 0,
        S_SHPARSEDISPLAYNAME => hresult(0x8000_4015),

        // --- ole32 / oleaut32 ---
        O_COCREATEGUID => {
            if a0 != 0 {
                let mut b = [0u8; 16];
                crate::rng::fill_bytes(&mut b);
                b[6] = (b[6] & 0x0F) | 0x40;
                b[8] = (b[8] & 0x3F) | 0x80;
                api::wr_bytes(a0, &b);
            }
            0
        }
        O_OLEINITIALIZE | O_OLEUNINITIALIZE | O_REGISTERDRAGDROP | O_REVOKEDRAGDROP
        | O_DODRAGDROP | O_RELEASESTGMEDIUM => 0,
        O_CLSIDFROMPROGID => hresult(0x8004_01F3),
        OA_4 | OA_6 => 0,

        // --- crypt32 extras ---
        CR_CERTFINDCERTIFICATEINSTORE | CR_CERTGETCERTIFICATECONTEXTPROPERTY
        | CR_CERTGETNAMESTRINGW | CR_CERTNAMETOSTRW | CR_CRYPTMSGCLOSE => 0,

        // --- comdlg32 ---
        CD_CHOOSECOLORW | CD_PRINTDLGW => 0,
        xid::CD_GETOPENFILENAMEW | xid::CD_GETSAVEFILENAMEW | xid::CD_CHOOSEFONTW => 0,
        xid::CD_COMMDLGEXTENDEDERROR => 0,

        // --- dbghelp ---
        DB_IMAGENTHEADER => {
            if a0 == 0 {
                return Some(0);
            }
            match api::rd_u32(a0 + 0x3C) {
                Some(off) => a0 + off as u64,
                None => 0,
            }
        }

        // --- dwmapi ---
        DW_DWMGETCOLORIZATIONCOLOR => {
            if a0 != 0 {
                let _ = api::wr_u32(a0, 0xFF20_2020);
            }
            if a1 != 0 {
                let _ = api::wr_u32(a1, 1);
            }
            0
        }
        DW_DWMSETWINDOWATTRIBUTE => 0,

        // --- imm32 ---
        IM_IMMGETCONTEXT => 0,
        IM_IMMRELEASECONTEXT => 1,
        IM_IMMGETCOMPOSITIONSTRINGW | IM_IMMESCAPEW | IM_IMMNOTIFYIME
        | IM_IMMSETCANDIDATEWINDOW | IM_IMMSETCOMPOSITIONFONTW
        | IM_IMMSETCOMPOSITIONSTRINGW | IM_IMMSETCOMPOSITIONWINDOW => 0,

        // --- msimg32 ---
        MS_ALPHABLEND => 1,

        // --- sensapi ---
        SN_ISDESTINATIONREACHABLEW | SN_ISNETWORKALIVE => 0,

        // --- uxtheme (theming is a no-op: apps draw flat) ---
        UX_OPENTHEMEDATA | UX_GETTHEMEFONT | UX_GETTHEMEPARTSIZE | UX_GETTHEMECOLOR => 0,
        UX_CLOSETHEMEDATA | UX_SETWINDOWTHEME | UX_DRAWTHEMEBACKGROUND
        | UX_DRAWTHEMEPARENTBACKGROUND | UX_DRAWTHEMETEXTEX | UX_ENABLETHEMEDIALOGTEXTURE
        | UX_GETTHEMEBACKGROUNDCONTENTRECT | UX_GETTHEMETRANSITIONDURATION
        | UX_BEGINBUFFEREDANIMATION | UX_BUFFEREDPAINTRENDERANIMATION
        | UX_BUFFEREDPAINTSTOPALLANIMATIONS | UX_ENDBUFFEREDANIMATION => 0,

        // --- version ---
        VN_GETFILEVERSIONINFOSIZEW | VN_GETFILEVERSIONINFOW | VN_VERQUERYVALUEW => 0,

        // --- wininet / wintrust ---
        WI_INTERNETCRACKURLW => 0,
        WT_WINVERIFYTRUST => hresult(0x800B_0100),

        // --- shlwapi extra entry points come from `shlwapi_dispatch` ---
        _ => return None,
    };
    Some(v)
}
