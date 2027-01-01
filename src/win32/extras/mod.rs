//! Extra Win32 DLL stubs and entry points: everything the core compatibility
//! layer (`src/win32/{api,fs,gui,registry,crt,winsock,com,crypto,winhttp}.rs`)
//! does not cover, in one table mapped at `stubs::EXTRA_STUB_BASE`.
//!
//! Covered DLLs: additional `kernel32`, `user32`, `gdi32`, `advapi32`,
//! `comctl32`, `shell32`, `ole32`, `oleaut32`, `crypt32` entry points, plus the
//! desktop helper DLLs Notepad++ links against: `comdlg32`, `shlwapi`,
//! `uxtheme`, `version`, `dwmapi`, `imm32`, `dbghelp`, `msimg32`, `sensapi`,
//! `wininet` and `wintrust`.
//!
//! Everything dispatched here lives in the `EXTRA_ID_BASE` (10000+) id range.
//! Implementations with observable behaviour (string conversion, locales/time,
//! file-path helpers, properties, timers, capture, window styles) do real work;
//! the rest are documented no-op stubs returning success/neutral values so a
//! real application keeps running when it probes an optional feature.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use crate::interrupts::InterruptFrame;
use crate::task::{self, IrqLock};
use crate::win32::api::{self, Win32Action};
use crate::win32::stubs::StubDef;

mod gdi32;
mod kernel32;
mod misc;
mod shlwapi;
mod user32;

use gdi32::gdi_dispatch;
use kernel32::kernel32_dispatch;
use misc::misc_dispatch;
use shlwapi::shlwapi_dispatch;
use user32::user32_dispatch;

pub const EXTRA_ID_BASE: u32 = 10_000;

const fn sd(dll: &'static str, name: &'static str, id: u32) -> StubDef {
    StubDef { dll, name, id }
}

pub mod eid {
    use super::EXTRA_ID_BASE;
    pub const A_ALLOCATEANDINITIALIZESID: u32 = EXTRA_ID_BASE + 0;
    pub const A_CHECKTOKENMEMBERSHIP: u32 = EXTRA_ID_BASE + 1;
    pub const A_CONVERTSTRINGSECURITYDESCRIPTORTOSECURITYDESCRIPTORW: u32 = EXTRA_ID_BASE + 2;
    pub const A_CRYPTACQUIRECONTEXTW: u32 = EXTRA_ID_BASE + 3;
    pub const A_CRYPTCREATEHASH: u32 = EXTRA_ID_BASE + 4;
    pub const A_CRYPTDESTROYHASH: u32 = EXTRA_ID_BASE + 5;
    pub const A_CRYPTGETHASHPARAM: u32 = EXTRA_ID_BASE + 6;
    pub const A_CRYPTHASHDATA: u32 = EXTRA_ID_BASE + 7;
    pub const A_CRYPTRELEASECONTEXT: u32 = EXTRA_ID_BASE + 8;
    pub const A_FREESID: u32 = EXTRA_ID_BASE + 9;
    pub const A_GETSIDSUBAUTHORITY: u32 = EXTRA_ID_BASE + 10;
    pub const A_GETSIDSUBAUTHORITYCOUNT: u32 = EXTRA_ID_BASE + 11;
    pub const A_GETTOKENINFORMATION: u32 = EXTRA_ID_BASE + 12;
    pub const A_ISTEXTUNICODE: u32 = EXTRA_ID_BASE + 13;
    pub const A_OPENPROCESSTOKEN: u32 = EXTRA_ID_BASE + 14;
    pub const A_REGGETVALUEW: u32 = EXTRA_ID_BASE + 15;
    pub const C_17: u32 = EXTRA_ID_BASE + 16;
    pub const C_345: u32 = EXTRA_ID_BASE + 17;
    pub const C_381: u32 = EXTRA_ID_BASE + 18;
    pub const C_410: u32 = EXTRA_ID_BASE + 19;
    pub const C_411: u32 = EXTRA_ID_BASE + 20;
    pub const C_412: u32 = EXTRA_ID_BASE + 21;
    pub const C_413: u32 = EXTRA_ID_BASE + 22;
    pub const C_IMAGELIST_ADDMASKED: u32 = EXTRA_ID_BASE + 23;
    pub const C_IMAGELIST_BEGINDRAG: u32 = EXTRA_ID_BASE + 24;
    pub const C_IMAGELIST_CREATE: u32 = EXTRA_ID_BASE + 25;
    pub const C_IMAGELIST_DESTROY: u32 = EXTRA_ID_BASE + 26;
    pub const C_IMAGELIST_DRAGENTER: u32 = EXTRA_ID_BASE + 27;
    pub const C_IMAGELIST_DRAGMOVE: u32 = EXTRA_ID_BASE + 28;
    pub const C_IMAGELIST_DRAGSHOWNOLOCK: u32 = EXTRA_ID_BASE + 29;
    pub const C_IMAGELIST_DRAW: u32 = EXTRA_ID_BASE + 30;
    pub const C_IMAGELIST_ENDDRAG: u32 = EXTRA_ID_BASE + 31;
    pub const C_IMAGELIST_GETICON: u32 = EXTRA_ID_BASE + 32;
    pub const C_IMAGELIST_GETICONSIZE: u32 = EXTRA_ID_BASE + 33;
    pub const C_IMAGELIST_GETIMAGEINFO: u32 = EXTRA_ID_BASE + 34;
    pub const C_IMAGELIST_REMOVE: u32 = EXTRA_ID_BASE + 35;
    pub const C_IMAGELIST_REPLACEICON: u32 = EXTRA_ID_BASE + 36;
    pub const C_IMAGELIST_SETICONSIZE: u32 = EXTRA_ID_BASE + 37;
    pub const C__TRACKMOUSEEVENT: u32 = EXTRA_ID_BASE + 38;
    pub const CD_CHOOSECOLORW: u32 = EXTRA_ID_BASE + 39;
    pub const CD_PRINTDLGW: u32 = EXTRA_ID_BASE + 40;
    pub const CR_CERTFINDCERTIFICATEINSTORE: u32 = EXTRA_ID_BASE + 41;
    pub const CR_CERTGETCERTIFICATECONTEXTPROPERTY: u32 = EXTRA_ID_BASE + 42;
    pub const CR_CERTGETNAMESTRINGW: u32 = EXTRA_ID_BASE + 43;
    pub const CR_CERTNAMETOSTRW: u32 = EXTRA_ID_BASE + 44;
    pub const CR_CRYPTMSGCLOSE: u32 = EXTRA_ID_BASE + 45;
    pub const DB_IMAGENTHEADER: u32 = EXTRA_ID_BASE + 46;
    pub const DW_DWMGETCOLORIZATIONCOLOR: u32 = EXTRA_ID_BASE + 47;
    pub const DW_DWMSETWINDOWATTRIBUTE: u32 = EXTRA_ID_BASE + 48;
    pub const G_COMBINERGN: u32 = EXTRA_ID_BASE + 49;
    pub const G_CREATEBITMAP: u32 = EXTRA_ID_BASE + 50;
    pub const G_CREATECOMPATIBLEBITMAP: u32 = EXTRA_ID_BASE + 51;
    pub const G_CREATEDIBSECTION: u32 = EXTRA_ID_BASE + 52;
    pub const G_CREATEFONTINDIRECTW: u32 = EXTRA_ID_BASE + 53;
    pub const G_CREATEFONTW: u32 = EXTRA_ID_BASE + 54;
    pub const G_CREATEHATCHBRUSH: u32 = EXTRA_ID_BASE + 55;
    pub const G_CREATEPATTERNBRUSH: u32 = EXTRA_ID_BASE + 56;
    pub const G_CREATEPEN: u32 = EXTRA_ID_BASE + 57;
    pub const G_CREATERECTRGN: u32 = EXTRA_ID_BASE + 58;
    pub const G_CREATERECTRGNINDIRECT: u32 = EXTRA_ID_BASE + 59;
    pub const G_DPTOLP: u32 = EXTRA_ID_BASE + 60;
    pub const G_ELLIPSE: u32 = EXTRA_ID_BASE + 61;
    pub const G_ENDDOC: u32 = EXTRA_ID_BASE + 62;
    pub const G_ENDPAGE: u32 = EXTRA_ID_BASE + 63;
    pub const G_ENUMFONTFAMILIESEXW: u32 = EXTRA_ID_BASE + 64;
    pub const G_EXCLUDECLIPRECT: u32 = EXTRA_ID_BASE + 65;
    pub const G_EXTCREATEPEN: u32 = EXTRA_ID_BASE + 66;
    pub const G_EXTTEXTOUTA: u32 = EXTRA_ID_BASE + 67;
    pub const G_EXTTEXTOUTW: u32 = EXTRA_ID_BASE + 68;
    pub const G_GDIALPHABLEND: u32 = EXTRA_ID_BASE + 69;
    pub const G_GETCLIPRGN: u32 = EXTRA_ID_BASE + 70;
    pub const G_GETDIBITS: u32 = EXTRA_ID_BASE + 71;
    pub const G_GETDEVICECAPS: u32 = EXTRA_ID_BASE + 72;
    pub const G_GETOBJECTW: u32 = EXTRA_ID_BASE + 73;
    pub const G_GETPIXEL: u32 = EXTRA_ID_BASE + 74;
    pub const G_GETROP2: u32 = EXTRA_ID_BASE + 75;
    pub const G_GETTEXTEXTENTEXPOINTA: u32 = EXTRA_ID_BASE + 76;
    pub const G_GETTEXTEXTENTEXPOINTW: u32 = EXTRA_ID_BASE + 77;
    pub const G_GETTEXTEXTENTPOINT32A: u32 = EXTRA_ID_BASE + 78;
    pub const G_GETTEXTEXTENTPOINT32W: u32 = EXTRA_ID_BASE + 79;
    pub const G_GETTEXTEXTENTPOINTW: u32 = EXTRA_ID_BASE + 80;
    pub const G_GETTEXTMETRICSW: u32 = EXTRA_ID_BASE + 81;
    pub const G_INTERSECTCLIPRECT: u32 = EXTRA_ID_BASE + 82;
    pub const G_LINETO: u32 = EXTRA_ID_BASE + 83;
    pub const G_MOVETOEX: u32 = EXTRA_ID_BASE + 84;
    pub const G_OFFSETWINDOWORGEX: u32 = EXTRA_ID_BASE + 85;
    pub const G_PATBLT: u32 = EXTRA_ID_BASE + 86;
    pub const G_POLYGON: u32 = EXTRA_ID_BASE + 87;
    pub const G_POLYLINE: u32 = EXTRA_ID_BASE + 88;
    pub const G_RECTVISIBLE: u32 = EXTRA_ID_BASE + 89;
    pub const G_RESTOREDC: u32 = EXTRA_ID_BASE + 90;
    pub const G_ROUNDRECT: u32 = EXTRA_ID_BASE + 91;
    pub const G_SAVEDC: u32 = EXTRA_ID_BASE + 92;
    pub const G_SELECTCLIPRGN: u32 = EXTRA_ID_BASE + 93;
    pub const G_SETBRUSHORGEX: u32 = EXTRA_ID_BASE + 94;
    pub const G_SETDCBRUSHCOLOR: u32 = EXTRA_ID_BASE + 95;
    pub const G_SETDIBITS: u32 = EXTRA_ID_BASE + 96;
    pub const G_SETROP2: u32 = EXTRA_ID_BASE + 97;
    pub const G_SETSTRETCHBLTMODE: u32 = EXTRA_ID_BASE + 98;
    pub const G_SETTEXTALIGN: u32 = EXTRA_ID_BASE + 99;
    pub const G_SETWINDOWORGEX: u32 = EXTRA_ID_BASE + 100;
    pub const G_STARTDOCW: u32 = EXTRA_ID_BASE + 101;
    pub const G_STARTPAGE: u32 = EXTRA_ID_BASE + 102;
    pub const G_STRETCHBLT: u32 = EXTRA_ID_BASE + 103;
    pub const G_STRETCHDIBITS: u32 = EXTRA_ID_BASE + 104;
    pub const IM_IMMESCAPEW: u32 = EXTRA_ID_BASE + 105;
    pub const IM_IMMGETCOMPOSITIONSTRINGW: u32 = EXTRA_ID_BASE + 106;
    pub const IM_IMMGETCONTEXT: u32 = EXTRA_ID_BASE + 107;
    pub const IM_IMMNOTIFYIME: u32 = EXTRA_ID_BASE + 108;
    pub const IM_IMMRELEASECONTEXT: u32 = EXTRA_ID_BASE + 109;
    pub const IM_IMMSETCANDIDATEWINDOW: u32 = EXTRA_ID_BASE + 110;
    pub const IM_IMMSETCOMPOSITIONFONTW: u32 = EXTRA_ID_BASE + 111;
    pub const IM_IMMSETCOMPOSITIONSTRINGW: u32 = EXTRA_ID_BASE + 112;
    pub const IM_IMMSETCOMPOSITIONWINDOW: u32 = EXTRA_ID_BASE + 113;
    pub const K_ACQUIRESRWLOCKEXCLUSIVE: u32 = EXTRA_ID_BASE + 114;
    pub const K_AREFILEAPISANSI: u32 = EXTRA_ID_BASE + 115;
    pub const K_CANCELIO: u32 = EXTRA_ID_BASE + 116;
    pub const K_CLOSETHREADPOOLWORK: u32 = EXTRA_ID_BASE + 117;
    pub const K_COMPAREFILETIME: u32 = EXTRA_ID_BASE + 118;
    pub const K_COMPARESTRINGEX: u32 = EXTRA_ID_BASE + 119;
    pub const K_COMPARESTRINGORDINAL: u32 = EXTRA_ID_BASE + 120;
    pub const K_COMPARESTRINGW: u32 = EXTRA_ID_BASE + 121;
    pub const K_COPYFILEEXW: u32 = EXTRA_ID_BASE + 122;
    pub const K_COPYFILEW: u32 = EXTRA_ID_BASE + 123;
    pub const K_CREATEDIRECTORYW: u32 = EXTRA_ID_BASE + 124;
    pub const K_CREATEFILEMAPPINGW: u32 = EXTRA_ID_BASE + 125;
    pub const K_CREATEMUTEXW: u32 = EXTRA_ID_BASE + 126;
    pub const K_CREATETHREADPOOLWORK: u32 = EXTRA_ID_BASE + 127;
    pub const K_CREATETOOLHELP32SNAPSHOT: u32 = EXTRA_ID_BASE + 128;
    pub const K_DECODEPOINTER: u32 = EXTRA_ID_BASE + 129;
    pub const K_DELETEFILEW: u32 = EXTRA_ID_BASE + 130;
    pub const K_DUPLICATEHANDLE: u32 = EXTRA_ID_BASE + 131;
    pub const K_ENCODEPOINTER: u32 = EXTRA_ID_BASE + 132;
    pub const K_ENUMSYSTEMLOCALESW: u32 = EXTRA_ID_BASE + 133;
    pub const K_EXPANDENVIRONMENTSTRINGSW: u32 = EXTRA_ID_BASE + 134;
    pub const K_FILETIMETOLOCALFILETIME: u32 = EXTRA_ID_BASE + 135;
    pub const K_FILETIMETOSYSTEMTIME: u32 = EXTRA_ID_BASE + 136;
    pub const K_FINDFIRSTFILEEXW: u32 = EXTRA_ID_BASE + 137;
    pub const K_FINDFIRSTFILEW: u32 = EXTRA_ID_BASE + 138;
    pub const K_FINDFIRSTSTREAMW: u32 = EXTRA_ID_BASE + 139;
    pub const K_FINDNEXTFILEW: u32 = EXTRA_ID_BASE + 140;
    pub const K_FINDRESOURCEW: u32 = EXTRA_ID_BASE + 141;
    pub const K_FORMATMESSAGEA: u32 = EXTRA_ID_BASE + 142;
    pub const K_FORMATMESSAGEW: u32 = EXTRA_ID_BASE + 143;
    pub const K_FREEENVIRONMENTSTRINGSW: u32 = EXTRA_ID_BASE + 144;
    pub const K_FREELIBRARYANDEXITTHREAD: u32 = EXTRA_ID_BASE + 145;
    pub const K_FREELIBRARYWHENCALLBACKRETURNS: u32 = EXTRA_ID_BASE + 146;
    pub const K_GETAPPLICATIONRESTARTSETTINGS: u32 = EXTRA_ID_BASE + 147;
    pub const K_GETCPINFO: u32 = EXTRA_ID_BASE + 148;
    pub const K_GETCONSOLEOUTPUTCP: u32 = EXTRA_ID_BASE + 149;
    pub const K_GETCURRENTDIRECTORYW: u32 = EXTRA_ID_BASE + 150;
    pub const K_GETDATEFORMATEX: u32 = EXTRA_ID_BASE + 151;
    pub const K_GETDATEFORMATW: u32 = EXTRA_ID_BASE + 152;
    pub const K_GETDISKFREESPACEEXW: u32 = EXTRA_ID_BASE + 153;
    pub const K_GETENVIRONMENTSTRINGSW: u32 = EXTRA_ID_BASE + 154;
    pub const K_GETFILEATTRIBUTESEXW: u32 = EXTRA_ID_BASE + 155;
    pub const K_GETFILEATTRIBUTESW: u32 = EXTRA_ID_BASE + 156;
    pub const K_GETFILEINFORMATIONBYHANDLEEX: u32 = EXTRA_ID_BASE + 157;
    pub const K_GETFILESIZEEX: u32 = EXTRA_ID_BASE + 158;
    pub const K_GETFINALPATHNAMEBYHANDLEW: u32 = EXTRA_ID_BASE + 159;
    pub const K_GETFULLPATHNAMEW: u32 = EXTRA_ID_BASE + 160;
    pub const K_GETLOCALTIME: u32 = EXTRA_ID_BASE + 161;
    pub const K_GETLOCALEINFOA: u32 = EXTRA_ID_BASE + 162;
    pub const K_GETLOCALEINFOEX: u32 = EXTRA_ID_BASE + 163;
    pub const K_GETLOCALEINFOW: u32 = EXTRA_ID_BASE + 164;
    pub const K_GETLONGPATHNAMEW: u32 = EXTRA_ID_BASE + 165;
    pub const K_GETMODULEFILENAMEW: u32 = EXTRA_ID_BASE + 166;
    pub const K_GETMODULEHANDLEEXW: u32 = EXTRA_ID_BASE + 167;
    pub const K_GETNATIVESYSTEMINFO: u32 = EXTRA_ID_BASE + 168;
    pub const K_GETOEMCP: u32 = EXTRA_ID_BASE + 169;
    pub const K_GETPRODUCTINFO: u32 = EXTRA_ID_BASE + 170;
    pub const K_GETSTARTUPINFOW: u32 = EXTRA_ID_BASE + 171;
    pub const K_GETSTRINGTYPEEXA: u32 = EXTRA_ID_BASE + 172;
    pub const K_GETSTRINGTYPEEXW: u32 = EXTRA_ID_BASE + 173;
    pub const K_GETSTRINGTYPEW: u32 = EXTRA_ID_BASE + 174;
    pub const K_GETTEMPPATHW: u32 = EXTRA_ID_BASE + 175;
    pub const K_GETTIMEFORMATEX: u32 = EXTRA_ID_BASE + 176;
    pub const K_GETTIMEFORMATW: u32 = EXTRA_ID_BASE + 177;
    pub const K_GETTIMEZONEINFORMATION: u32 = EXTRA_ID_BASE + 178;
    pub const K_GETUSERDEFAULTLCID: u32 = EXTRA_ID_BASE + 179;
    pub const K_GETVERSIONEXW: u32 = EXTRA_ID_BASE + 180;
    pub const K_GLOBALALLOC: u32 = EXTRA_ID_BASE + 181;
    pub const K_GLOBALFREE: u32 = EXTRA_ID_BASE + 182;
    pub const K_GLOBALLOCK: u32 = EXTRA_ID_BASE + 183;
    pub const K_GLOBALSIZE: u32 = EXTRA_ID_BASE + 184;
    pub const K_GLOBALUNLOCK: u32 = EXTRA_ID_BASE + 185;
    pub const K_HEAPSIZE: u32 = EXTRA_ID_BASE + 186;
    pub const K_INITONCEBEGININITIALIZE: u32 = EXTRA_ID_BASE + 187;
    pub const K_INITONCECOMPLETE: u32 = EXTRA_ID_BASE + 188;
    pub const K_INITIALIZESLISTHEAD: u32 = EXTRA_ID_BASE + 189;
    pub const K_ISDEBUGGERPRESENT: u32 = EXTRA_ID_BASE + 190;
    pub const K_ISVALIDCODEPAGE: u32 = EXTRA_ID_BASE + 191;
    pub const K_ISVALIDLOCALE: u32 = EXTRA_ID_BASE + 192;
    pub const K_LCMAPSTRINGA: u32 = EXTRA_ID_BASE + 193;
    pub const K_LCMAPSTRINGEX: u32 = EXTRA_ID_BASE + 194;
    pub const K_LCMAPSTRINGW: u32 = EXTRA_ID_BASE + 195;
    pub const K_LOADLIBRARYEXW: u32 = EXTRA_ID_BASE + 196;
    pub const K_LOADRESOURCE: u32 = EXTRA_ID_BASE + 197;
    pub const K_LOCALALLOC: u32 = EXTRA_ID_BASE + 198;
    pub const K_LOCKRESOURCE: u32 = EXTRA_ID_BASE + 199;
    pub const K_MAPVIEWOFFILE: u32 = EXTRA_ID_BASE + 200;
    pub const K_MOVEFILEEXW: u32 = EXTRA_ID_BASE + 201;
    pub const K_MULDIV: u32 = EXTRA_ID_BASE + 202;
    pub const K_MULTIBYTETOWIDECHAR: u32 = EXTRA_ID_BASE + 203;
    pub const K_OPENFILEMAPPINGW: u32 = EXTRA_ID_BASE + 204;
    pub const K_OPENPROCESS: u32 = EXTRA_ID_BASE + 205;
    pub const K_PROCESS32FIRSTW: u32 = EXTRA_ID_BASE + 206;
    pub const K_PROCESS32NEXTW: u32 = EXTRA_ID_BASE + 207;
    pub const K_QUERYFULLPROCESSIMAGENAMEW: u32 = EXTRA_ID_BASE + 208;
    pub const K_QUEUEUSERAPC: u32 = EXTRA_ID_BASE + 209;
    pub const K_READCONSOLEW: u32 = EXTRA_ID_BASE + 210;
    pub const K_READDIRECTORYCHANGESW: u32 = EXTRA_ID_BASE + 211;
    pub const K_REGISTERAPPLICATIONRESTART: u32 = EXTRA_ID_BASE + 212;
    pub const K_RELEASEMUTEX: u32 = EXTRA_ID_BASE + 213;
    pub const K_RELEASESRWLOCKEXCLUSIVE: u32 = EXTRA_ID_BASE + 214;
    pub const K_REPLACEFILEW: u32 = EXTRA_ID_BASE + 215;
    pub const K_RTLUNWIND: u32 = EXTRA_ID_BASE + 216;
    pub const K_SETCURRENTDIRECTORYW: u32 = EXTRA_ID_BASE + 217;
    pub const K_SETENVIRONMENTVARIABLEW: u32 = EXTRA_ID_BASE + 218;
    pub const K_SETFILEATTRIBUTESW: u32 = EXTRA_ID_BASE + 219;
    pub const K_SETFILEPOINTEREX: u32 = EXTRA_ID_BASE + 220;
    pub const K_SETFILETIME: u32 = EXTRA_ID_BASE + 221;
    pub const K_SETSTDHANDLE: u32 = EXTRA_ID_BASE + 222;
    pub const K_SIZEOFRESOURCE: u32 = EXTRA_ID_BASE + 223;
    pub const K_SLEEPCONDITIONVARIABLESRW: u32 = EXTRA_ID_BASE + 224;
    pub const K_SLEEPEX: u32 = EXTRA_ID_BASE + 225;
    pub const K_SUBMITTHREADPOOLWORK: u32 = EXTRA_ID_BASE + 226;
    pub const K_SYSTEMTIMETOTZSPECIFICLOCALTIME: u32 = EXTRA_ID_BASE + 227;
    pub const K_TRYACQUIRESRWLOCKEXCLUSIVE: u32 = EXTRA_ID_BASE + 228;
    pub const K_UNMAPVIEWOFFILE: u32 = EXTRA_ID_BASE + 229;
    pub const K_UNREGISTERAPPLICATIONRESTART: u32 = EXTRA_ID_BASE + 230;
    pub const K_WAITFORSINGLEOBJECTEX: u32 = EXTRA_ID_BASE + 231;
    pub const K_WIDECHARTOMULTIBYTE: u32 = EXTRA_ID_BASE + 232;
    pub const K_WRITECONSOLEW: u32 = EXTRA_ID_BASE + 233;
    pub const K_LSTRCMPIA: u32 = EXTRA_ID_BASE + 234;
    pub const K_LSTRCMPIW: u32 = EXTRA_ID_BASE + 235;
    pub const K_LSTRCPYNA: u32 = EXTRA_ID_BASE + 236;
    pub const K_LSTRCPYNW: u32 = EXTRA_ID_BASE + 237;
    pub const MS_ALPHABLEND: u32 = EXTRA_ID_BASE + 238;
    pub const O_CLSIDFROMPROGID: u32 = EXTRA_ID_BASE + 239;
    pub const O_COCREATEGUID: u32 = EXTRA_ID_BASE + 240;
    pub const O_DODRAGDROP: u32 = EXTRA_ID_BASE + 241;
    pub const O_OLEINITIALIZE: u32 = EXTRA_ID_BASE + 242;
    pub const O_OLEUNINITIALIZE: u32 = EXTRA_ID_BASE + 243;
    pub const O_REGISTERDRAGDROP: u32 = EXTRA_ID_BASE + 244;
    pub const O_RELEASESTGMEDIUM: u32 = EXTRA_ID_BASE + 245;
    pub const O_REVOKEDRAGDROP: u32 = EXTRA_ID_BASE + 246;
    pub const OA_4: u32 = EXTRA_ID_BASE + 247;
    pub const OA_6: u32 = EXTRA_ID_BASE + 248;
    pub const SN_ISDESTINATIONREACHABLEW: u32 = EXTRA_ID_BASE + 249;
    pub const SN_ISNETWORKALIVE: u32 = EXTRA_ID_BASE + 250;
    pub const S_165: u32 = EXTRA_ID_BASE + 251;
    pub const S_DRAGFINISH: u32 = EXTRA_ID_BASE + 252;
    pub const S_DRAGQUERYFILEW: u32 = EXTRA_ID_BASE + 253;
    pub const S_DRAGQUERYPOINT: u32 = EXTRA_ID_BASE + 254;
    pub const S_SHCREATEITEMFROMPARSINGNAME: u32 = EXTRA_ID_BASE + 255;
    pub const S_SHOPENFOLDERANDSELECTITEMS: u32 = EXTRA_ID_BASE + 256;
    pub const S_SHPARSEDISPLAYNAME: u32 = EXTRA_ID_BASE + 257;
    pub const S_SHELL_NOTIFYICONW: u32 = EXTRA_ID_BASE + 258;
    pub const SW_ASSOCQUERYSTRINGW: u32 = EXTRA_ID_BASE + 259;
    pub const SW_COLORADJUSTLUMA: u32 = EXTRA_ID_BASE + 260;
    pub const SW_COLORHLSTORGB: u32 = EXTRA_ID_BASE + 261;
    pub const SW_COLORRGBTOHLS: u32 = EXTRA_ID_BASE + 262;
    pub const SW_PATHAPPENDW: u32 = EXTRA_ID_BASE + 263;
    pub const SW_PATHCANONICALIZEW: u32 = EXTRA_ID_BASE + 264;
    pub const SW_PATHCOMBINEW: u32 = EXTRA_ID_BASE + 265;
    pub const SW_PATHCOMPACTPATHEXW: u32 = EXTRA_ID_BASE + 266;
    pub const SW_PATHCREATEFROMURLW: u32 = EXTRA_ID_BASE + 267;
    pub const SW_PATHFINDEXTENSIONW: u32 = EXTRA_ID_BASE + 268;
    pub const SW_PATHFINDFILENAMEW: u32 = EXTRA_ID_BASE + 269;
    pub const SW_PATHGETDRIVENUMBERW: u32 = EXTRA_ID_BASE + 270;
    pub const SW_PATHISNETWORKPATHW: u32 = EXTRA_ID_BASE + 271;
    pub const SW_PATHISRELATIVEW: u32 = EXTRA_ID_BASE + 272;
    pub const SW_PATHMATCHSPECW: u32 = EXTRA_ID_BASE + 273;
    pub const SW_PATHREMOVEEXTENSIONW: u32 = EXTRA_ID_BASE + 274;
    pub const SW_PATHREMOVEFILESPECW: u32 = EXTRA_ID_BASE + 275;
    pub const SW_PATHSTRIPPATHW: u32 = EXTRA_ID_BASE + 276;
    pub const U_ADDCLIPBOARDFORMATLISTENER: u32 = EXTRA_ID_BASE + 277;
    pub const U_ADJUSTWINDOWRECTEX: u32 = EXTRA_ID_BASE + 278;
    pub const U_BEGINDEFERWINDOWPOS: u32 = EXTRA_ID_BASE + 279;
    pub const U_BRINGWINDOWTOTOP: u32 = EXTRA_ID_BASE + 280;
    pub const U_CALLNEXTHOOKEX: u32 = EXTRA_ID_BASE + 281;
    pub const U_CALLWINDOWPROCW: u32 = EXTRA_ID_BASE + 282;
    pub const U_CHANGECLIPBOARDCHAIN: u32 = EXTRA_ID_BASE + 283;
    pub const U_CHANGEWINDOWMESSAGEFILTEREX: u32 = EXTRA_ID_BASE + 284;
    pub const U_CHARLOWERW: u32 = EXTRA_ID_BASE + 285;
    pub const U_CHARUPPERW: u32 = EXTRA_ID_BASE + 286;
    pub const U_CHECKMENURADIOITEM: u32 = EXTRA_ID_BASE + 287;
    pub const U_CHILDWINDOWFROMPOINTEX: u32 = EXTRA_ID_BASE + 288;
    pub const U_CLIENTTOSCREEN: u32 = EXTRA_ID_BASE + 289;
    pub const U_CLOSECLIPBOARD: u32 = EXTRA_ID_BASE + 290;
    pub const U_CREATEACCELERATORTABLEW: u32 = EXTRA_ID_BASE + 291;
    pub const U_CREATECARET: u32 = EXTRA_ID_BASE + 292;
    pub const U_CREATEDIALOGINDIRECTPARAMW: u32 = EXTRA_ID_BASE + 293;
    pub const U_CREATEDIALOGPARAMW: u32 = EXTRA_ID_BASE + 294;
    pub const U_CREATEICONINDIRECT: u32 = EXTRA_ID_BASE + 295;
    pub const U_DEFERWINDOWPOS: u32 = EXTRA_ID_BASE + 296;
    pub const U_DELETEMENU: u32 = EXTRA_ID_BASE + 297;
    pub const U_DESTROYACCELERATORTABLE: u32 = EXTRA_ID_BASE + 298;
    pub const U_DESTROYCARET: u32 = EXTRA_ID_BASE + 299;
    pub const U_DESTROYCURSOR: u32 = EXTRA_ID_BASE + 300;
    pub const U_DESTROYICON: u32 = EXTRA_ID_BASE + 301;
    pub const U_DIALOGBOXINDIRECTPARAMW: u32 = EXTRA_ID_BASE + 302;
    pub const U_DRAWEDGE: u32 = EXTRA_ID_BASE + 303;
    pub const U_DRAWFOCUSRECT: u32 = EXTRA_ID_BASE + 304;
    pub const U_DRAWFRAMECONTROL: u32 = EXTRA_ID_BASE + 305;
    pub const U_DRAWICONEX: u32 = EXTRA_ID_BASE + 306;
    pub const U_DRAWMENUBAR: u32 = EXTRA_ID_BASE + 307;
    pub const U_DRAWTEXTEXW: u32 = EXTRA_ID_BASE + 308;
    pub const U_DRAWTEXTW: u32 = EXTRA_ID_BASE + 309;
    pub const U_EMPTYCLIPBOARD: u32 = EXTRA_ID_BASE + 310;
    pub const U_ENABLEWINDOW: u32 = EXTRA_ID_BASE + 311;
    pub const U_ENDDEFERWINDOWPOS: u32 = EXTRA_ID_BASE + 312;
    pub const U_ENUMCHILDWINDOWS: u32 = EXTRA_ID_BASE + 313;
    pub const U_ENUMDISPLAYMONITORS: u32 = EXTRA_ID_BASE + 314;
    pub const U_ENUMTHREADWINDOWS: u32 = EXTRA_ID_BASE + 315;
    pub const U_EQUALRECT: u32 = EXTRA_ID_BASE + 316;
    pub const U_FILLRECT: u32 = EXTRA_ID_BASE + 317;
    pub const U_FINDWINDOWEXW: u32 = EXTRA_ID_BASE + 318;
    pub const U_FINDWINDOWW: u32 = EXTRA_ID_BASE + 319;
    pub const U_FLASHWINDOWEX: u32 = EXTRA_ID_BASE + 320;
    pub const U_FRAMERECT: u32 = EXTRA_ID_BASE + 321;
    pub const U_GETACTIVEWINDOW: u32 = EXTRA_ID_BASE + 322;
    pub const U_GETANCESTOR: u32 = EXTRA_ID_BASE + 323;
    pub const U_GETCAPTURE: u32 = EXTRA_ID_BASE + 324;
    pub const U_GETCARETBLINKTIME: u32 = EXTRA_ID_BASE + 325;
    pub const U_GETCLASSNAMEA: u32 = EXTRA_ID_BASE + 326;
    pub const U_GETCLASSNAMEW: u32 = EXTRA_ID_BASE + 327;
    pub const U_GETCLIPBOARDDATA: u32 = EXTRA_ID_BASE + 328;
    pub const U_GETCOMBOBOXINFO: u32 = EXTRA_ID_BASE + 329;
    pub const U_GETCURSORPOS: u32 = EXTRA_ID_BASE + 330;
    pub const U_GETDC: u32 = EXTRA_ID_BASE + 331;
    pub const U_GETDCEX: u32 = EXTRA_ID_BASE + 332;
    pub const U_GETDLGCTRLID: u32 = EXTRA_ID_BASE + 333;
    pub const U_GETDLGITEMINT: u32 = EXTRA_ID_BASE + 334;
    pub const U_GETDOUBLECLICKTIME: u32 = EXTRA_ID_BASE + 335;
    pub const U_GETFOCUS: u32 = EXTRA_ID_BASE + 336;
    pub const U_GETICONINFO: u32 = EXTRA_ID_BASE + 337;
    pub const U_GETKEYSTATE: u32 = EXTRA_ID_BASE + 338;
    pub const U_GETKEYBOARDLAYOUT: u32 = EXTRA_ID_BASE + 339;
    pub const U_GETKEYBOARDSTATE: u32 = EXTRA_ID_BASE + 340;
    pub const U_GETLASTACTIVEPOPUP: u32 = EXTRA_ID_BASE + 341;
    pub const U_GETMENUBARINFO: u32 = EXTRA_ID_BASE + 342;
    pub const U_GETMENUITEMID: u32 = EXTRA_ID_BASE + 343;
    pub const U_GETMENUITEMINFOW: u32 = EXTRA_ID_BASE + 344;
    pub const U_GETMENUSTATE: u32 = EXTRA_ID_BASE + 345;
    pub const U_GETMENUSTRINGW: u32 = EXTRA_ID_BASE + 346;
    pub const U_GETMESSAGETIME: u32 = EXTRA_ID_BASE + 347;
    pub const U_GETMONITORINFOW: u32 = EXTRA_ID_BASE + 348;
    pub const U_GETPARENT: u32 = EXTRA_ID_BASE + 349;
    pub const U_GETPROPW: u32 = EXTRA_ID_BASE + 350;
    pub const U_GETSCROLLBARINFO: u32 = EXTRA_ID_BASE + 351;
    pub const U_GETSCROLLINFO: u32 = EXTRA_ID_BASE + 352;
    pub const U_GETSCROLLPOS: u32 = EXTRA_ID_BASE + 353;
    pub const U_GETSCROLLRANGE: u32 = EXTRA_ID_BASE + 354;
    pub const U_GETSYSCOLOR: u32 = EXTRA_ID_BASE + 355;
    pub const U_GETSYSCOLORBRUSH: u32 = EXTRA_ID_BASE + 356;
    pub const U_GETUPDATERGN: u32 = EXTRA_ID_BASE + 357;
    pub const U_GETWINDOW: u32 = EXTRA_ID_BASE + 358;
    pub const U_GETWINDOWDC: u32 = EXTRA_ID_BASE + 359;
    pub const U_GETWINDOWLONGPTRW: u32 = EXTRA_ID_BASE + 360;
    pub const U_GETWINDOWLONGW: u32 = EXTRA_ID_BASE + 361;
    pub const U_GETWINDOWPLACEMENT: u32 = EXTRA_ID_BASE + 362;
    pub const U_GETWINDOWTHREADPROCESSID: u32 = EXTRA_ID_BASE + 363;
    pub const U_HIDECARET: u32 = EXTRA_ID_BASE + 364;
    pub const U_INFLATERECT: u32 = EXTRA_ID_BASE + 365;
    pub const U_INSERTMENUITEMW: u32 = EXTRA_ID_BASE + 366;
    pub const U_INSERTMENUW: u32 = EXTRA_ID_BASE + 367;
    pub const U_INTERSECTRECT: u32 = EXTRA_ID_BASE + 368;
    pub const U_ISCHARALPHANUMERICW: u32 = EXTRA_ID_BASE + 369;
    pub const U_ISCHARALPHAW: u32 = EXTRA_ID_BASE + 370;
    pub const U_ISCHARLOWERW: u32 = EXTRA_ID_BASE + 371;
    pub const U_ISCHILD: u32 = EXTRA_ID_BASE + 372;
    pub const U_ISCLIPBOARDFORMATAVAILABLE: u32 = EXTRA_ID_BASE + 373;
    pub const U_ISDIALOGMESSAGEW: u32 = EXTRA_ID_BASE + 374;
    pub const U_ISICONIC: u32 = EXTRA_ID_BASE + 375;
    pub const U_ISWINDOW: u32 = EXTRA_ID_BASE + 376;
    pub const U_ISWINDOWENABLED: u32 = EXTRA_ID_BASE + 377;
    pub const U_ISWINDOWVISIBLE: u32 = EXTRA_ID_BASE + 378;
    pub const U_ISZOOMED: u32 = EXTRA_ID_BASE + 379;
    pub const U_KILLTIMER: u32 = EXTRA_ID_BASE + 380;
    pub const U_LOADBITMAPW: u32 = EXTRA_ID_BASE + 381;
    pub const U_LOADCURSORW: u32 = EXTRA_ID_BASE + 382;
    pub const U_LOADICONW: u32 = EXTRA_ID_BASE + 383;
    pub const U_LOADIMAGEW: u32 = EXTRA_ID_BASE + 384;
    pub const U_LOADMENUW: u32 = EXTRA_ID_BASE + 385;
    pub const U_LOADSTRINGA: u32 = EXTRA_ID_BASE + 386;
    pub const U_LOADSTRINGW: u32 = EXTRA_ID_BASE + 387;
    pub const U_LOCKWINDOWUPDATE: u32 = EXTRA_ID_BASE + 388;
    pub const U_MAPVIRTUALKEYW: u32 = EXTRA_ID_BASE + 389;
    pub const U_MAPWINDOWPOINTS: u32 = EXTRA_ID_BASE + 390;
    pub const U_MESSAGEBEEP: u32 = EXTRA_ID_BASE + 391;
    pub const U_MODIFYMENUW: u32 = EXTRA_ID_BASE + 392;
    pub const U_MONITORFROMPOINT: u32 = EXTRA_ID_BASE + 393;
    pub const U_MONITORFROMRECT: u32 = EXTRA_ID_BASE + 394;
    pub const U_MONITORFROMWINDOW: u32 = EXTRA_ID_BASE + 395;
    pub const U_MOVEWINDOW: u32 = EXTRA_ID_BASE + 396;
    pub const U_MSGWAITFORMULTIPLEOBJECTS: u32 = EXTRA_ID_BASE + 397;
    pub const U_NOTIFYWINEVENT: u32 = EXTRA_ID_BASE + 398;
    pub const U_OFFSETRECT: u32 = EXTRA_ID_BASE + 399;
    pub const U_OPENCLIPBOARD: u32 = EXTRA_ID_BASE + 400;
    pub const U_PTINRECT: u32 = EXTRA_ID_BASE + 401;
    pub const U_REDRAWWINDOW: u32 = EXTRA_ID_BASE + 402;
    pub const U_REGISTERCLIPBOARDFORMATW: u32 = EXTRA_ID_BASE + 403;
    pub const U_REGISTERWINDOWMESSAGEW: u32 = EXTRA_ID_BASE + 404;
    pub const U_RELEASECAPTURE: u32 = EXTRA_ID_BASE + 405;
    pub const U_RELEASEDC: u32 = EXTRA_ID_BASE + 406;
    pub const U_REMOVECLIPBOARDFORMATLISTENER: u32 = EXTRA_ID_BASE + 407;
    pub const U_REMOVEMENU: u32 = EXTRA_ID_BASE + 408;
    pub const U_REMOVEPROPW: u32 = EXTRA_ID_BASE + 409;
    pub const U_SCREENTOCLIENT: u32 = EXTRA_ID_BASE + 410;
    pub const U_SCROLLWINDOW: u32 = EXTRA_ID_BASE + 411;
    pub const U_SENDDLGITEMMESSAGEW: u32 = EXTRA_ID_BASE + 412;
    pub const U_SENDMESSAGETIMEOUTW: u32 = EXTRA_ID_BASE + 413;
    pub const U_SETCAPTURE: u32 = EXTRA_ID_BASE + 414;
    pub const U_SETCARETPOS: u32 = EXTRA_ID_BASE + 415;
    pub const U_SETCLIPBOARDDATA: u32 = EXTRA_ID_BASE + 416;
    pub const U_SETCLIPBOARDVIEWER: u32 = EXTRA_ID_BASE + 417;
    pub const U_SETCURSOR: u32 = EXTRA_ID_BASE + 418;
    pub const U_SETDLGITEMINT: u32 = EXTRA_ID_BASE + 419;
    pub const U_SETFOREGROUNDWINDOW: u32 = EXTRA_ID_BASE + 420;
    pub const U_SETLAYEREDWINDOWATTRIBUTES: u32 = EXTRA_ID_BASE + 421;
    pub const U_SETMENUITEMBITMAPS: u32 = EXTRA_ID_BASE + 422;
    pub const U_SETMENUITEMINFOW: u32 = EXTRA_ID_BASE + 423;
    pub const U_SETPARENT: u32 = EXTRA_ID_BASE + 424;
    pub const U_SETPROPW: u32 = EXTRA_ID_BASE + 425;
    pub const U_SETRECTEMPTY: u32 = EXTRA_ID_BASE + 426;
    pub const U_SETSCROLLINFO: u32 = EXTRA_ID_BASE + 427;
    pub const U_SETSCROLLPOS: u32 = EXTRA_ID_BASE + 428;
    pub const U_SETSCROLLRANGE: u32 = EXTRA_ID_BASE + 429;
    pub const U_SETTIMER: u32 = EXTRA_ID_BASE + 430;
    pub const U_SETWINDOWLONGPTRW: u32 = EXTRA_ID_BASE + 431;
    pub const U_SETWINDOWPLACEMENT: u32 = EXTRA_ID_BASE + 432;
    pub const U_SETWINDOWPOS: u32 = EXTRA_ID_BASE + 433;
    pub const U_SETWINDOWSHOOKEXW: u32 = EXTRA_ID_BASE + 434;
    pub const U_SHOWCARET: u32 = EXTRA_ID_BASE + 435;
    pub const U_SHOWCURSOR: u32 = EXTRA_ID_BASE + 436;
    pub const U_SHOWSCROLLBAR: u32 = EXTRA_ID_BASE + 437;
    pub const U_SYSTEMPARAMETERSINFOA: u32 = EXTRA_ID_BASE + 438;
    pub const U_SYSTEMPARAMETERSINFOW: u32 = EXTRA_ID_BASE + 439;
    pub const U_TOASCII: u32 = EXTRA_ID_BASE + 440;
    pub const U_TRACKMOUSEEVENT: u32 = EXTRA_ID_BASE + 441;
    pub const U_TRACKPOPUPMENUEX: u32 = EXTRA_ID_BASE + 442;
    pub const U_TRANSLATEACCELERATORW: u32 = EXTRA_ID_BASE + 443;
    pub const U_UNHOOKWINDOWSHOOKEX: u32 = EXTRA_ID_BASE + 444;
    pub const U_UNREGISTERCLASSW: u32 = EXTRA_ID_BASE + 445;
    pub const U_VALIDATERECT: u32 = EXTRA_ID_BASE + 446;
    pub const U_WINDOWFROMPOINT: u32 = EXTRA_ID_BASE + 447;
    pub const U_MOUSE_EVENT: u32 = EXTRA_ID_BASE + 448;
    pub const U_WSPRINTFW: u32 = EXTRA_ID_BASE + 449;
    pub const UX_BEGINBUFFEREDANIMATION: u32 = EXTRA_ID_BASE + 450;
    pub const UX_BUFFEREDPAINTRENDERANIMATION: u32 = EXTRA_ID_BASE + 451;
    pub const UX_BUFFEREDPAINTSTOPALLANIMATIONS: u32 = EXTRA_ID_BASE + 452;
    pub const UX_CLOSETHEMEDATA: u32 = EXTRA_ID_BASE + 453;
    pub const UX_DRAWTHEMEBACKGROUND: u32 = EXTRA_ID_BASE + 454;
    pub const UX_DRAWTHEMEPARENTBACKGROUND: u32 = EXTRA_ID_BASE + 455;
    pub const UX_DRAWTHEMETEXTEX: u32 = EXTRA_ID_BASE + 456;
    pub const UX_ENABLETHEMEDIALOGTEXTURE: u32 = EXTRA_ID_BASE + 457;
    pub const UX_ENDBUFFEREDANIMATION: u32 = EXTRA_ID_BASE + 458;
    pub const UX_GETTHEMEBACKGROUNDCONTENTRECT: u32 = EXTRA_ID_BASE + 459;
    pub const UX_GETTHEMECOLOR: u32 = EXTRA_ID_BASE + 460;
    pub const UX_GETTHEMEFONT: u32 = EXTRA_ID_BASE + 461;
    pub const UX_GETTHEMEPARTSIZE: u32 = EXTRA_ID_BASE + 462;
    pub const UX_GETTHEMETRANSITIONDURATION: u32 = EXTRA_ID_BASE + 463;
    pub const UX_OPENTHEMEDATA: u32 = EXTRA_ID_BASE + 464;
    pub const UX_SETWINDOWTHEME: u32 = EXTRA_ID_BASE + 465;
    pub const VN_GETFILEVERSIONINFOSIZEW: u32 = EXTRA_ID_BASE + 466;
    pub const VN_GETFILEVERSIONINFOW: u32 = EXTRA_ID_BASE + 467;
    pub const VN_VERQUERYVALUEW: u32 = EXTRA_ID_BASE + 468;
    pub const WI_INTERNETCRACKURLW: u32 = EXTRA_ID_BASE + 469;
    pub const WT_WINVERIFYTRUST: u32 = EXTRA_ID_BASE + 470;
}

pub const EXTRA_STUBS: &[StubDef] = &[
    // --- advapi32.dll ---
    sd("advapi32.dll", "AllocateAndInitializeSid", eid::A_ALLOCATEANDINITIALIZESID),
    sd("advapi32.dll", "CheckTokenMembership", eid::A_CHECKTOKENMEMBERSHIP),
    sd("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW", eid::A_CONVERTSTRINGSECURITYDESCRIPTORTOSECURITYDESCRIPTORW),
    sd("advapi32.dll", "CryptAcquireContextW", eid::A_CRYPTACQUIRECONTEXTW),
    sd("advapi32.dll", "CryptCreateHash", eid::A_CRYPTCREATEHASH),
    sd("advapi32.dll", "CryptDestroyHash", eid::A_CRYPTDESTROYHASH),
    sd("advapi32.dll", "CryptGetHashParam", eid::A_CRYPTGETHASHPARAM),
    sd("advapi32.dll", "CryptHashData", eid::A_CRYPTHASHDATA),
    sd("advapi32.dll", "CryptReleaseContext", eid::A_CRYPTRELEASECONTEXT),
    sd("advapi32.dll", "FreeSid", eid::A_FREESID),
    sd("advapi32.dll", "GetSidSubAuthority", eid::A_GETSIDSUBAUTHORITY),
    sd("advapi32.dll", "GetSidSubAuthorityCount", eid::A_GETSIDSUBAUTHORITYCOUNT),
    sd("advapi32.dll", "GetTokenInformation", eid::A_GETTOKENINFORMATION),
    sd("advapi32.dll", "IsTextUnicode", eid::A_ISTEXTUNICODE),
    sd("advapi32.dll", "OpenProcessToken", eid::A_OPENPROCESSTOKEN),
    sd("advapi32.dll", "RegGetValueW", eid::A_REGGETVALUEW),
    // --- comctl32.dll ---
    sd("comctl32.dll", "#17", eid::C_17),
    sd("comctl32.dll", "#345", eid::C_345),
    sd("comctl32.dll", "#381", eid::C_381),
    sd("comctl32.dll", "#410", eid::C_410),
    sd("comctl32.dll", "#411", eid::C_411),
    sd("comctl32.dll", "#412", eid::C_412),
    sd("comctl32.dll", "#413", eid::C_413),
    sd("comctl32.dll", "ImageList_AddMasked", eid::C_IMAGELIST_ADDMASKED),
    sd("comctl32.dll", "ImageList_BeginDrag", eid::C_IMAGELIST_BEGINDRAG),
    sd("comctl32.dll", "ImageList_Create", eid::C_IMAGELIST_CREATE),
    sd("comctl32.dll", "ImageList_Destroy", eid::C_IMAGELIST_DESTROY),
    sd("comctl32.dll", "ImageList_DragEnter", eid::C_IMAGELIST_DRAGENTER),
    sd("comctl32.dll", "ImageList_DragMove", eid::C_IMAGELIST_DRAGMOVE),
    sd("comctl32.dll", "ImageList_DragShowNolock", eid::C_IMAGELIST_DRAGSHOWNOLOCK),
    sd("comctl32.dll", "ImageList_Draw", eid::C_IMAGELIST_DRAW),
    sd("comctl32.dll", "ImageList_EndDrag", eid::C_IMAGELIST_ENDDRAG),
    sd("comctl32.dll", "ImageList_GetIcon", eid::C_IMAGELIST_GETICON),
    sd("comctl32.dll", "ImageList_GetIconSize", eid::C_IMAGELIST_GETICONSIZE),
    sd("comctl32.dll", "ImageList_GetImageInfo", eid::C_IMAGELIST_GETIMAGEINFO),
    sd("comctl32.dll", "ImageList_Remove", eid::C_IMAGELIST_REMOVE),
    sd("comctl32.dll", "ImageList_ReplaceIcon", eid::C_IMAGELIST_REPLACEICON),
    sd("comctl32.dll", "ImageList_SetIconSize", eid::C_IMAGELIST_SETICONSIZE),
    sd("comctl32.dll", "_TrackMouseEvent", eid::C__TRACKMOUSEEVENT),
    // --- comdlg32.dll ---
    sd("comdlg32.dll", "ChooseColorW", eid::CD_CHOOSECOLORW),
    sd("comdlg32.dll", "PrintDlgW", eid::CD_PRINTDLGW),
    // --- crypt32.dll ---
    sd("crypt32.dll", "CertFindCertificateInStore", eid::CR_CERTFINDCERTIFICATEINSTORE),
    sd("crypt32.dll", "CertGetCertificateContextProperty", eid::CR_CERTGETCERTIFICATECONTEXTPROPERTY),
    sd("crypt32.dll", "CertGetNameStringW", eid::CR_CERTGETNAMESTRINGW),
    sd("crypt32.dll", "CertNameToStrW", eid::CR_CERTNAMETOSTRW),
    sd("crypt32.dll", "CryptMsgClose", eid::CR_CRYPTMSGCLOSE),
    // --- dbghelp.dll ---
    sd("dbghelp.dll", "ImageNtHeader", eid::DB_IMAGENTHEADER),
    // --- dwmapi.dll ---
    sd("dwmapi.dll", "DwmGetColorizationColor", eid::DW_DWMGETCOLORIZATIONCOLOR),
    sd("dwmapi.dll", "DwmSetWindowAttribute", eid::DW_DWMSETWINDOWATTRIBUTE),
    // --- gdi32.dll ---
    sd("gdi32.dll", "CombineRgn", eid::G_COMBINERGN),
    sd("gdi32.dll", "CreateBitmap", eid::G_CREATEBITMAP),
    sd("gdi32.dll", "CreateCompatibleBitmap", eid::G_CREATECOMPATIBLEBITMAP),
    sd("gdi32.dll", "CreateDIBSection", eid::G_CREATEDIBSECTION),
    sd("gdi32.dll", "CreateFontIndirectW", eid::G_CREATEFONTINDIRECTW),
    sd("gdi32.dll", "CreateFontW", eid::G_CREATEFONTW),
    sd("gdi32.dll", "CreateHatchBrush", eid::G_CREATEHATCHBRUSH),
    sd("gdi32.dll", "CreatePatternBrush", eid::G_CREATEPATTERNBRUSH),
    sd("gdi32.dll", "CreatePen", eid::G_CREATEPEN),
    sd("gdi32.dll", "CreateRectRgn", eid::G_CREATERECTRGN),
    sd("gdi32.dll", "CreateRectRgnIndirect", eid::G_CREATERECTRGNINDIRECT),
    sd("gdi32.dll", "DPtoLP", eid::G_DPTOLP),
    sd("gdi32.dll", "Ellipse", eid::G_ELLIPSE),
    sd("gdi32.dll", "EndDoc", eid::G_ENDDOC),
    sd("gdi32.dll", "EndPage", eid::G_ENDPAGE),
    sd("gdi32.dll", "EnumFontFamiliesExW", eid::G_ENUMFONTFAMILIESEXW),
    sd("gdi32.dll", "ExcludeClipRect", eid::G_EXCLUDECLIPRECT),
    sd("gdi32.dll", "ExtCreatePen", eid::G_EXTCREATEPEN),
    sd("gdi32.dll", "ExtTextOutA", eid::G_EXTTEXTOUTA),
    sd("gdi32.dll", "ExtTextOutW", eid::G_EXTTEXTOUTW),
    sd("gdi32.dll", "GdiAlphaBlend", eid::G_GDIALPHABLEND),
    sd("gdi32.dll", "GetClipRgn", eid::G_GETCLIPRGN),
    sd("gdi32.dll", "GetDIBits", eid::G_GETDIBITS),
    sd("gdi32.dll", "GetDeviceCaps", eid::G_GETDEVICECAPS),
    sd("gdi32.dll", "GetObjectW", eid::G_GETOBJECTW),
    sd("gdi32.dll", "GetPixel", eid::G_GETPIXEL),
    sd("gdi32.dll", "GetROP2", eid::G_GETROP2),
    sd("gdi32.dll", "GetTextExtentExPointA", eid::G_GETTEXTEXTENTEXPOINTA),
    sd("gdi32.dll", "GetTextExtentExPointW", eid::G_GETTEXTEXTENTEXPOINTW),
    sd("gdi32.dll", "GetTextExtentPoint32A", eid::G_GETTEXTEXTENTPOINT32A),
    sd("gdi32.dll", "GetTextExtentPoint32W", eid::G_GETTEXTEXTENTPOINT32W),
    sd("gdi32.dll", "GetTextExtentPointW", eid::G_GETTEXTEXTENTPOINTW),
    sd("gdi32.dll", "GetTextMetricsW", eid::G_GETTEXTMETRICSW),
    sd("gdi32.dll", "IntersectClipRect", eid::G_INTERSECTCLIPRECT),
    sd("gdi32.dll", "LineTo", eid::G_LINETO),
    sd("gdi32.dll", "MoveToEx", eid::G_MOVETOEX),
    sd("gdi32.dll", "OffsetWindowOrgEx", eid::G_OFFSETWINDOWORGEX),
    sd("gdi32.dll", "PatBlt", eid::G_PATBLT),
    sd("gdi32.dll", "Polygon", eid::G_POLYGON),
    sd("gdi32.dll", "Polyline", eid::G_POLYLINE),
    sd("gdi32.dll", "RectVisible", eid::G_RECTVISIBLE),
    sd("gdi32.dll", "RestoreDC", eid::G_RESTOREDC),
    sd("gdi32.dll", "RoundRect", eid::G_ROUNDRECT),
    sd("gdi32.dll", "SaveDC", eid::G_SAVEDC),
    sd("gdi32.dll", "SelectClipRgn", eid::G_SELECTCLIPRGN),
    sd("gdi32.dll", "SetBrushOrgEx", eid::G_SETBRUSHORGEX),
    sd("gdi32.dll", "SetDCBrushColor", eid::G_SETDCBRUSHCOLOR),
    sd("gdi32.dll", "SetDIBits", eid::G_SETDIBITS),
    sd("gdi32.dll", "SetROP2", eid::G_SETROP2),
    sd("gdi32.dll", "SetStretchBltMode", eid::G_SETSTRETCHBLTMODE),
    sd("gdi32.dll", "SetTextAlign", eid::G_SETTEXTALIGN),
    sd("gdi32.dll", "SetWindowOrgEx", eid::G_SETWINDOWORGEX),
    sd("gdi32.dll", "StartDocW", eid::G_STARTDOCW),
    sd("gdi32.dll", "StartPage", eid::G_STARTPAGE),
    sd("gdi32.dll", "StretchBlt", eid::G_STRETCHBLT),
    sd("gdi32.dll", "StretchDIBits", eid::G_STRETCHDIBITS),
    // --- imm32.dll ---
    sd("imm32.dll", "ImmEscapeW", eid::IM_IMMESCAPEW),
    sd("imm32.dll", "ImmGetCompositionStringW", eid::IM_IMMGETCOMPOSITIONSTRINGW),
    sd("imm32.dll", "ImmGetContext", eid::IM_IMMGETCONTEXT),
    sd("imm32.dll", "ImmNotifyIME", eid::IM_IMMNOTIFYIME),
    sd("imm32.dll", "ImmReleaseContext", eid::IM_IMMRELEASECONTEXT),
    sd("imm32.dll", "ImmSetCandidateWindow", eid::IM_IMMSETCANDIDATEWINDOW),
    sd("imm32.dll", "ImmSetCompositionFontW", eid::IM_IMMSETCOMPOSITIONFONTW),
    sd("imm32.dll", "ImmSetCompositionStringW", eid::IM_IMMSETCOMPOSITIONSTRINGW),
    sd("imm32.dll", "ImmSetCompositionWindow", eid::IM_IMMSETCOMPOSITIONWINDOW),
    // --- kernel32.dll ---
    sd("kernel32.dll", "AcquireSRWLockExclusive", eid::K_ACQUIRESRWLOCKEXCLUSIVE),
    sd("kernel32.dll", "AreFileApisANSI", eid::K_AREFILEAPISANSI),
    sd("kernel32.dll", "CancelIo", eid::K_CANCELIO),
    sd("kernel32.dll", "CloseThreadpoolWork", eid::K_CLOSETHREADPOOLWORK),
    sd("kernel32.dll", "CompareFileTime", eid::K_COMPAREFILETIME),
    sd("kernel32.dll", "CompareStringEx", eid::K_COMPARESTRINGEX),
    sd("kernel32.dll", "CompareStringOrdinal", eid::K_COMPARESTRINGORDINAL),
    sd("kernel32.dll", "CompareStringW", eid::K_COMPARESTRINGW),
    sd("kernel32.dll", "CopyFileExW", eid::K_COPYFILEEXW),
    sd("kernel32.dll", "CopyFileW", eid::K_COPYFILEW),
    sd("kernel32.dll", "CreateDirectoryW", eid::K_CREATEDIRECTORYW),
    sd("kernel32.dll", "CreateFileMappingW", eid::K_CREATEFILEMAPPINGW),
    sd("kernel32.dll", "CreateMutexW", eid::K_CREATEMUTEXW),
    sd("kernel32.dll", "CreateThreadpoolWork", eid::K_CREATETHREADPOOLWORK),
    sd("kernel32.dll", "CreateToolhelp32Snapshot", eid::K_CREATETOOLHELP32SNAPSHOT),
    sd("kernel32.dll", "DecodePointer", eid::K_DECODEPOINTER),
    sd("kernel32.dll", "DeleteFileW", eid::K_DELETEFILEW),
    sd("kernel32.dll", "DuplicateHandle", eid::K_DUPLICATEHANDLE),
    sd("kernel32.dll", "EncodePointer", eid::K_ENCODEPOINTER),
    sd("kernel32.dll", "EnumSystemLocalesW", eid::K_ENUMSYSTEMLOCALESW),
    sd("kernel32.dll", "ExpandEnvironmentStringsW", eid::K_EXPANDENVIRONMENTSTRINGSW),
    sd("kernel32.dll", "FileTimeToLocalFileTime", eid::K_FILETIMETOLOCALFILETIME),
    sd("kernel32.dll", "FileTimeToSystemTime", eid::K_FILETIMETOSYSTEMTIME),
    sd("kernel32.dll", "FindFirstFileExW", eid::K_FINDFIRSTFILEEXW),
    sd("kernel32.dll", "FindFirstFileW", eid::K_FINDFIRSTFILEW),
    sd("kernel32.dll", "FindFirstStreamW", eid::K_FINDFIRSTSTREAMW),
    sd("kernel32.dll", "FindNextFileW", eid::K_FINDNEXTFILEW),
    sd("kernel32.dll", "FindResourceW", eid::K_FINDRESOURCEW),
    sd("kernel32.dll", "FormatMessageA", eid::K_FORMATMESSAGEA),
    sd("kernel32.dll", "FormatMessageW", eid::K_FORMATMESSAGEW),
    sd("kernel32.dll", "FreeEnvironmentStringsW", eid::K_FREEENVIRONMENTSTRINGSW),
    sd("kernel32.dll", "FreeLibraryAndExitThread", eid::K_FREELIBRARYANDEXITTHREAD),
    sd("kernel32.dll", "FreeLibraryWhenCallbackReturns", eid::K_FREELIBRARYWHENCALLBACKRETURNS),
    sd("kernel32.dll", "GetApplicationRestartSettings", eid::K_GETAPPLICATIONRESTARTSETTINGS),
    sd("kernel32.dll", "GetCPInfo", eid::K_GETCPINFO),
    sd("kernel32.dll", "GetConsoleOutputCP", eid::K_GETCONSOLEOUTPUTCP),
    sd("kernel32.dll", "GetCurrentDirectoryW", eid::K_GETCURRENTDIRECTORYW),
    sd("kernel32.dll", "GetDateFormatEx", eid::K_GETDATEFORMATEX),
    sd("kernel32.dll", "GetDateFormatW", eid::K_GETDATEFORMATW),
    sd("kernel32.dll", "GetDiskFreeSpaceExW", eid::K_GETDISKFREESPACEEXW),
    sd("kernel32.dll", "GetEnvironmentStringsW", eid::K_GETENVIRONMENTSTRINGSW),
    sd("kernel32.dll", "GetFileAttributesExW", eid::K_GETFILEATTRIBUTESEXW),
    sd("kernel32.dll", "GetFileAttributesW", eid::K_GETFILEATTRIBUTESW),
    sd("kernel32.dll", "GetFileInformationByHandleEx", eid::K_GETFILEINFORMATIONBYHANDLEEX),
    sd("kernel32.dll", "GetFileSizeEx", eid::K_GETFILESIZEEX),
    sd("kernel32.dll", "GetFinalPathNameByHandleW", eid::K_GETFINALPATHNAMEBYHANDLEW),
    sd("kernel32.dll", "GetFullPathNameW", eid::K_GETFULLPATHNAMEW),
    sd("kernel32.dll", "GetLocalTime", eid::K_GETLOCALTIME),
    sd("kernel32.dll", "GetLocaleInfoA", eid::K_GETLOCALEINFOA),
    sd("kernel32.dll", "GetLocaleInfoEx", eid::K_GETLOCALEINFOEX),
    sd("kernel32.dll", "GetLocaleInfoW", eid::K_GETLOCALEINFOW),
    sd("kernel32.dll", "GetLongPathNameW", eid::K_GETLONGPATHNAMEW),
    sd("kernel32.dll", "GetModuleFileNameW", eid::K_GETMODULEFILENAMEW),
    sd("kernel32.dll", "GetModuleHandleExW", eid::K_GETMODULEHANDLEEXW),
    sd("kernel32.dll", "GetNativeSystemInfo", eid::K_GETNATIVESYSTEMINFO),
    sd("kernel32.dll", "GetOEMCP", eid::K_GETOEMCP),
    sd("kernel32.dll", "GetProductInfo", eid::K_GETPRODUCTINFO),
    sd("kernel32.dll", "GetStartupInfoW", eid::K_GETSTARTUPINFOW),
    sd("kernel32.dll", "GetStringTypeExA", eid::K_GETSTRINGTYPEEXA),
    sd("kernel32.dll", "GetStringTypeExW", eid::K_GETSTRINGTYPEEXW),
    sd("kernel32.dll", "GetStringTypeW", eid::K_GETSTRINGTYPEW),
    sd("kernel32.dll", "GetTempPathW", eid::K_GETTEMPPATHW),
    sd("kernel32.dll", "GetTimeFormatEx", eid::K_GETTIMEFORMATEX),
    sd("kernel32.dll", "GetTimeFormatW", eid::K_GETTIMEFORMATW),
    sd("kernel32.dll", "GetTimeZoneInformation", eid::K_GETTIMEZONEINFORMATION),
    sd("kernel32.dll", "GetUserDefaultLCID", eid::K_GETUSERDEFAULTLCID),
    sd("kernel32.dll", "GetVersionExW", eid::K_GETVERSIONEXW),
    sd("kernel32.dll", "GlobalAlloc", eid::K_GLOBALALLOC),
    sd("kernel32.dll", "GlobalFree", eid::K_GLOBALFREE),
    sd("kernel32.dll", "GlobalLock", eid::K_GLOBALLOCK),
    sd("kernel32.dll", "GlobalSize", eid::K_GLOBALSIZE),
    sd("kernel32.dll", "GlobalUnlock", eid::K_GLOBALUNLOCK),
    sd("kernel32.dll", "HeapSize", eid::K_HEAPSIZE),
    sd("kernel32.dll", "InitOnceBeginInitialize", eid::K_INITONCEBEGININITIALIZE),
    sd("kernel32.dll", "InitOnceComplete", eid::K_INITONCECOMPLETE),
    sd("kernel32.dll", "InitializeSListHead", eid::K_INITIALIZESLISTHEAD),
    sd("kernel32.dll", "IsDebuggerPresent", eid::K_ISDEBUGGERPRESENT),
    sd("kernel32.dll", "IsValidCodePage", eid::K_ISVALIDCODEPAGE),
    sd("kernel32.dll", "IsValidLocale", eid::K_ISVALIDLOCALE),
    sd("kernel32.dll", "LCMapStringA", eid::K_LCMAPSTRINGA),
    sd("kernel32.dll", "LCMapStringEx", eid::K_LCMAPSTRINGEX),
    sd("kernel32.dll", "LCMapStringW", eid::K_LCMAPSTRINGW),
    sd("kernel32.dll", "LoadLibraryExW", eid::K_LOADLIBRARYEXW),
    sd("kernel32.dll", "LoadResource", eid::K_LOADRESOURCE),
    sd("kernel32.dll", "LocalAlloc", eid::K_LOCALALLOC),
    sd("kernel32.dll", "LockResource", eid::K_LOCKRESOURCE),
    sd("kernel32.dll", "MapViewOfFile", eid::K_MAPVIEWOFFILE),
    sd("kernel32.dll", "MoveFileExW", eid::K_MOVEFILEEXW),
    sd("kernel32.dll", "MulDiv", eid::K_MULDIV),
    sd("kernel32.dll", "MultiByteToWideChar", eid::K_MULTIBYTETOWIDECHAR),
    sd("kernel32.dll", "OpenFileMappingW", eid::K_OPENFILEMAPPINGW),
    sd("kernel32.dll", "OpenProcess", eid::K_OPENPROCESS),
    sd("kernel32.dll", "Process32FirstW", eid::K_PROCESS32FIRSTW),
    sd("kernel32.dll", "Process32NextW", eid::K_PROCESS32NEXTW),
    sd("kernel32.dll", "QueryFullProcessImageNameW", eid::K_QUERYFULLPROCESSIMAGENAMEW),
    sd("kernel32.dll", "QueueUserAPC", eid::K_QUEUEUSERAPC),
    sd("kernel32.dll", "ReadConsoleW", eid::K_READCONSOLEW),
    sd("kernel32.dll", "ReadDirectoryChangesW", eid::K_READDIRECTORYCHANGESW),
    sd("kernel32.dll", "RegisterApplicationRestart", eid::K_REGISTERAPPLICATIONRESTART),
    sd("kernel32.dll", "ReleaseMutex", eid::K_RELEASEMUTEX),
    sd("kernel32.dll", "ReleaseSRWLockExclusive", eid::K_RELEASESRWLOCKEXCLUSIVE),
    sd("kernel32.dll", "ReplaceFileW", eid::K_REPLACEFILEW),
    sd("kernel32.dll", "RtlUnwind", eid::K_RTLUNWIND),
    sd("kernel32.dll", "SetCurrentDirectoryW", eid::K_SETCURRENTDIRECTORYW),
    sd("kernel32.dll", "SetEnvironmentVariableW", eid::K_SETENVIRONMENTVARIABLEW),
    sd("kernel32.dll", "SetFileAttributesW", eid::K_SETFILEATTRIBUTESW),
    sd("kernel32.dll", "SetFilePointerEx", eid::K_SETFILEPOINTEREX),
    sd("kernel32.dll", "SetFileTime", eid::K_SETFILETIME),
    sd("kernel32.dll", "SetStdHandle", eid::K_SETSTDHANDLE),
    sd("kernel32.dll", "SizeofResource", eid::K_SIZEOFRESOURCE),
    sd("kernel32.dll", "SleepConditionVariableSRW", eid::K_SLEEPCONDITIONVARIABLESRW),
    sd("kernel32.dll", "SleepEx", eid::K_SLEEPEX),
    sd("kernel32.dll", "SubmitThreadpoolWork", eid::K_SUBMITTHREADPOOLWORK),
    sd("kernel32.dll", "SystemTimeToTzSpecificLocalTime", eid::K_SYSTEMTIMETOTZSPECIFICLOCALTIME),
    sd("kernel32.dll", "TryAcquireSRWLockExclusive", eid::K_TRYACQUIRESRWLOCKEXCLUSIVE),
    sd("kernel32.dll", "UnmapViewOfFile", eid::K_UNMAPVIEWOFFILE),
    sd("kernel32.dll", "UnregisterApplicationRestart", eid::K_UNREGISTERAPPLICATIONRESTART),
    sd("kernel32.dll", "WaitForSingleObjectEx", eid::K_WAITFORSINGLEOBJECTEX),
    sd("kernel32.dll", "WideCharToMultiByte", eid::K_WIDECHARTOMULTIBYTE),
    sd("kernel32.dll", "WriteConsoleW", eid::K_WRITECONSOLEW),
    sd("kernel32.dll", "lstrcmpiA", eid::K_LSTRCMPIA),
    sd("kernel32.dll", "lstrcmpiW", eid::K_LSTRCMPIW),
    sd("kernel32.dll", "lstrcpynA", eid::K_LSTRCPYNA),
    sd("kernel32.dll", "lstrcpynW", eid::K_LSTRCPYNW),
    // --- msimg32.dll ---
    sd("msimg32.dll", "AlphaBlend", eid::MS_ALPHABLEND),
    // --- ole32.dll ---
    sd("ole32.dll", "CLSIDFromProgID", eid::O_CLSIDFROMPROGID),
    sd("ole32.dll", "CoCreateGuid", eid::O_COCREATEGUID),
    sd("ole32.dll", "DoDragDrop", eid::O_DODRAGDROP),
    sd("ole32.dll", "OleInitialize", eid::O_OLEINITIALIZE),
    sd("ole32.dll", "OleUninitialize", eid::O_OLEUNINITIALIZE),
    sd("ole32.dll", "RegisterDragDrop", eid::O_REGISTERDRAGDROP),
    sd("ole32.dll", "ReleaseStgMedium", eid::O_RELEASESTGMEDIUM),
    sd("ole32.dll", "RevokeDragDrop", eid::O_REVOKEDRAGDROP),
    // --- oleaut32.dll ---
    sd("oleaut32.dll", "#4", eid::OA_4),
    sd("oleaut32.dll", "#6", eid::OA_6),
    // --- sensapi.dll ---
    sd("sensapi.dll", "IsDestinationReachableW", eid::SN_ISDESTINATIONREACHABLEW),
    sd("sensapi.dll", "IsNetworkAlive", eid::SN_ISNETWORKALIVE),
    // --- shell32.dll ---
    sd("shell32.dll", "#165", eid::S_165),
    sd("shell32.dll", "DragFinish", eid::S_DRAGFINISH),
    sd("shell32.dll", "DragQueryFileW", eid::S_DRAGQUERYFILEW),
    sd("shell32.dll", "DragQueryPoint", eid::S_DRAGQUERYPOINT),
    sd("shell32.dll", "SHCreateItemFromParsingName", eid::S_SHCREATEITEMFROMPARSINGNAME),
    sd("shell32.dll", "SHOpenFolderAndSelectItems", eid::S_SHOPENFOLDERANDSELECTITEMS),
    sd("shell32.dll", "SHParseDisplayName", eid::S_SHPARSEDISPLAYNAME),
    sd("shell32.dll", "Shell_NotifyIconW", eid::S_SHELL_NOTIFYICONW),
    // --- shlwapi.dll ---
    sd("shlwapi.dll", "AssocQueryStringW", eid::SW_ASSOCQUERYSTRINGW),
    sd("shlwapi.dll", "ColorAdjustLuma", eid::SW_COLORADJUSTLUMA),
    sd("shlwapi.dll", "ColorHLSToRGB", eid::SW_COLORHLSTORGB),
    sd("shlwapi.dll", "ColorRGBToHLS", eid::SW_COLORRGBTOHLS),
    sd("shlwapi.dll", "PathAppendW", eid::SW_PATHAPPENDW),
    sd("shlwapi.dll", "PathCanonicalizeW", eid::SW_PATHCANONICALIZEW),
    sd("shlwapi.dll", "PathCombineW", eid::SW_PATHCOMBINEW),
    sd("shlwapi.dll", "PathCompactPathExW", eid::SW_PATHCOMPACTPATHEXW),
    sd("shlwapi.dll", "PathCreateFromUrlW", eid::SW_PATHCREATEFROMURLW),
    sd("shlwapi.dll", "PathFindExtensionW", eid::SW_PATHFINDEXTENSIONW),
    sd("shlwapi.dll", "PathFindFileNameW", eid::SW_PATHFINDFILENAMEW),
    sd("shlwapi.dll", "PathGetDriveNumberW", eid::SW_PATHGETDRIVENUMBERW),
    sd("shlwapi.dll", "PathIsNetworkPathW", eid::SW_PATHISNETWORKPATHW),
    sd("shlwapi.dll", "PathIsRelativeW", eid::SW_PATHISRELATIVEW),
    sd("shlwapi.dll", "PathMatchSpecW", eid::SW_PATHMATCHSPECW),
    sd("shlwapi.dll", "PathRemoveExtensionW", eid::SW_PATHREMOVEEXTENSIONW),
    sd("shlwapi.dll", "PathRemoveFileSpecW", eid::SW_PATHREMOVEFILESPECW),
    sd("shlwapi.dll", "PathStripPathW", eid::SW_PATHSTRIPPATHW),
    // --- user32.dll ---
    sd("user32.dll", "AddClipboardFormatListener", eid::U_ADDCLIPBOARDFORMATLISTENER),
    sd("user32.dll", "AdjustWindowRectEx", eid::U_ADJUSTWINDOWRECTEX),
    sd("user32.dll", "BeginDeferWindowPos", eid::U_BEGINDEFERWINDOWPOS),
    sd("user32.dll", "BringWindowToTop", eid::U_BRINGWINDOWTOTOP),
    sd("user32.dll", "CallNextHookEx", eid::U_CALLNEXTHOOKEX),
    sd("user32.dll", "CallWindowProcW", eid::U_CALLWINDOWPROCW),
    sd("user32.dll", "ChangeClipboardChain", eid::U_CHANGECLIPBOARDCHAIN),
    sd("user32.dll", "ChangeWindowMessageFilterEx", eid::U_CHANGEWINDOWMESSAGEFILTEREX),
    sd("user32.dll", "CharLowerW", eid::U_CHARLOWERW),
    sd("user32.dll", "CharUpperW", eid::U_CHARUPPERW),
    sd("user32.dll", "CheckMenuRadioItem", eid::U_CHECKMENURADIOITEM),
    sd("user32.dll", "ChildWindowFromPointEx", eid::U_CHILDWINDOWFROMPOINTEX),
    sd("user32.dll", "ClientToScreen", eid::U_CLIENTTOSCREEN),
    sd("user32.dll", "CloseClipboard", eid::U_CLOSECLIPBOARD),
    sd("user32.dll", "CreateAcceleratorTableW", eid::U_CREATEACCELERATORTABLEW),
    sd("user32.dll", "CreateCaret", eid::U_CREATECARET),
    sd("user32.dll", "CreateDialogIndirectParamW", eid::U_CREATEDIALOGINDIRECTPARAMW),
    sd("user32.dll", "CreateDialogParamW", eid::U_CREATEDIALOGPARAMW),
    sd("user32.dll", "CreateIconIndirect", eid::U_CREATEICONINDIRECT),
    sd("user32.dll", "DeferWindowPos", eid::U_DEFERWINDOWPOS),
    sd("user32.dll", "DeleteMenu", eid::U_DELETEMENU),
    sd("user32.dll", "DestroyAcceleratorTable", eid::U_DESTROYACCELERATORTABLE),
    sd("user32.dll", "DestroyCaret", eid::U_DESTROYCARET),
    sd("user32.dll", "DestroyCursor", eid::U_DESTROYCURSOR),
    sd("user32.dll", "DestroyIcon", eid::U_DESTROYICON),
    sd("user32.dll", "DialogBoxIndirectParamW", eid::U_DIALOGBOXINDIRECTPARAMW),
    sd("user32.dll", "DrawEdge", eid::U_DRAWEDGE),
    sd("user32.dll", "DrawFocusRect", eid::U_DRAWFOCUSRECT),
    sd("user32.dll", "DrawFrameControl", eid::U_DRAWFRAMECONTROL),
    sd("user32.dll", "DrawIconEx", eid::U_DRAWICONEX),
    sd("user32.dll", "DrawMenuBar", eid::U_DRAWMENUBAR),
    sd("user32.dll", "DrawTextExW", eid::U_DRAWTEXTEXW),
    sd("user32.dll", "DrawTextW", eid::U_DRAWTEXTW),
    sd("user32.dll", "EmptyClipboard", eid::U_EMPTYCLIPBOARD),
    sd("user32.dll", "EnableWindow", eid::U_ENABLEWINDOW),
    sd("user32.dll", "EndDeferWindowPos", eid::U_ENDDEFERWINDOWPOS),
    sd("user32.dll", "EnumChildWindows", eid::U_ENUMCHILDWINDOWS),
    sd("user32.dll", "EnumDisplayMonitors", eid::U_ENUMDISPLAYMONITORS),
    sd("user32.dll", "EnumThreadWindows", eid::U_ENUMTHREADWINDOWS),
    sd("user32.dll", "EqualRect", eid::U_EQUALRECT),
    sd("user32.dll", "FillRect", eid::U_FILLRECT),
    sd("user32.dll", "FindWindowExW", eid::U_FINDWINDOWEXW),
    sd("user32.dll", "FindWindowW", eid::U_FINDWINDOWW),
    sd("user32.dll", "FlashWindowEx", eid::U_FLASHWINDOWEX),
    sd("user32.dll", "FrameRect", eid::U_FRAMERECT),
    sd("user32.dll", "GetActiveWindow", eid::U_GETACTIVEWINDOW),
    sd("user32.dll", "GetAncestor", eid::U_GETANCESTOR),
    sd("user32.dll", "GetCapture", eid::U_GETCAPTURE),
    sd("user32.dll", "GetCaretBlinkTime", eid::U_GETCARETBLINKTIME),
    sd("user32.dll", "GetClassNameA", eid::U_GETCLASSNAMEA),
    sd("user32.dll", "GetClassNameW", eid::U_GETCLASSNAMEW),
    sd("user32.dll", "GetClipboardData", eid::U_GETCLIPBOARDDATA),
    sd("user32.dll", "GetComboBoxInfo", eid::U_GETCOMBOBOXINFO),
    sd("user32.dll", "GetCursorPos", eid::U_GETCURSORPOS),
    sd("user32.dll", "GetDC", eid::U_GETDC),
    sd("user32.dll", "GetDCEx", eid::U_GETDCEX),
    sd("user32.dll", "GetDlgCtrlID", eid::U_GETDLGCTRLID),
    sd("user32.dll", "GetDlgItemInt", eid::U_GETDLGITEMINT),
    sd("user32.dll", "GetDoubleClickTime", eid::U_GETDOUBLECLICKTIME),
    sd("user32.dll", "GetFocus", eid::U_GETFOCUS),
    sd("user32.dll", "GetIconInfo", eid::U_GETICONINFO),
    sd("user32.dll", "GetKeyState", eid::U_GETKEYSTATE),
    sd("user32.dll", "GetKeyboardLayout", eid::U_GETKEYBOARDLAYOUT),
    sd("user32.dll", "GetKeyboardState", eid::U_GETKEYBOARDSTATE),
    sd("user32.dll", "GetLastActivePopup", eid::U_GETLASTACTIVEPOPUP),
    sd("user32.dll", "GetMenuBarInfo", eid::U_GETMENUBARINFO),
    sd("user32.dll", "GetMenuItemID", eid::U_GETMENUITEMID),
    sd("user32.dll", "GetMenuItemInfoW", eid::U_GETMENUITEMINFOW),
    sd("user32.dll", "GetMenuState", eid::U_GETMENUSTATE),
    sd("user32.dll", "GetMenuStringW", eid::U_GETMENUSTRINGW),
    sd("user32.dll", "GetMessageTime", eid::U_GETMESSAGETIME),
    sd("user32.dll", "GetMonitorInfoW", eid::U_GETMONITORINFOW),
    sd("user32.dll", "GetParent", eid::U_GETPARENT),
    sd("user32.dll", "GetPropW", eid::U_GETPROPW),
    sd("user32.dll", "GetScrollBarInfo", eid::U_GETSCROLLBARINFO),
    sd("user32.dll", "GetScrollInfo", eid::U_GETSCROLLINFO),
    sd("user32.dll", "GetScrollPos", eid::U_GETSCROLLPOS),
    sd("user32.dll", "GetScrollRange", eid::U_GETSCROLLRANGE),
    sd("user32.dll", "GetSysColor", eid::U_GETSYSCOLOR),
    sd("user32.dll", "GetSysColorBrush", eid::U_GETSYSCOLORBRUSH),
    sd("user32.dll", "GetUpdateRgn", eid::U_GETUPDATERGN),
    sd("user32.dll", "GetWindow", eid::U_GETWINDOW),
    sd("user32.dll", "GetWindowDC", eid::U_GETWINDOWDC),
    sd("user32.dll", "GetWindowLongPtrW", eid::U_GETWINDOWLONGPTRW),
    sd("user32.dll", "GetWindowLongW", eid::U_GETWINDOWLONGW),
    sd("user32.dll", "GetWindowPlacement", eid::U_GETWINDOWPLACEMENT),
    sd("user32.dll", "GetWindowThreadProcessId", eid::U_GETWINDOWTHREADPROCESSID),
    sd("user32.dll", "HideCaret", eid::U_HIDECARET),
    sd("user32.dll", "InflateRect", eid::U_INFLATERECT),
    sd("user32.dll", "InsertMenuItemW", eid::U_INSERTMENUITEMW),
    sd("user32.dll", "InsertMenuW", eid::U_INSERTMENUW),
    sd("user32.dll", "IntersectRect", eid::U_INTERSECTRECT),
    sd("user32.dll", "IsCharAlphaNumericW", eid::U_ISCHARALPHANUMERICW),
    sd("user32.dll", "IsCharAlphaW", eid::U_ISCHARALPHAW),
    sd("user32.dll", "IsCharLowerW", eid::U_ISCHARLOWERW),
    sd("user32.dll", "IsChild", eid::U_ISCHILD),
    sd("user32.dll", "IsClipboardFormatAvailable", eid::U_ISCLIPBOARDFORMATAVAILABLE),
    sd("user32.dll", "IsDialogMessageW", eid::U_ISDIALOGMESSAGEW),
    sd("user32.dll", "IsIconic", eid::U_ISICONIC),
    sd("user32.dll", "IsWindow", eid::U_ISWINDOW),
    sd("user32.dll", "IsWindowEnabled", eid::U_ISWINDOWENABLED),
    sd("user32.dll", "IsWindowVisible", eid::U_ISWINDOWVISIBLE),
    sd("user32.dll", "IsZoomed", eid::U_ISZOOMED),
    sd("user32.dll", "KillTimer", eid::U_KILLTIMER),
    sd("user32.dll", "LoadBitmapW", eid::U_LOADBITMAPW),
    sd("user32.dll", "LoadCursorW", eid::U_LOADCURSORW),
    sd("user32.dll", "LoadIconW", eid::U_LOADICONW),
    sd("user32.dll", "LoadImageW", eid::U_LOADIMAGEW),
    sd("user32.dll", "LoadMenuW", eid::U_LOADMENUW),
    sd("user32.dll", "LoadStringA", eid::U_LOADSTRINGA),
    sd("user32.dll", "LoadStringW", eid::U_LOADSTRINGW),
    sd("user32.dll", "LockWindowUpdate", eid::U_LOCKWINDOWUPDATE),
    sd("user32.dll", "MapVirtualKeyW", eid::U_MAPVIRTUALKEYW),
    sd("user32.dll", "MapWindowPoints", eid::U_MAPWINDOWPOINTS),
    sd("user32.dll", "MessageBeep", eid::U_MESSAGEBEEP),
    sd("user32.dll", "ModifyMenuW", eid::U_MODIFYMENUW),
    sd("user32.dll", "MonitorFromPoint", eid::U_MONITORFROMPOINT),
    sd("user32.dll", "MonitorFromRect", eid::U_MONITORFROMRECT),
    sd("user32.dll", "MonitorFromWindow", eid::U_MONITORFROMWINDOW),
    sd("user32.dll", "MoveWindow", eid::U_MOVEWINDOW),
    sd("user32.dll", "MsgWaitForMultipleObjects", eid::U_MSGWAITFORMULTIPLEOBJECTS),
    sd("user32.dll", "NotifyWinEvent", eid::U_NOTIFYWINEVENT),
    sd("user32.dll", "OffsetRect", eid::U_OFFSETRECT),
    sd("user32.dll", "OpenClipboard", eid::U_OPENCLIPBOARD),
    sd("user32.dll", "PtInRect", eid::U_PTINRECT),
    sd("user32.dll", "RedrawWindow", eid::U_REDRAWWINDOW),
    sd("user32.dll", "RegisterClipboardFormatW", eid::U_REGISTERCLIPBOARDFORMATW),
    sd("user32.dll", "RegisterWindowMessageW", eid::U_REGISTERWINDOWMESSAGEW),
    sd("user32.dll", "ReleaseCapture", eid::U_RELEASECAPTURE),
    sd("user32.dll", "ReleaseDC", eid::U_RELEASEDC),
    sd("user32.dll", "RemoveClipboardFormatListener", eid::U_REMOVECLIPBOARDFORMATLISTENER),
    sd("user32.dll", "RemoveMenu", eid::U_REMOVEMENU),
    sd("user32.dll", "RemovePropW", eid::U_REMOVEPROPW),
    sd("user32.dll", "ScreenToClient", eid::U_SCREENTOCLIENT),
    sd("user32.dll", "ScrollWindow", eid::U_SCROLLWINDOW),
    sd("user32.dll", "SendDlgItemMessageW", eid::U_SENDDLGITEMMESSAGEW),
    sd("user32.dll", "SendMessageTimeoutW", eid::U_SENDMESSAGETIMEOUTW),
    sd("user32.dll", "SetCapture", eid::U_SETCAPTURE),
    sd("user32.dll", "SetCaretPos", eid::U_SETCARETPOS),
    sd("user32.dll", "SetClipboardData", eid::U_SETCLIPBOARDDATA),
    sd("user32.dll", "SetClipboardViewer", eid::U_SETCLIPBOARDVIEWER),
    sd("user32.dll", "SetCursor", eid::U_SETCURSOR),
    sd("user32.dll", "SetDlgItemInt", eid::U_SETDLGITEMINT),
    sd("user32.dll", "SetForegroundWindow", eid::U_SETFOREGROUNDWINDOW),
    sd("user32.dll", "SetLayeredWindowAttributes", eid::U_SETLAYEREDWINDOWATTRIBUTES),
    sd("user32.dll", "SetMenuItemBitmaps", eid::U_SETMENUITEMBITMAPS),
    sd("user32.dll", "SetMenuItemInfoW", eid::U_SETMENUITEMINFOW),
    sd("user32.dll", "SetParent", eid::U_SETPARENT),
    sd("user32.dll", "SetPropW", eid::U_SETPROPW),
    sd("user32.dll", "SetRectEmpty", eid::U_SETRECTEMPTY),
    sd("user32.dll", "SetScrollInfo", eid::U_SETSCROLLINFO),
    sd("user32.dll", "SetScrollPos", eid::U_SETSCROLLPOS),
    sd("user32.dll", "SetScrollRange", eid::U_SETSCROLLRANGE),
    sd("user32.dll", "SetTimer", eid::U_SETTIMER),
    sd("user32.dll", "SetWindowLongPtrW", eid::U_SETWINDOWLONGPTRW),
    sd("user32.dll", "SetWindowPlacement", eid::U_SETWINDOWPLACEMENT),
    sd("user32.dll", "SetWindowPos", eid::U_SETWINDOWPOS),
    sd("user32.dll", "SetWindowsHookExW", eid::U_SETWINDOWSHOOKEXW),
    sd("user32.dll", "ShowCaret", eid::U_SHOWCARET),
    sd("user32.dll", "ShowCursor", eid::U_SHOWCURSOR),
    sd("user32.dll", "ShowScrollBar", eid::U_SHOWSCROLLBAR),
    sd("user32.dll", "SystemParametersInfoA", eid::U_SYSTEMPARAMETERSINFOA),
    sd("user32.dll", "SystemParametersInfoW", eid::U_SYSTEMPARAMETERSINFOW),
    sd("user32.dll", "ToAscii", eid::U_TOASCII),
    sd("user32.dll", "TrackMouseEvent", eid::U_TRACKMOUSEEVENT),
    sd("user32.dll", "TrackPopupMenuEx", eid::U_TRACKPOPUPMENUEX),
    sd("user32.dll", "TranslateAcceleratorW", eid::U_TRANSLATEACCELERATORW),
    sd("user32.dll", "UnhookWindowsHookEx", eid::U_UNHOOKWINDOWSHOOKEX),
    sd("user32.dll", "UnregisterClassW", eid::U_UNREGISTERCLASSW),
    sd("user32.dll", "ValidateRect", eid::U_VALIDATERECT),
    sd("user32.dll", "WindowFromPoint", eid::U_WINDOWFROMPOINT),
    sd("user32.dll", "mouse_event", eid::U_MOUSE_EVENT),
    sd("user32.dll", "wsprintfW", eid::U_WSPRINTFW),
    // --- uxtheme.dll ---
    sd("uxtheme.dll", "BeginBufferedAnimation", eid::UX_BEGINBUFFEREDANIMATION),
    sd("uxtheme.dll", "BufferedPaintRenderAnimation", eid::UX_BUFFEREDPAINTRENDERANIMATION),
    sd("uxtheme.dll", "BufferedPaintStopAllAnimations", eid::UX_BUFFEREDPAINTSTOPALLANIMATIONS),
    sd("uxtheme.dll", "CloseThemeData", eid::UX_CLOSETHEMEDATA),
    sd("uxtheme.dll", "DrawThemeBackground", eid::UX_DRAWTHEMEBACKGROUND),
    sd("uxtheme.dll", "DrawThemeParentBackground", eid::UX_DRAWTHEMEPARENTBACKGROUND),
    sd("uxtheme.dll", "DrawThemeTextEx", eid::UX_DRAWTHEMETEXTEX),
    sd("uxtheme.dll", "EnableThemeDialogTexture", eid::UX_ENABLETHEMEDIALOGTEXTURE),
    sd("uxtheme.dll", "EndBufferedAnimation", eid::UX_ENDBUFFEREDANIMATION),
    sd("uxtheme.dll", "GetThemeBackgroundContentRect", eid::UX_GETTHEMEBACKGROUNDCONTENTRECT),
    sd("uxtheme.dll", "GetThemeColor", eid::UX_GETTHEMECOLOR),
    sd("uxtheme.dll", "GetThemeFont", eid::UX_GETTHEMEFONT),
    sd("uxtheme.dll", "GetThemePartSize", eid::UX_GETTHEMEPARTSIZE),
    sd("uxtheme.dll", "GetThemeTransitionDuration", eid::UX_GETTHEMETRANSITIONDURATION),
    sd("uxtheme.dll", "OpenThemeData", eid::UX_OPENTHEMEDATA),
    sd("uxtheme.dll", "SetWindowTheme", eid::UX_SETWINDOWTHEME),
    // --- version.dll ---
    sd("version.dll", "GetFileVersionInfoSizeW", eid::VN_GETFILEVERSIONINFOSIZEW),
    sd("version.dll", "GetFileVersionInfoW", eid::VN_GETFILEVERSIONINFOW),
    sd("version.dll", "VerQueryValueW", eid::VN_VERQUERYVALUEW),
    // --- wininet.dll ---
    sd("wininet.dll", "InternetCrackUrlW", eid::WI_INTERNETCRACKURLW),
    // --- wintrust.dll ---
    sd("wintrust.dll", "WinVerifyTrust", eid::WT_WINVERIFYTRUST),
]; 

pub mod xid {
    use super::EXTRA_ID_BASE;
    pub const CD_GETOPENFILENAMEW: u32 = EXTRA_ID_BASE + 600;
    pub const CD_GETSAVEFILENAMEW: u32 = EXTRA_ID_BASE + 601;
    pub const CD_CHOOSEFONTW: u32 = EXTRA_ID_BASE + 602;
    pub const CD_COMMDLGEXTENDEDERROR: u32 = EXTRA_ID_BASE + 603;
    pub const SW_STRSTRIW: u32 = EXTRA_ID_BASE + 610;
    pub const SW_STRSTRW: u32 = EXTRA_ID_BASE + 611;
    pub const SW_STRCHRW: u32 = EXTRA_ID_BASE + 612;
    pub const SW_STRCMPIW: u32 = EXTRA_ID_BASE + 613;
    pub const SW_STRCMPNIW: u32 = EXTRA_ID_BASE + 614;
    pub const SW_STRCPYW: u32 = EXTRA_ID_BASE + 615;
    pub const SW_STRCATW: u32 = EXTRA_ID_BASE + 616;
    pub const SW_PATHFILEEXISTSW: u32 = EXTRA_ID_BASE + 617;
    pub const SW_PATHREMOVEBACKSLASHW: u32 = EXTRA_ID_BASE + 618;
    pub const SW_PATHADDBACKSLASHW: u32 = EXTRA_ID_BASE + 619;
    pub const SW_SHGETVALUEW: u32 = EXTRA_ID_BASE + 620;
    pub const C_SETWINDOWSUBCLASS: u32 = EXTRA_ID_BASE + 630;
    pub const C_GETWINDOWSUBCLASS: u32 = EXTRA_ID_BASE + 631;
    pub const C_REMOVEWINDOWSUBCLASS: u32 = EXTRA_ID_BASE + 632;
    pub const C_DEFSUBCLASSPROC: u32 = EXTRA_ID_BASE + 633;
    pub const S_SHADDFROMPROPSHEETEXTARRAY: u32 = EXTRA_ID_BASE + 640;
}

pub const EXTRA_STUBS_2: &[StubDef] = &[
    sd("comdlg32.dll", "GetOpenFileNameW", xid::CD_GETOPENFILENAMEW),
    sd("comdlg32.dll", "GetSaveFileNameW", xid::CD_GETSAVEFILENAMEW),
    sd("comdlg32.dll", "ChooseFontW", xid::CD_CHOOSEFONTW),
    sd("comdlg32.dll", "CommDlgExtendedError", xid::CD_COMMDLGEXTENDEDERROR),
    sd("shlwapi.dll", "StrStrIW", xid::SW_STRSTRIW),
    sd("shlwapi.dll", "StrStrW", xid::SW_STRSTRW),
    sd("shlwapi.dll", "StrChrW", xid::SW_STRCHRW),
    sd("shlwapi.dll", "StrCmpIW", xid::SW_STRCMPIW),
    sd("shlwapi.dll", "StrCmpNIW", xid::SW_STRCMPNIW),
    sd("shlwapi.dll", "StrCpyW", xid::SW_STRCPYW),
    sd("shlwapi.dll", "StrCatW", xid::SW_STRCATW),
    sd("shlwapi.dll", "PathFileExistsW", xid::SW_PATHFILEEXISTSW),
    sd("shlwapi.dll", "PathRemoveBackslashW", xid::SW_PATHREMOVEBACKSLASHW),
    sd("shlwapi.dll", "PathAddBackslashW", xid::SW_PATHADDBACKSLASHW),
    sd("shlwapi.dll", "SHGetValueW", xid::SW_SHGETVALUEW),
    sd("comctl32.dll", "SetWindowSubclass", xid::C_SETWINDOWSUBCLASS),
    sd("comctl32.dll", "GetWindowSubclass", xid::C_GETWINDOWSUBCLASS),
    sd("comctl32.dll", "RemoveWindowSubclass", xid::C_REMOVEWINDOWSUBCLASS),
    sd("comctl32.dll", "DefSubclassProc", xid::C_DEFSUBCLASSPROC),
    sd("shell32.dll", "SHAddFromPropSheetExtArray", xid::S_SHADDFROMPROPSHEETEXTARRAY),
];

fn arg(frame: &InterruptFrame, idx: usize) -> u64 {
    match idx {
        0 => frame.r10,
        1 => frame.rdx,
        2 => frame.r8,
        3 => frame.r9,
        n => {
            let off = 0x28 + (n - 4) * 8;
            let mut b = [0u8; 8];
            if api::rd_bytes(frame.rsp.wrapping_add(off as u64), &mut b) {
                u64::from_le_bytes(b)
            } else {
                0
            }
        }
    }
}

fn wstr(addr: u64, max: usize) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    api::rd_wide(addr, max)
}

fn astr(addr: u64, max: usize) -> Option<String> {
    if addr == 0 {
        return Some(String::new());
    }
    let raw = api::rd_cstr(addr, max)?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn read_wide_units(addr: u64, cch: i32, max: usize) -> Option<Vec<u16>> {
    if addr == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let limit = if cch < 0 { max } else { (cch as usize).min(max) };
    for i in 0..limit {
        let mut b = [0u8; 2];
        if !api::rd_bytes(addr + (i as u64) * 2, &mut b) {
            return None;
        }
        let u = u16::from_le_bytes(b);
        out.push(u);
        if cch < 0 && u == 0 {
            break;
        }
    }
    Some(out)
}

fn read_ansi_bytes(addr: u64, cb: i32, max: usize) -> Option<Vec<u8>> {
    if addr == 0 {
        return Some(Vec::new());
    }
    if cb < 0 {
        let mut raw = api::rd_cstr(addr, max)?;
        raw.push(0);
        return Some(raw);
    }
    let mut v = vec![0u8; (cb as usize).min(max)];
    if !api::rd_bytes(addr, &mut v) {
        return None;
    }
    Some(v)
}

fn multibyte_to_wide(cp: u32, src: u64, cb: i32, dst: u64, cch: i32) -> u64 {
    let Some(bytes) = read_ansi_bytes(src, cb, 32768) else {
        return 0;
    };
    let text: String = if cp == 65001 {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        bytes.iter().map(|&b| b as char).collect()
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    if dst == 0 || cch == 0 {
        return units.len() as u64;
    }
    let n = units.len().min(cch as usize);
    for (i, u) in units[..n].iter().enumerate() {
        if !api::wr_bytes(dst + (i as u64) * 2, &u.to_le_bytes()) {
            return 0;
        }
    }
    n as u64
}

fn wide_char_to_multi_byte(cp: u32, src: u64, cch: i32, dst: u64, cb: i32) -> u64 {
    let Some(units) = read_wide_units(src, cch, 32768) else {
        return 0;
    };
    let mut out: Vec<u8> = Vec::with_capacity(units.len());
    if cp == 65001 {
        let text = String::from_utf16_lossy(&units);
        out.extend_from_slice(text.as_bytes());
    } else {
        for &u in &units {
            out.push(if u < 256 { u as u8 } else { b'?' });
        }
    }
    if dst == 0 || cb == 0 {
        return out.len() as u64;
    }
    let n = out.len().min(cb as usize);
    if !api::wr_bytes(dst, &out[..n]) {
        return 0;
    }
    n as u64
}

fn lcmap_string(flags: u32, src: u64, cch: i32, dst: u64, cch_dst: i32) -> u64 {
    let Some(units) = read_wide_units(src, cch, 32768) else {
        return 0;
    };
    let mut text = String::from_utf16_lossy(&units);
    if flags & 0x0000_0100 != 0 {
        text = text.to_lowercase();
    } else if flags & 0x0000_0200 != 0 {
        text = text.to_uppercase();
    }
    let out: Vec<u16> = text.encode_utf16().collect();
    if dst == 0 || cch_dst == 0 {
        return out.len() as u64;
    }
    let n = out.len().min(cch_dst as usize);
    for (i, u) in out[..n].iter().enumerate() {
        if !api::wr_bytes(dst + (i as u64) * 2, &u.to_le_bytes()) {
            return 0;
        }
    }
    n as u64
}

fn compare_string(flags: u32, s1: u64, c1: i32, s2: u64, c2: i32) -> u64 {
    let mut a = read_wide_units(s1, c1, 32768).unwrap_or_default();
    let mut b = read_wide_units(s2, c2, 32768).unwrap_or_default();
    if a.last() == Some(&0) {
        a.pop();
    }
    if b.last() == Some(&0) {
        b.pop();
    }
    let ci = flags & 1 != 0;
    let ta: String = String::from_utf16_lossy(&a);
    let tb: String = String::from_utf16_lossy(&b);
    let (ta, tb) = if ci {
        (ta.to_lowercase(), tb.to_lowercase())
    } else {
        (ta, tb)
    };
    let mut ia = ta.encode_utf16();
    let mut ib = tb.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return 2,
            (None, Some(_)) => return 1,
            (Some(_), None) => return 3,
            (Some(x), Some(y)) if x != y => return if x < y { 1 } else { 3 },
            _ => {}
        }
    }
}

fn unix_to_systemtime(unix: u64) -> [u16; 8] {
    let days = (unix / 86400) as i64;
    let rem = unix % 86400;
    let hour = (rem / 3600) as u16;
    let min = ((rem % 3600) / 60) as u16;
    let sec = (rem % 60) as u16;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    let year = (y + if m <= 2 { 1 } else { 0 }) as u16;
    let dow = (days + 4).rem_euclid(7) as u16;
    [year, m, dow, d, hour, min, sec, 0]
}

fn systemtime_from_mem(addr: u64) -> Option<[u16; 8]> {
    let mut raw = [0u8; 16];
    if !api::rd_bytes(addr, &mut raw) {
        return None;
    }
    let mut st = [0u16; 8];
    for (i, slot) in st.iter_mut().enumerate() {
        *slot = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]);
    }
    Some(st)
}

fn write_systemtime(addr: u64, st: &[u16; 8]) -> bool {
    let mut raw = [0u8; 16];
    for (i, v) in st.iter().enumerate() {
        raw[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    api::wr_bytes(addr, &raw)
}

fn systemtime_to_unix(st: &[u16; 8]) -> u64 {
    let y = st[0] as i64;
    let m = st[1] as i64;
    let d = st[3] as i64;
    let yy = if m <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = (yy - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    let secs = days * 86400 + st[4] as i64 * 3600 + st[5] as i64 * 60 + st[6] as i64;
    secs.max(0) as u64
}

fn format_datetime(st: &[u16; 8], date: bool) -> String {
    use alloc::format;
    if date {
        format!("{:02}/{:02}/{:04}", st[1], st[3], st[0])
    } else {
        format!("{:02}:{:02}:{:02}", st[4], st[5], st[6])
    }
}

fn default_extra(stub_id: u32) -> u64 {
    // Neutral fallback for entry points that only probe optional features.
    let _ = stub_id;
    api::set_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED
    0
}

// --- shared string comparison (user32/shlwapi/kernel32) -------------------------

fn cmp_str(a: &str, b: &str) -> i32 {
    match a.as_bytes().cmp(b.as_bytes()) {
        core::cmp::Ordering::Less => -1,
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Greater => 1,
    }
}

// --- shared state for the extra user32 entry points ---------------------------

struct TimerObj {
    pid: u32,
    hwnd: u64,
    id: u32,
    interval_ms: u32,
    due_ms: u32,
}

struct ExtraState {
    props: Vec<(u32, u64, String, u64)>,
    userdata: Vec<(u32, u64, u64)>,
    timers: Vec<TimerObj>,
    next_timer: u32,
    capture: Vec<(u32, u64)>,
    next_msg_id: u32,
    reg_msgs: Vec<(String, u32)>,
    mutex_seq: u32,
    clipboard: Vec<(u32, Vec<u8>)>,
    scroll: Vec<(u32, u64, i32, i32, i32, i32)>,
    image_lists: Vec<(u32, u64, i32, i32)>,
}

impl ExtraState {
    const fn new() -> Self {
        Self {
            props: Vec::new(),
            userdata: Vec::new(),
            timers: Vec::new(),
            next_timer: 1,
            capture: Vec::new(),
            next_msg_id: 0xC000,
            reg_msgs: Vec::new(),
            mutex_seq: 1,
            clipboard: Vec::new(),
            scroll: Vec::new(),
            image_lists: Vec::new(),
        }
    }
}

static EXTRA: IrqLock<ExtraState> = IrqLock::new(ExtraState::new());

fn now_ms() -> u32 {
    (crate::interrupts::ticks() * 10) as u32
}

/// Called from `gui::next_message_step`: returns `(hwnd, timer id)` for a timer
/// that has become due in `pid`'s message queue.
pub(super) fn take_due_timer(pid: u32, now: u32) -> Option<(u64, u32)> {
    EXTRA.with(|e| {
        let due = e
            .timers
            .iter_mut()
            .find(|t| t.pid == pid && t.interval_ms > 0 && (now.wrapping_sub(t.due_ms) as i32) >= 0)?;
        due.due_ms = now.wrapping_add(due.interval_ms);
        Some((due.hwnd, due.id))
    })
}

fn cleanup_task_state(pid: u32) {
    EXTRA.with(|e| {
        e.props.retain(|p| p.0 != pid);
        e.userdata.retain(|p| p.0 != pid);
        e.timers.retain(|t| t.pid != pid);
        e.capture.retain(|c| c.0 != pid);
        e.scroll.retain(|s| s.0 != pid);
        e.image_lists.retain(|s| s.0 != pid);
    });
}

fn prop_key(pid: u32, hwnd: u64, name_ptr: u64) -> Option<String> {
    if name_ptr == 0 {
        return None;
    }
    if name_ptr < 0x10000 {
        let _ = pid;
        let _ = hwnd;
        return Some(String::from("#atom") + &name_ptr.to_string());
    }
    wstr(name_ptr, 128)
}

fn get_userdata(pid: u32, hwnd: u64) -> u64 {
    EXTRA.with(|e| {
        e.userdata
            .iter()
            .find(|u| u.0 == pid && u.1 == hwnd)
            .map(|u| u.2)
            .unwrap_or(0)
    })
}

fn set_userdata(pid: u32, hwnd: u64, val: u64) -> u64 {
    EXTRA.with(|e| {
        if let Some(u) = e.userdata.iter_mut().find(|u| u.0 == pid && u.1 == hwnd) {
            let old = u.2;
            u.2 = val;
            old
        } else {
            e.userdata.push((pid, hwnd, val));
            0
        }
    })
}

fn rect_read(addr: u64) -> Option<(i32, i32, i32, i32)> {
    let mut raw = [0u8; 16];
    if addr == 0 || !api::rd_bytes(addr, &mut raw) {
        return None;
    }
    Some((
        i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
    ))
}

fn rect_write(addr: u64, r: (i32, i32, i32, i32)) -> bool {
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&r.0.to_le_bytes());
    raw[4..8].copy_from_slice(&r.1.to_le_bytes());
    raw[8..12].copy_from_slice(&r.2.to_le_bytes());
    raw[12..16].copy_from_slice(&r.3.to_le_bytes());
    api::wr_bytes(addr, &raw)
}

fn sys_color(index: u32) -> u32 {
    match index {
        0 => 0x0000_0000, // SCROLLBAR
        1 => 0x00FF_FFFF, // BACKGROUND (desktop: white-ish)
        2 => 0x00C0_C0C0, // ACTIVECAPTION
        3 => 0x00C0_C0C0, // INACTIVECAPTION
        4 => 0x00E0_E0E0, // MENU
        5 => 0x00FF_FFFF, // WINDOW
        6 => 0x0000_0000, // WINDOWFRAME
        7 => 0x0000_0000, // MENUTEXT
        8 => 0x0000_0000, // WINDOWTEXT
        9 => 0x00C0_C0C0, // CAPTIONTEXT
        10 => 0x00E0_E0E0, // ACTIVEBORDER
        11 => 0x00E0_E0E0, // INACTIVEBORDER
        12 => 0x00F0_F0F0, // APPWORKSPACE
        13 => 0x00C0_C0C0, // HIGHLIGHT
        14 => 0x00FF_FFFF, // HIGHLIGHTTEXT
        15 => 0x00F0_F0F0, // BTNFACE
        16 => 0x00A0_A0A0, // BTNSHADOW
        17 => 0x0080_8080, // GRAYTEXT
        18 => 0x0000_0000, // BTNTEXT
        19 => 0x00FF_FFFF, // INACTIVECAPTIONTEXT
        20 => 0x00F0_F0F0, // BTNHIGHLIGHT
        _ => 0x00F0_F0F0,
    }
}

fn user32_call(id: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let mut f = InterruptFrame::zeroed();
    f.r10 = a0;
    f.rdx = a1;
    f.r8 = a2;
    f.r9 = a3;
    match crate::win32::gui::dispatch_user(id, &mut f) {
        Win32Action::Value(v) => v,
        _ => 0,
    }
}

fn gdi_call(id: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let mut f = InterruptFrame::zeroed();
    f.r10 = a0;
    f.rdx = a1;
    f.r8 = a2;
    f.r9 = a3;
    match crate::win32::gui::dispatch_gdi(id, &mut f) {
        Win32Action::Value(v) => v,
        _ => 0,
    }
}


// --- pointer helpers -------------------------------------------------------------

fn read_u32_ptr(addr: u64) -> Option<u32> {
    if addr == 0 {
        return None;
    }
    let mut b = [0u8; 4];
    if api::rd_bytes(addr, &mut b) {
        Some(u32::from_le_bytes(b))
    } else {
        None
    }
}

fn read_i32_ptr(addr: u64) -> Option<i32> {
    read_u32_ptr(addr).map(|v| v as i32)
}

fn write_i32_ptr(addr: u64, v: i32) {
    let _ = api::wr_bytes(addr, &v.to_le_bytes());
}

fn read_i64_ptr(addr: u64) -> Option<i64> {
    if addr == 0 {
        return None;
    }
    let mut b = [0u8; 8];
    if api::rd_bytes(addr, &mut b) {
        Some(i64::from_le_bytes(b))
    } else {
        None
    }
}

fn a0_addr(a: &[u64; 4], off: u64) -> u64 {
    a[0] + off
}

fn system_info(ptr: u64) -> u64 {
    let mut b = [0u8; 48];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[4..8].copy_from_slice(&(crate::vmm::PAGE as u32).to_le_bytes());
    b[8..16].copy_from_slice(&0x1_0000u64.to_le_bytes());
    b[16..24].copy_from_slice(&0x0000_0000_7FFF_FFFFu64.to_le_bytes());
    b[24..32].copy_from_slice(&1u64.to_le_bytes());
    b[32..36].copy_from_slice(&1u32.to_le_bytes());
    b[36..40].copy_from_slice(&8664u32.to_le_bytes());
    b[40..44].copy_from_slice(&0x1_0000u32.to_le_bytes());
    b[44..46].copy_from_slice(&6u16.to_le_bytes());
    b[46..48].copy_from_slice(&0x3A09u16.to_le_bytes());
    if api::wr_bytes(ptr, &b) { 1 } else { 0 }
}

fn find_window_match(
    pid: u32,
    parent: Option<u64>,
    class: Option<&str>,
    title: Option<&str>,
    after: Option<u64>,
) -> Option<u64> {
    let wins = crate::win32::gui::extra_wins(pid);
    let mut passed_after = after.is_none();
    let after_hwnd = after.unwrap_or(0);
    for w in wins {
        if !passed_after {
            if w.hwnd == after_hwnd {
                passed_after = true;
            }
            continue;
        }
        if let Some(p) = parent
            && w.parent != p
        {
            continue;
        }
        if let Some(c) = class
            && !c.is_empty()
        {
            if c.starts_with('#') {
                // class atom: only integer atoms are matched loosely
                if c.parse::<u64>().is_err() {
                    continue;
                }
            } else {
                let wc = crate::win32::gui::extra_class_name(pid, w.hwnd);
                if !wc.eq_ignore_ascii_case(c) {
                    continue;
                }
            }
        }
        if let Some(t) = title
            && !t.is_empty()
        {
            let wt = if w.hwnd != 0 {
                w.text.clone()
            } else {
                String::new()
            };
            if !wt.eq_ignore_ascii_case(t) {
                continue;
            }
        }
        return Some(w.hwnd);
    }
    None
}

fn wsprintf_w(frame: &InterruptFrame, dst: u64, fmt_ptr: u64, v0: u64, v1: u64) -> u64 {
    if dst == 0 || fmt_ptr == 0 {
        return 0;
    }
    let fmt = wstr(fmt_ptr, 1024).unwrap_or_default();
    let mut args: Vec<u64> = vec![v0, v1];
    for i in 4..12 {
        args.push(arg(frame, i));
    }
    let mut ai = 0usize;
    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut lng = false;
        while i < chars.len() && matches!(chars[i], 'l' | 'h' | 'L' | 'w' | '0' | '1'..='9') {
            if chars[i] == 'l' || chars[i] == 'L' || chars[i] == 'w' {
                lng = true;
            }
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let spec = chars[i];
        i += 1;
        let val = if ai < args.len() { args[ai] } else { 0 };
        ai += 1;
        match spec {
            'd' | 'i' => out.push_str(&(val as i32 as i64).to_string()),
            'u' => out.push_str(&(val as u32).to_string()),
            'x' => out.push_str(&alloc::format!("{:x}", val as u32)),
            'X' => out.push_str(&alloc::format!("{:X}", val as u32)),
            'p' => out.push_str(&alloc::format!("{:X}", val)),
            'c' => out.push(char::from_u32(val as u32).unwrap_or('?')),
            's' => {
                if lng {
                    out.push_str(&wstr(val, 1024).unwrap_or_default());
                } else {
                    out.push_str(&wstr(val, 1024).unwrap_or_default());
                }
            }
            'S' => out.push_str(&astr(val, 1024).unwrap_or_default()),
            _ => out.push(spec),
        }
    }
    api::wr_wide(dst, 1024, &out);
    out.chars().count() as u64
}

// --- entry point ------------------------------------------------------------------

pub fn dispatch(stub_id: u32, frame: &mut InterruptFrame) -> Win32Action {
    let a = [frame.r10, frame.rdx, frame.r8, frame.r9];
    let ret = kernel32_dispatch(stub_id, frame, &a)
        .or_else(|| user32_dispatch(stub_id, frame, &a))
        .or_else(|| gdi_dispatch(stub_id, frame, &a))
        .or_else(|| shlwapi_dispatch(stub_id, frame, &a))
        .or_else(|| misc_dispatch(stub_id, frame, &a))
        .unwrap_or_else(|| default_extra(stub_id));
    Win32Action::Value(ret)
}
