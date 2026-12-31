//! Windows-style registry smoke checks: tree operations, export/import, disk
//! persistence and the `advapi32.dll` `Reg*` path through a real PE32+ executable.

use alloc::format;
use alloc::string::String;
use alloc::vec;

use crate::interrupts::TIMER_HZ;
use crate::memory;
use crate::program;
use crate::registry::{self, Value};
use crate::task;
use crate::win32;

use super::{Tally, one_line};

const TEST_KEY: &str = "HKLM\\SOFTWARE\\RustOSTest";

pub(super) fn run_registry(t: &mut Tally) {
    match registry_checks() {
        Ok(detail) => t.pass("registry", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("registry", &one_line(&detail));
        }
    }
}

fn registry_checks() -> Result<String, String> {
    let used_before = memory::stats().used_frames;

    // --- Built-in defaults ---
    match registry::get_value("HKLM\\SOFTWARE\\RustOS", "InstallPath") {
        Ok(Value::Sz(s)) if s == "C:\\RustOS" => {}
        other => return Err(format!("reason=default-installpath got={:?}", other)),
    }
    match registry::get_value("HKLM\\SOFTWARE\\RustOS", "Version") {
        Ok(Value::Sz(s)) if s == crate::version::VERSION => {}
        other => return Err(format!("reason=default-version got={:?}", other)),
    }
    match registry::get_value("HKLM\\HARDWARE\\DESCRIPTION\\System", "KernelSignature") {
        Ok(Value::Binary(b)) if b == vec![0x52, 0x55, 0x53, 0x54, 0x4F, 0x53] => {}
        other => return Err(format!("reason=default-signature got={:?}", other)),
    }
    if registry::enum_subkeys("HKLM\\SOFTWARE").map(|s| !s.iter().any(|k| k == "RustOS")).unwrap_or(true) {
        return Err(String::from("reason=default-missing-hklm-software-rustos"));
    }

    // --- Create / set / get / enumerate / delete ---
    registry::create_key(TEST_KEY).map_err(|e| format!("reason=create err={}", e))?;
    registry::create_key("HKLM\\SOFTWARE\\RustOSTest\\Sub")
        .map_err(|e| format!("reason=create-sub err={}", e))?;
    registry::set_value(TEST_KEY, "Str", Value::Sz(String::from("hello")))
        .map_err(|e| format!("reason=set-str err={}", e))?;
    registry::set_value(TEST_KEY, "Dw", Value::Dword(0x1234_5678))
        .map_err(|e| format!("reason=set-dword err={}", e))?;
    registry::set_value(TEST_KEY, "Bin", Value::Binary(vec![0xde, 0xad, 0xbe, 0xef]))
        .map_err(|e| format!("reason=set-bin err={}", e))?;
    if registry::get_value(TEST_KEY, "Str") != Ok(Value::Sz(String::from("hello"))) {
        return Err(String::from("reason=get-str"));
    }
    if registry::get_value(TEST_KEY, "Dw") != Ok(Value::Dword(0x1234_5678)) {
        return Err(String::from("reason=get-dword"));
    }
    if registry::get_value(TEST_KEY, "Bin") != Ok(Value::Binary(vec![0xde, 0xad, 0xbe, 0xef])) {
        return Err(String::from("reason=get-bin"));
    }
    // Case-insensitive key/value lookup, as on Windows.
    if registry::get_value("hklm\\software\\rustostest", "str") != Ok(Value::Sz(String::from("hello"))) {
        return Err(String::from("reason=case-insensitive"));
    }
    let values = registry::enum_values(TEST_KEY).map_err(|e| format!("reason=enum-values err={}", e))?;
    if values.len() != 3 || !values.iter().any(|(n, _)| n == "Str") {
        return Err(format!("reason=enum-values count={}", values.len()));
    }
    let subs = registry::enum_subkeys("HKLM\\SOFTWARE").map_err(|e| format!("reason=enum-keys err={}", e))?;
    if !subs.iter().any(|k| k == "RustOSTest") || !subs.iter().any(|k| k == "RustOS") {
        return Err(format!("reason=enum-keys list={:?}", subs));
    }
    let info = registry::key_info(TEST_KEY).map_err(|e| format!("reason=key-info err={}", e))?;
    if info.subkeys != 1 || info.values != 3 || info.max_value_name_len < 3 {
        return Err(format!(
            "reason=key-info subkeys={} values={}",
            info.subkeys, info.values
        ));
    }
    registry::delete_value(TEST_KEY, "Bin").map_err(|e| format!("reason=delete-value err={}", e))?;
    if registry::get_value(TEST_KEY, "Bin").is_ok() {
        return Err(String::from("reason=delete-value-still-there"));
    }
    if registry::delete_key(TEST_KEY).is_ok() {
        return Err(String::from("reason=delete-nonempty-key-allowed"));
    }
    registry::delete_key("HKLM\\SOFTWARE\\RustOSTest\\Sub")
        .map_err(|e| format!("reason=delete-empty-key err={}", e))?;

    // --- Export / import round-trip ---
    let text = registry::export_text();
    registry::reset_to_defaults();
    if registry::get_value(TEST_KEY, "Str").is_ok() {
        return Err(String::from("reason=reset-kept-test-key"));
    }
    registry::import_text(&text).map_err(|e| format!("reason=import err={}", e))?;
    if registry::get_value(TEST_KEY, "Str") != Ok(Value::Sz(String::from("hello")))
        || registry::get_value(TEST_KEY, "Dw") != Ok(Value::Dword(0x1234_5678))
    {
        return Err(String::from("reason=export-import-roundtrip"));
    }

    // --- Disk persistence round-trip ---
    let mut persisted = "disk=skip";
    if program::has_boot_volume() {
        registry::set_value(TEST_KEY, "Persist", Value::Sz(String::from("survives-reboot")))
            .map_err(|e| format!("reason=set-persist err={}", e))?;
        registry::save().map_err(|e| format!("reason=save err={}", e))?;
        registry::reset_to_defaults();
        if registry::get_value(TEST_KEY, "Persist").is_ok() {
            return Err(String::from("reason=reset-kept-persist"));
        }
        registry::load().map_err(|e| format!("reason=load err={}", e))?;
        match registry::get_value(TEST_KEY, "Persist") {
            Ok(Value::Sz(s)) if s == "survives-reboot" => {}
            other => return Err(format!("reason=persist-roundtrip got={:?}", other)),
        }
        let data = program::read_file(registry::REGISTRY_FILE)
            .map_err(|e| format!("reason=registry-file err={}", e))?;
        let file_text = core::str::from_utf8(&data)
            .map_err(|_| String::from("reason=registry-file-not-utf8"))?;
        if !file_text.starts_with("RUSTOS-REG 1") || !file_text.contains("RustOSTest") {
            return Err(String::from("reason=registry-file-format"));
        }
        persisted = "disk=ok";
    }

    // Clean up the test key before the Win32 round-trip.
    let _ = registry::delete_key("HKLM\\SOFTWARE\\RustOSTest\\Sub");
    let _ = registry::delete_key(TEST_KEY);

    // --- advapi32 stub table ---
    for name in [
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
        "RegQueryValueExA",
        "RegQueryValueExW",
        "RegSetValueExA",
        "RegSetValueExW",
        "RegDeleteValueA",
        "RegDeleteValueW",
        "RegDeleteKeyA",
        "RegDeleteKeyW",
        "RegEnumKeyExA",
        "RegEnumKeyExW",
        "RegCloseKey",
        "RegQueryInfoKeyA",
    ] {
        if win32::stubs::lookup("advapi32.dll", name).is_none() {
            return Err(format!("reason=advapi-stub-missing name={}", name));
        }
    }

    // --- Real PE32+ executable calling the Reg* stubs ---
    let mut win32_detail = "win32=skip";
    if program::has_boot_volume() {
        task::clear_output();
        program::spawn_path_named("regtest", "/bin/regtest.exe", &["regtest.exe"], None)
            .map_err(|e| format!("reason=spawn-regtest error={}", e))?;
        let summaries = super::wait_all_tasks(TIMER_HZ * 20)?;
        let out = task::output_copy();
        let out_text: String = core::str::from_utf8(&out)
            .map_err(|_| String::from("reason=regtest-output-not-utf8"))?
            .into();
        for needle in ["REG:OK", "hello-from-pe", "Win32Test"] {
            if !out_text.contains(needle) {
                return Err(format!(
                    "reason=regtest-output-missing needle={} output={}",
                    needle,
                    one_line(&out_text)
                ));
            }
        }
        let Some(s) = summaries.iter().find(|s| s.name == "regtest") else {
            return Err(format!(
                "reason=regtest-no-summary output={}",
                one_line(&out_text)
            ));
        };
        if let Some(v) = s.fault {
            return Err(format!("reason=regtest-fault vector={} output={}", v, one_line(&out_text)));
        }
        if s.exit_code != 0 {
            return Err(format!(
                "reason=regtest-exit code={} output={}",
                s.exit_code,
                one_line(&out_text)
            ));
        }
        if registry::key_exists("HKLM\\SOFTWARE\\Win32Test") {
            return Err(String::from("reason=regtest-left-key"));
        }
        win32_detail = "win32=ok";
    }

    // --- Ring-3 /bin/reg tool (create/set/get/list/delete through the syscalls) ---
    let mut tool_detail = "tool=skip";
    if program::has_boot_volume() {
        let script = "/bin/reg set 'HKLM\\SOFTWARE\\RustOSTest' Greeting hello sz; /bin/reg get 'HKLM\\SOFTWARE\\RustOSTest' Greeting; /bin/reg list 'HKLM\\SOFTWARE\\RustOSTest'; /bin/reg delete 'HKLM\\SOFTWARE\\RustOSTest' Greeting; /bin/reg delkey 'HKLM\\SOFTWARE\\RustOSTest'";
        let out = super::run_sh(script, TIMER_HZ * 20)?;
        for needle in [
            "reg: set HKLM\\SOFTWARE\\RustOSTest\\Greeting",
            "sz:hello",
            "value Greeting = sz:hello",
            "reg: deleted HKLM\\SOFTWARE\\RustOSTest\\Greeting",
            "reg: deleted key",
        ] {
            if !out.contains(needle) {
                return Err(format!(
                    "reason=reg-tool-output-missing needle={} output={}",
                    needle,
                    one_line(&out)
                ));
            }
        }
        if registry::key_exists("HKLM\\SOFTWARE\\RustOSTest") {
            return Err(String::from("reason=reg-tool-left-key"));
        }
        tool_detail = "tool=ok";
    }

    // The test key is gone; restore defaults and persist the clean hive.
    registry::reset_to_defaults();
    if program::has_boot_volume() {
        let _ = registry::save();
    }

    let used_after = memory::stats().used_frames;
    if used_after != used_before {
        return Err(format!(
            "reason=registry-leak used={} expected={}",
            used_after, used_before
        ));
    }
    Ok(format!(
        "tree=ok values=3 export=ok {} {} {} leak=0",
        persisted, win32_detail, tool_detail
    ))
}
