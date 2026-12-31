//! Verified boot smoke checks: the kernel signature verifies, a signed userland
//! binary runs, and tampered or unsigned binaries are refused before execution.

use alloc::format;
use alloc::string::String;

use crate::interrupts::TIMER_HZ;
use crate::program;
use crate::task;
use crate::verify::{self, VerifyError};

use super::{Tally, one_line, wait_all_tasks};

pub(super) fn run_signing(t: &mut Tally) {
    match signing_checks() {
        Ok(detail) => t.pass("signing", &detail),
        Err(detail) => {
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("signing", &one_line(&detail));
        }
    }
}

fn spawn_written(name: &'static str, path: &str, bytes: &[u8]) -> Result<u32, &'static str> {
    program::write_file(path, bytes)?;
    let result = program::spawn_path_named(name, path, &[name], None);
    let _ = program::delete_file(path);
    result
}

fn signing_checks() -> Result<String, String> {
    // 1. The running kernel image authenticates against the baked public key.
    let kernel = verify::kernel_image().ok_or_else(|| String::from("reason=kernel-image-missing"))?;
    verify::verify_image(kernel)
        .map_err(|e| format!("reason=kernel-signature err={}", e.as_str()))?;
    let kernel_len = kernel.len();

    if !program::has_boot_volume() {
        return Err(String::from("reason=no-boot-volume"));
    }

    // 2. A signed userland ELF verifies and actually runs in ring 3.
    let hello = program::read_file("/bin/hello")
        .map_err(|e| format!("reason=read-hello err={}", e))?;
    verify::verify_image(&hello).map_err(|e| format!("reason=hello-signature err={}", e.as_str()))?;
    task::clear_output();
    let hello_pid = program::spawn_path_named("sig-hello", "/bin/hello", &["hello"], None)
        .map_err(|e| format!("reason=spawn-hello err={}", e))?;
    let summaries = wait_all_tasks(TIMER_HZ * 10)?;
    let out = String::from_utf8_lossy(&task::output_copy()).into_owned();
    let hello_exit = summaries
        .iter()
        .find(|s| s.id == hello_pid)
        .map(|s| s.exit_code)
        .unwrap_or(-1);
    if hello_exit != 0 || !out.to_ascii_lowercase().contains("hello from rust userland") {
        return Err(format!(
            "reason=signed-hello-failed exit={} output={}",
            hello_exit,
            one_line(&out)
        ));
    }

    // 3. A tampered ELF (one flipped payload byte) is rejected and refused at spawn.
    let mut tampered = hello.clone();
    let flip_at = tampered.len() / 2;
    tampered[flip_at] ^= 0x01;
    if verify::verify_image(&tampered) != Err(VerifyError::BadSignature) {
        return Err(String::from("reason=tampered-elf-accepted"));
    }
    match spawn_written("sigbad", "/bin/sigbad", &tampered) {
        Err("bad-signature") => {}
        other => {
            return Err(format!(
                "reason=tampered-elf-not-refused result={:?}",
                other
            ));
        }
    }

    // 4. An unsigned ELF (trailer stripped) is refused at spawn.
    if hello.len() <= verify::TRAILER_LEN {
        return Err(String::from("reason=hello-too-small"));
    }
    let unsigned = &hello[..hello.len() - verify::TRAILER_LEN];
    if verify::verify_image(unsigned) != Err(VerifyError::Unsigned) {
        return Err(String::from("reason=unsigned-elf-accepted"));
    }
    match spawn_written("siguns", "/bin/siguns", unsigned) {
        Err("unsigned-binary") => {}
        other => {
            return Err(format!(
                "reason=unsigned-elf-not-refused result={:?}",
                other
            ));
        }
    }

    // 5. PE32+ images go through the same check: signed verifies, tampered refused.
    let pe = program::read_file("/bin/pehello.exe")
        .map_err(|e| format!("reason=read-pe err={}", e))?;
    verify::verify_image(&pe).map_err(|e| format!("reason=pe-signature err={}", e.as_str()))?;
    let mut pe_bad = pe.clone();
    let pe_flip = pe_bad.len() / 2;
    pe_bad[pe_flip] ^= 0x01;
    if verify::verify_image(&pe_bad) != Err(VerifyError::BadSignature) {
        return Err(String::from("reason=tampered-pe-accepted"));
    }
    match spawn_written("sigpbad", "/bin/sigpbad", &pe_bad) {
        Err("bad-signature") => {}
        other => {
            return Err(format!("reason=tampered-pe-not-refused result={:?}", other));
        }
    }

    Ok(format!(
        "kernel={}B kernel_sig=ok signed_run=ok tampered=bad-signature unsigned=unsigned-binary pe=ok",
        kernel_len
    ))
}
