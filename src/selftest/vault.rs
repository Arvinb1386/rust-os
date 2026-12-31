//! Disk encryption self-test: encrypted vault lifecycle, AEAD failure handling
//! and the ring-3 `/bin/vault` tool.

use alloc::format;
use alloc::string::String;

use crate::disk_crypto;
use crate::interrupts::TIMER_HZ;
use crate::program;
use crate::task;

use super::{Tally, one_line, run_sh};

const PASS: &str = "correct horse battery staple";
const WRONG: &str = "wrong passphrase";
const SECRET: &[u8] = b"TOP-SECRET-PLAINTEXT-1234";
const CLI_ITERS: u32 = 5_000;
const TEST_ITERS: u32 = 5_000;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

fn vault_checks() -> Result<String, String> {
    if !program::has_boot_volume() {
        return Err(String::from("skip:no-boot-volume"));
    }
    let _ = disk_crypto::lock();
    let _ = program::delete_file(disk_crypto::VAULT_PATH);

    // 1. Create with a passphrase, unlock, write, read, list, delete.
    disk_crypto::create(PASS, TEST_ITERS).map_err(|e| format!("reason=create err={}", e))?;
    let raw = program::read_file(disk_crypto::VAULT_PATH)
        .map_err(|e| format!("reason=read-file err={}", e))?;
    if raw.len() < disk_crypto::HEADER_LEN + 16 || &raw[0..4] != b"RVLT" {
        return Err(format!("reason=bad-header bytes={}", raw.len()));
    }
    if raw.windows(PASS.len()).any(|w| w == PASS.as_bytes()) {
        return Err(String::from("reason=passphrase-stored"));
    }
    disk_crypto::unlock(PASS).map_err(|e| format!("reason=unlock err={}", e))?;
    disk_crypto::write_entry("secret", SECRET).map_err(|e| format!("reason=put1 err={}", e))?;
    disk_crypto::write_entry("note", b"second entry").map_err(|e| format!("reason=put2 err={}", e))?;
    let got = disk_crypto::read_entry("secret").map_err(|e| format!("reason=get err={}", e))?;
    if got != SECRET {
        return Err(String::from("reason=readback-mismatch"));
    }
    let list = disk_crypto::list_entries().map_err(|e| format!("reason=list err={}", e))?;
    if !list.contains("secret\t") || !list.contains("note\t") {
        return Err(format!("reason=list-missing list={}", one_line(&list)));
    }
    disk_crypto::delete_entry("note").map_err(|e| format!("reason=delete err={}", e))?;
    if disk_crypto::read_entry("note").is_ok() {
        return Err(String::from("reason=delete-failed"));
    }

    // 2. On-disk container must not contain plaintext data or entry names.
    let disk = program::read_file(disk_crypto::VAULT_PATH)
        .map_err(|e| format!("reason=read-file2 err={}", e))?;
    if contains(&disk, SECRET) {
        return Err(String::from("reason=plaintext-on-disk"));
    }
    if contains(&disk, b"secret") || contains(&disk, b"second entry") {
        return Err(String::from("reason=entry-on-disk"));
    }

    // 3. Lock wipes state; right passphrase reads back, wrong one is refused.
    disk_crypto::lock().map_err(|e| format!("reason=lock err={}", e))?;
    if disk_crypto::is_unlocked() || disk_crypto::read_entry("secret").is_ok() {
        return Err(String::from("reason=still-unlocked"));
    }
    match disk_crypto::unlock(WRONG) {
        Err("bad-passphrase") => {}
        other => return Err(format!("reason=wrong-pass-accepted result={:?}", other)),
    }
    disk_crypto::unlock(PASS).map_err(|e| format!("reason=reopen err={}", e))?;
    let again = disk_crypto::read_entry("secret").map_err(|e| format!("reason=reopen-get err={}", e))?;
    if again != SECRET {
        return Err(String::from("reason=reopen-mismatch"));
    }
    disk_crypto::lock().map_err(|e| format!("reason=lock2 err={}", e))?;

    // 4. Tampering a ciphertext byte is detected by the AEAD tag check.
    let mut tampered = disk.clone();
    let flip_at = tampered.len() - 8;
    tampered[flip_at] ^= 0x01;
    program::write_file(disk_crypto::VAULT_PATH, &tampered)
        .map_err(|e| format!("reason=write-tampered err={}", e))?;
    match disk_crypto::unlock(PASS) {
        Err("bad-passphrase") => {}
        other => {
            let _ = disk_crypto::lock();
            let _ = program::write_file(disk_crypto::VAULT_PATH, &disk);
            return Err(format!("reason=tamper-accepted result={:?}", other));
        }
    }
    // A tampered header byte (e.g. KDF iterations) is also authenticated.
    let mut hdr_bad = disk.clone();
    hdr_bad[8] ^= 0x01;
    program::write_file(disk_crypto::VAULT_PATH, &hdr_bad)
        .map_err(|e| format!("reason=write-hdr-tampered err={}", e))?;
    if !matches!(disk_crypto::unlock(PASS), Err(_)) {
        let _ = disk_crypto::lock();
        let _ = program::write_file(disk_crypto::VAULT_PATH, &disk);
        return Err(String::from("reason=header-tamper-accepted"));
    }
    program::write_file(disk_crypto::VAULT_PATH, &disk)
        .map_err(|e| format!("reason=restore err={}", e))?;
    disk_crypto::unlock(PASS).map_err(|e| format!("reason=restore-unlock err={}", e))?;
    disk_crypto::lock().map_err(|e| format!("reason=lock3 err={}", e))?;

    // 5. Ring-3 /bin/vault: capability gate and full init/unlock/put/get/lock flow.
    let denied = run_sh("sandbox -c fs-read /bin/vault list", TIMER_HZ * 20)?;
    if !denied.contains("missing vault capability") {
        return Err(format!("reason=cap-not-enforced out={}", one_line(&denied)));
    }
    // The kernel-created vault stays; use it from the CLI with the right/wrong pass.
    let wrong_cli = run_sh(
        &format!("/bin/vault unlock '{}'; echo CLI:AFTER-WRONG", WRONG),
        TIMER_HZ * 20,
    )?;
    if !wrong_cli.contains("wrong passphrase or tampered vault") || !wrong_cli.contains("CLI:AFTER-WRONG") {
        return Err(format!("reason=cli-wrong-pass out={}", one_line(&wrong_cli)));
    }
    let right_cli = run_sh(
        &format!(
            "/bin/vault unlock '{}'; /bin/vault put cli hello-from-cli; /bin/vault get cli; /bin/vault list; /bin/vault lock",
            PASS
        ),
        TIMER_HZ * 20,
    )?;
    for needle in ["vault: unlocked", "vault: wrote cli", "hello-from-cli", "cli\t", "vault: locked"] {
        if !right_cli.contains(needle) {
            return Err(format!(
                "reason=cli-missing needle={} out={}",
                one_line(needle),
                one_line(&right_cli)
            ));
        }
    }

    // Fresh CLI init on a removed container, then drop it again.
    let _ = program::delete_file(disk_crypto::VAULT_PATH);
    let init_cli = run_sh(
        &format!(
            "/bin/vault init cli-pass {}; /bin/vault unlock cli-pass; /bin/vault put a alpha; /bin/vault get a; /bin/vault delete a; /bin/vault lock",
            CLI_ITERS
        ),
        TIMER_HZ * 30,
    )?;
    for needle in ["vault: created /vault.dat", "vault: unlocked", "alpha", "vault: deleted a", "vault: locked"] {
        if !init_cli.contains(needle) {
            return Err(format!(
                "reason=cli-init-missing needle={} out={}",
                one_line(needle),
                one_line(&init_cli)
            ));
        }
    }
    let _ = program::delete_file(disk_crypto::VAULT_PATH);
    task::clear_output();

    Ok(format!(
        "aead=chacha20-poly1305 kdf=pbkdf2-hmac-sha256 iters={} create=ok write=ok read=ok list=ok delete=ok lock=ok wrong_pass=refused tamper=detected header_tamper=detected plaintext_on_disk=none cli=ok cap=vault switches={}",
        TEST_ITERS,
        task::switches()
    ))
}

pub(super) fn run_vault(t: &mut Tally) {
    match vault_checks() {
        Ok(detail) => t.pass("vault", &detail),
        Err(detail) if detail == "skip:no-boot-volume" => {
            t.skip("vault", "reason=no-boot-volume");
        }
        Err(detail) => {
            let _ = disk_crypto::lock();
            task::kill_all();
            let _ = task::reap_finished();
            t.fail("vault", &one_line(&detail));
        }
    }
}
