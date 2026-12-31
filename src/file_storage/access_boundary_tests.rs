use std::path::{Path, PathBuf};

fn find_staging_temp_file(dir: &Path) -> PathBuf {
    let matches: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read directory {}: {err}", dir.display()))
        .map(|entry| entry.expect("valid dir entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".certon-write-") && name.ends_with(".tmp"))
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one .certon-write-*.tmp staging file in {}, found: {matches:?}",
        dir.display()
    );
    matches.into_iter().next().unwrap()
}

fn assert_no_staging_temp_files(dir: &Path) {
    let lingering: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".certon-write-"))
        })
        .collect();
    assert!(
        lingering.is_empty(),
        "lingering staging temp files in {}: {lingering:?}",
        dir.display()
    );
}

#[cfg(unix)]
mod unix_tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{assert_no_staging_temp_files, find_staging_temp_file};
    use crate::file_storage::commit_order_tests::{Stage, gate};
    use crate::file_storage::{FileStorage, Storage};

    fn assert_exact_mode(path: &Path, expected: u32) {
        let mode = std::fs::metadata(path)
            .unwrap_or_else(|err| panic!("metadata failed for {}: {err}", path.display()))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            expected,
            "unexpected mode {mode:04o} (expected {expected:04o}) on {}",
            path.display()
        );
        assert_eq!(
            mode & 0o077,
            0,
            "group/other bits must be zero on {}",
            path.display()
        );
    }

    enum UnprivilegedReader {
        UidDrop { uid: u32, gid: u32 },
        SudoUser(String),
    }

    impl UnprivilegedReader {
        fn detect(control_file: &Path) -> Option<Self> {
            let euid = std::fs::metadata(control_file).ok()?.uid();
            if euid == 0 {
                let candidate = Self::UidDrop {
                    uid: 65534,
                    gid: 65534,
                };
                if candidate.can_read_file(control_file) {
                    return Some(candidate);
                }
            }
            if let Ok(user) = std::env::var("CERTON_TEST_UNPRIVILEGED_USER") {
                let trimmed = user.trim();
                if !trimmed.is_empty() {
                    let candidate = Self::SudoUser(trimmed.to_owned());
                    if candidate.can_read_file(control_file) {
                        return Some(candidate);
                    }
                }
            }
            None
        }

        fn run_shell(&self, script: &str, target: &Path) -> Option<std::process::Output> {
            match self {
                Self::UidDrop { uid, gid } => Command::new("/bin/sh")
                    .args(["-c", script, "sh"])
                    .arg(target)
                    .uid(*uid)
                    .gid(*gid)
                    .output()
                    .ok(),
                Self::SudoUser(user) => Command::new("sudo")
                    .args(["-n", "-u", user, "/bin/sh", "-c", script, "sh"])
                    .arg(target)
                    .output()
                    .ok(),
            }
        }

        fn can_read_file(&self, path: &Path) -> bool {
            self.run_shell("cat \"$1\" >/dev/null 2>&1", path)
                .is_some_and(|out| out.status.success())
        }

        fn assert_file_denied(&self, path: &Path) {
            let output = self
                .run_shell("cat \"$1\" >/dev/null 2>&1", path)
                .expect("unprivileged file read command must execute");
            assert!(
                !output.status.success(),
                "unprivileged account unexpectedly read private file {}",
                path.display()
            );
        }

        fn assert_dir_denied(&self, path: &Path) {
            let output = self
                .run_shell("ls \"$1\" >/dev/null 2>&1", path)
                .expect("unprivileged dir list command must execute");
            assert!(
                !output.status.success(),
                "unprivileged account unexpectedly listed private directory {}",
                path.display()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unix_access_boundary_across_inheritance_staging_and_rotation() {
        let outer = if Path::new("/tmp").is_dir() {
            tempfile::tempdir_in("/tmp").or_else(|_| tempfile::tempdir())
        } else {
            tempfile::tempdir()
        }
        .unwrap();
        std::fs::set_permissions(outer.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let control_file = outer.path().join("control.pub");
        std::fs::write(&control_file, b"public-positive-control").unwrap();
        std::fs::set_permissions(&control_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let unprivileged = UnprivilegedReader::detect(&control_file);

        let root = outer.path().join("certon-storage");
        let storage = Arc::new(FileStorage::new(&root));
        let cert_key = "certificates/acme/example.com/example.com.key";
        let destination = storage.filename(cert_key).unwrap();
        let cert_dir = destination.parent().unwrap().to_owned();

        // 1. Initial store paused before rename: verify directory inheritance (0700) and temporary
        //    staging file (.certon-write-*.tmp) mode (0600).
        let (entered, release) = gate(destination.clone(), Stage::BeforeRename);
        let initial_writer = tokio::spawn({
            let storage = Arc::clone(&storage);
            async move {
                storage
                    .store(cert_key, b"initial-private-key-v1")
                    .await
                    .unwrap();
            }
        });
        entered.recv_timeout(Duration::from_secs(10)).unwrap();

        for dir in [
            &root,
            &root.join("certificates"),
            &root.join("certificates/acme"),
            &cert_dir,
        ] {
            assert_exact_mode(dir, 0o700);
        }
        let staging_tmp = find_staging_temp_file(&cert_dir);
        assert_exact_mode(&staging_tmp, 0o600);
        if let Some(probe) = &unprivileged {
            probe.assert_dir_denied(&root);
            probe.assert_dir_denied(&cert_dir);
            probe.assert_file_denied(&staging_tmp);
        }

        drop(release);
        initial_writer.await.unwrap();
        assert_no_staging_temp_files(&cert_dir);

        // 2. Service account read check + initial .key file mode + nested prefixes.
        assert_exact_mode(&destination, 0o600);
        assert_eq!(
            storage.load(cert_key).await.unwrap(),
            b"initial-private-key-v1"
        );
        if let Some(probe) = &unprivileged {
            probe.assert_file_denied(&destination);
        }

        let snapshot_key = "certificates/acme/example.com/_certon/resource.v1.key";
        let acme_account_key = "acme/letsencrypt/users/admin/admin.key";
        let custom_account_key = "accounts/default/account.key";
        storage.store(snapshot_key, b"snapshot-v1").await.unwrap();
        storage
            .store(acme_account_key, b"acme-account-secret")
            .await
            .unwrap();
        storage
            .store(custom_account_key, b"account-secret")
            .await
            .unwrap();
        let lock_token = storage.lock("issue_cert_example.com").await.unwrap();
        let lock_file = storage.lock_filename("issue_cert_example.com");

        for dir in [
            &cert_dir.join("_certon"),
            &root.join("acme"),
            &root.join("acme/letsencrypt/users/admin"),
            &root.join("accounts"),
            &root.join("accounts/default"),
            &storage.lock_dir(),
        ] {
            assert_exact_mode(dir, 0o700);
        }
        for secret_file in [
            storage.filename(snapshot_key).unwrap(),
            storage.filename(acme_account_key).unwrap(),
            storage.filename(custom_account_key).unwrap(),
            lock_file,
        ] {
            assert_exact_mode(&secret_file, 0o600);
            if let Some(probe) = &unprivileged {
                probe.assert_file_denied(&secret_file);
            }
        }
        storage
            .unlock("issue_cert_example.com", &lock_token)
            .await
            .unwrap();

        // 3. Simulate pre-rotation permission drift (0644) and verify post-rotation overwrite
        //    restores 0600 on both .certon-write-*.tmp and rotated .key.
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (rot_entered, rot_release) = gate(destination.clone(), Stage::BeforeRename);
        let rotate_writer = tokio::spawn({
            let storage = Arc::clone(&storage);
            async move {
                storage
                    .store(cert_key, b"rotated-private-key-v2")
                    .await
                    .unwrap();
            }
        });
        rot_entered.recv_timeout(Duration::from_secs(10)).unwrap();

        let rot_staging_tmp = find_staging_temp_file(&cert_dir);
        assert_exact_mode(&rot_staging_tmp, 0o600);
        if let Some(probe) = &unprivileged {
            probe.assert_file_denied(&rot_staging_tmp);
        }

        drop(rot_release);
        rotate_writer.await.unwrap();
        assert_no_staging_temp_files(&cert_dir);

        assert_exact_mode(&destination, 0o600);
        assert_eq!(
            storage.load(cert_key).await.unwrap(),
            b"rotated-private-key-v2"
        );
        if let Some(probe) = &unprivileged {
            probe.assert_file_denied(&destination);

            // Also verify file-level 0600 blocks reads directly even if a parent
            // directory were mistakenly made world-traversable (0755), and that
            // rotating a drifted 0644 .key file restores 0600 enforcement.
            let traversable_dir = outer.path().join("traversable");
            let traversable_storage = FileStorage::new(&traversable_dir);
            traversable_storage
                .store("direct.key", b"direct-secret-v1")
                .await
                .unwrap();
            std::fs::set_permissions(&traversable_dir, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let direct_key_path = traversable_storage.filename("direct.key").unwrap();
            assert_exact_mode(&direct_key_path, 0o600);
            probe.assert_file_denied(&direct_key_path);

            std::fs::set_permissions(&direct_key_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(
                probe.can_read_file(&direct_key_path),
                "drifted 0644 file in traversable dir should be readable before rotation"
            );
            traversable_storage
                .store("direct.key", b"direct-secret-v2")
                .await
                .unwrap();
            std::fs::set_permissions(&traversable_dir, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert_exact_mode(&direct_key_path, 0o600);
            probe.assert_file_denied(&direct_key_path);
        }

        storage.delete(cert_key).await.unwrap();
        assert!(!storage.exists(cert_key).await.unwrap());
    }
}

#[cfg(windows)]
mod windows_tests {
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;

    use super::{assert_no_staging_temp_files, find_staging_temp_file};
    use crate::file_storage::commit_order_tests::{Stage, gate};
    use crate::file_storage::{FileStorage, Storage};

    const SYSTEM_SID: &str = "S-1-5-18";
    const ADMINS_SID: &str = "S-1-5-32-544";
    const USERS_SID: &str = "S-1-5-32-545";
    const AUTHENTICATED_USERS_SID: &str = "S-1-5-11";
    const EVERYONE_SID: &str = "S-1-1-0";

    const RESTRICTED_PROBE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:LIB = $null
$serviceSid = $env:CERTON_PROBE_SERVICE_SID
$code = @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public static class CertonRestrictedProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct SID_AND_ATTRIBUTES {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out SafeAccessTokenHandle TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CreateRestrictedToken(
        SafeAccessTokenHandle ExistingTokenHandle,
        uint Flags,
        uint DisableSidCount,
        SID_AND_ATTRIBUTES[] SidsToDisable,
        uint DeletePrivilegeCount,
        IntPtr PrivilegesToDelete,
        uint RestrictedSidCount,
        IntPtr SidsToRestrict,
        out SafeAccessTokenHandle NewTokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSidToSid(string StringSid, out IntPtr pSid);

    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);

    const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    const uint TOKEN_DUPLICATE = 0x0002;
    const uint TOKEN_IMPERSONATE = 0x0004;
    const uint TOKEN_QUERY = 0x0008;
    const uint DISABLE_MAX_PRIVILEGE = 0x1;

    public static SafeAccessTokenHandle BuildToken(string[] sidsToDisable) {
        SafeAccessTokenHandle procToken;
        if (!OpenProcessToken(
            Process.GetCurrentProcess().Handle,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY,
            out procToken)) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken");
        }
        using (procToken) {
            var arr = new SID_AND_ATTRIBUTES[sidsToDisable.Length];
            try {
                for (int i = 0; i < sidsToDisable.Length; i++) {
                    IntPtr pSid;
                    if (!ConvertStringSidToSid(sidsToDisable[i], out pSid)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSidToSid");
                    }
                    arr[i].Sid = pSid;
                    arr[i].Attributes = 0;
                }
                SafeAccessTokenHandle restricted;
                if (!CreateRestrictedToken(
                    procToken,
                    DISABLE_MAX_PRIVILEGE,
                    (uint)arr.Length,
                    arr,
                    0,
                    IntPtr.Zero,
                    0,
                    IntPtr.Zero,
                    out restricted)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateRestrictedToken");
                }
                return restricted;
            } finally {
                for (int i = 0; i < arr.Length; i++) {
                    if (arr[i].Sid != IntPtr.Zero) {
                        LocalFree(arr[i].Sid);
                    }
                }
            }
        }
    }

    public static string Probe(SafeAccessTokenHandle token, string kind, string path) {
        return WindowsIdentity.RunImpersonated(token, () => {
            try {
                if (kind == "DIR") {
                    Directory.GetFileSystemEntries(path);
                } else {
                    using (File.OpenRead(path)) { }
                }
                return "ALLOWED";
            } catch (UnauthorizedAccessException) {
                return "DENIED";
            } catch (Exception ex) {
                return "ERROR:" + ex.GetType().Name + ":" + ex.Message.Replace("\r", " ").Replace("\n", " ");
            }
        });
    }
}
'@
Add-Type -IgnoreWarnings -TypeDefinition $code
$token = [CertonRestrictedProbe]::BuildToken(@($serviceSid, 'S-1-5-32-544', 'S-1-5-18'))
try {
    [Console]::Out.WriteLine('READY')
    [Console]::Out.Flush()
    while (($line = [Console]::In.ReadLine()) -ne $null) {
        if ($line -eq 'QUIT') { break }
        $parts = $line.Split([char[]]@('|'), 2)
        $res = [CertonRestrictedProbe]::Probe($token, $parts[0], $parts[1])
        [Console]::Out.WriteLine($res)
        [Console]::Out.Flush()
    }
} finally {
    $token.Dispose()
}
"#;

    struct RestrictedTokenProber {
        child: Child,
        stdin: Option<ChildStdin>,
        stdout: BufReader<ChildStdout>,
    }

    impl RestrictedTokenProber {
        fn command(program: &str, service_sid: &str) -> Command {
            let mut cmd = Command::new(program);
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                RESTRICTED_PROBE_SCRIPT,
            ])
            .env_remove("LIB")
            .env("CERTON_PROBE_SERVICE_SID", service_sid)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
            cmd
        }

        fn spawn(service_sid: &str) -> Self {
            let mut child = match Self::command("powershell.exe", service_sid).spawn() {
                Ok(child) => child,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    Self::command("pwsh.exe", service_sid).spawn().expect(
                        "failed to spawn powershell.exe or pwsh.exe restricted token helper",
                    )
                }
                Err(err) => {
                    panic!("failed to spawn powershell.exe restricted token helper: {err}")
                }
            };
            let stdin = child.stdin.take().expect("piped stdin");
            let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
            let mut ready = String::new();
            stdout
                .read_line(&mut ready)
                .expect("failed reading READY from powershell restricted token helper");
            assert_eq!(
                ready.trim(),
                "READY",
                "unexpected startup line from restricted token helper: {ready:?}"
            );
            Self {
                child,
                stdin: Some(stdin),
                stdout,
            }
        }

        fn query(&mut self, kind: &str, path: &Path) -> String {
            let stdin = self.stdin.as_mut().expect("helper stdin open");
            writeln!(stdin, "{kind}|{}", path.display()).expect("write probe line");
            stdin.flush().expect("flush probe line");
            let mut response = String::new();
            self.stdout
                .read_line(&mut response)
                .expect("read probe response");
            response.trim().to_owned()
        }

        fn assert_file_allowed(&mut self, path: &Path) {
            assert_eq!(
                self.query("FILE", path),
                "ALLOWED",
                "expected restricted ordinary token to be ALLOWED to read {}",
                path.display()
            );
        }

        fn assert_file_denied(&mut self, path: &Path) {
            assert_eq!(
                self.query("FILE", path),
                "DENIED",
                "expected restricted ordinary token to be DENIED reading {}",
                path.display()
            );
        }

        fn assert_dir_denied(&mut self, path: &Path) {
            assert_eq!(
                self.query("DIR", path),
                "DENIED",
                "expected restricted ordinary token to be DENIED listing {}",
                path.display()
            );
        }
    }

    impl Drop for RestrictedTokenProber {
        fn drop(&mut self) {
            if let Some(mut stdin) = self.stdin.take() {
                let _ = writeln!(stdin, "QUIT");
                let _ = stdin.flush();
            }
            let _ = self.child.wait();
        }
    }

    fn current_user_sid() -> String {
        let output = Command::new("whoami.exe")
            .args(["/user", "/nh"])
            .output()
            .expect("whoami /user /nh must succeed");
        assert!(
            output.status.success(),
            "whoami failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let sid = text
            .split_whitespace()
            .last()
            .expect("whoami output must contain SID");
        assert!(
            sid.starts_with("S-1-"),
            "unexpected SID from whoami: {sid:?} (full output: {text:?})"
        );
        sid.to_owned()
    }

    fn run_icacls<I, S>(args: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        let collected: Vec<std::ffi::OsString> = args
            .into_iter()
            .map(|s| s.as_ref().to_os_string())
            .collect();
        let output = Command::new("icacls.exe")
            .args(&collected)
            .output()
            .expect("failed to invoke icacls.exe");
        assert!(
            output.status.success(),
            "icacls {:?} failed:\nstdout: {}\nstderr: {}",
            collected,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn harden_storage_root(root: &Path, service_sid: &str) {
        std::fs::create_dir_all(root).unwrap();
        run_icacls([
            root.as_os_str(),
            std::ffi::OsStr::new("/reset"),
            std::ffi::OsStr::new("/t"),
        ]);
        let service_grant = format!("*{service_sid}:(OI)(CI)F");
        let system_grant = format!("*{SYSTEM_SID}:(OI)(CI)F");
        let admins_grant = format!("*{ADMINS_SID}:(OI)(CI)F");
        run_icacls([
            root.as_os_str(),
            std::ffi::OsStr::new("/inheritance:r"),
            std::ffi::OsStr::new("/grant:r"),
            std::ffi::OsStr::new(&service_grant),
            std::ffi::OsStr::new(&system_grant),
            std::ffi::OsStr::new(&admins_grant),
        ]);
    }

    fn read_sddl(target: &Path, scratch_dir: &Path) -> String {
        let acl_file = scratch_dir.join(format!("acl-{:032x}.sddl", rand::random::<u128>()));
        run_icacls([
            target.as_os_str(),
            std::ffi::OsStr::new("/save"),
            acl_file.as_os_str(),
        ]);
        let bytes = std::fs::read(&acl_file).expect("read saved icacls SDDL file");
        let _ = std::fs::remove_file(&acl_file);
        let (pairs, remainder) = bytes.as_chunks::<2>();
        assert!(
            remainder.is_empty(),
            "icacls /save file must be UTF-16LE (even byte length)"
        );
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        let decoded = String::from_utf16(&units).expect("valid UTF-16LE from icacls /save");
        decoded
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("D:"))
            .unwrap_or_else(|| {
                panic!(
                    "failed to find D: SDDL line for {} in {decoded:?}",
                    target.display()
                )
            })
            .to_owned()
    }

    fn matches_service_sddl_alias(raw: &str, service_sid: &str) -> bool {
        let bytes = raw.as_bytes();
        (service_sid.ends_with("-500") && matches!(bytes, [b'L' | b'l', b'A' | b'a']))
            || (service_sid.eq_ignore_ascii_case("S-1-5-19")
                && matches!(bytes, [b'L' | b'l', b'S' | b's']))
            || (service_sid.eq_ignore_ascii_case("S-1-5-20")
                && matches!(bytes, [b'N' | b'n', b'S' | b's']))
    }

    fn canonical_trustee<'a>(raw: &'a str, service_sid: &'a str) -> Option<&'static str> {
        if raw.eq_ignore_ascii_case(service_sid) || matches_service_sddl_alias(raw, service_sid) {
            Some("SERVICE")
        } else if raw.eq_ignore_ascii_case("SY") || raw.eq_ignore_ascii_case(SYSTEM_SID) {
            Some("SYSTEM")
        } else if matches!(raw.as_bytes(), [b'B' | b'b', b'A' | b'a'])
            || raw.eq_ignore_ascii_case(ADMINS_SID)
        {
            Some("ADMINS")
        } else {
            None
        }
    }

    #[test]
    fn canonical_trustee_accepts_rid_500_sddl_alias_only_for_rid_500_service_sid() {
        let rid_500 = "S-1-5-21-111111111-222222222-333333333-500";
        let regular = "S-1-5-21-111111111-222222222-333333333-1001";
        let local_admin_alias = concat!("L", "A");
        let builtin_admins_alias = concat!("B", "A");

        assert_eq!(
            canonical_trustee(local_admin_alias, rid_500),
            Some("SERVICE")
        );
        assert_eq!(canonical_trustee(rid_500, rid_500), Some("SERVICE"));
        assert_eq!(canonical_trustee(local_admin_alias, regular), None);
        assert_eq!(canonical_trustee(regular, regular), Some("SERVICE"));
        assert_eq!(
            canonical_trustee(builtin_admins_alias, rid_500),
            Some("ADMINS")
        );
        assert_eq!(canonical_trustee("SY", rid_500), Some("SYSTEM"));
        for forbidden in [
            "BU",
            "AU",
            "WD",
            USERS_SID,
            AUTHENTICATED_USERS_SID,
            EVERYONE_SID,
        ] {
            assert_eq!(canonical_trustee(forbidden, rid_500), None);
            assert_eq!(canonical_trustee(forbidden, regular), None);
        }
    }

    fn assert_restricted_dacl(
        target: &Path,
        scratch_dir: &Path,
        service_sid: &str,
        expect_protected_root: bool,
        expect_inherited_child: bool,
        is_dir: bool,
    ) {
        let sddl = read_sddl(target, scratch_dir);
        let first_paren = sddl
            .find('(')
            .unwrap_or_else(|| panic!("SDDL has no ACEs for {}: {sddl}", target.display()));
        let header = &sddl[..first_paren];
        if expect_protected_root {
            assert!(
                header.contains('P'),
                "storage root DACL must be protected (D:P...) on {}: {sddl}",
                target.display()
            );
        }

        let mut seen_principals = HashSet::new();
        let mut rest = &sddl[first_paren..];
        while let Some(end) = rest.find(')') {
            assert!(
                rest.starts_with('('),
                "malformed SDDL ACE segment in {sddl}"
            );
            let ace = &rest[1..end];
            let fields: Vec<&str> = ace.split(';').collect();
            assert_eq!(
                fields.len(),
                6,
                "expected 6 SDDL ACE fields in ({ace}) for {}",
                target.display()
            );
            let (ace_type, ace_flags, rights, _object_type, _inherited_object_type, trustee) = (
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
            );
            assert_eq!(
                ace_type,
                "A",
                "unexpected non-allow ACE ({ace}) on {}",
                target.display()
            );
            let role = canonical_trustee(trustee, service_sid).unwrap_or_else(|| {
                panic!(
                    "unexpected trustee {trustee:?} in ACE ({ace}) on {} (full SDDL: {sddl})",
                    target.display()
                )
            });
            assert!(
                rights.eq_ignore_ascii_case("FA") || rights.eq_ignore_ascii_case("0x1f01ff"),
                "expected Full Access (FA) in ACE ({ace}) on {}",
                target.display()
            );
            if is_dir {
                assert!(
                    ace_flags.contains("OI") && ace_flags.contains("CI"),
                    "directory ACE ({ace}) on {} must carry OI and CI inheritance flags",
                    target.display()
                );
            }
            if expect_inherited_child {
                assert!(
                    ace_flags.contains("ID"),
                    "child ACE ({ace}) on {} must carry ID (inherited) flag",
                    target.display()
                );
            }
            seen_principals.insert(role);
            rest = &rest[end + 1..];
        }
        assert!(rest.is_empty(), "trailing SDDL characters in {sddl}");

        let mut expected_principals = HashSet::from(["SYSTEM", "ADMINS"]);
        if service_sid != SYSTEM_SID && service_sid != ADMINS_SID {
            expected_principals.insert("SERVICE");
        }
        assert_eq!(
            seen_principals,
            expected_principals,
            "missing expected principals on {} (SDDL: {sddl})",
            target.display()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_hardened_directory_enforces_access_boundary_across_staging_and_rotation() {
        let outer = tempfile::tempdir().unwrap();
        let sddl_scratch = tempfile::tempdir().unwrap();
        let service_sid = current_user_sid();
        let mut prober = RestrictedTokenProber::spawn(&service_sid);

        // Positive control: confirm the restricted ordinary-user token CAN read a file
        // that grants BUILTIN\Users / Authenticated Users / Everyone read access.
        let control_file = outer.path().join("control.pub");
        std::fs::write(&control_file, b"public-positive-control").unwrap();
        let users_read = format!("*{USERS_SID}:(R)");
        let auth_read = format!("*{AUTHENTICATED_USERS_SID}:(R)");
        let everyone_read = format!("*{EVERYONE_SID}:(R)");
        run_icacls([
            control_file.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new(&users_read),
            std::ffi::OsStr::new(&auth_read),
            std::ffi::OsStr::new(&everyone_read),
        ]);
        prober.assert_file_allowed(&control_file);

        // Non-ASCII UTF-8 positive control: ensure UTF-8 paths round-trip cleanly
        // across the PowerShell stdin/stdout pipe without OEM codepage corruption.
        let unicode_control_dir = outer.path().join("密钥-ü");
        std::fs::create_dir_all(&unicode_control_dir).unwrap();
        let unicode_control_file = unicode_control_dir.join("control-密钥-ü.pub");
        std::fs::write(&unicode_control_file, b"unicode-positive-control").unwrap();
        run_icacls([
            unicode_control_file.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new(&users_read),
            std::ffi::OsStr::new(&auth_read),
            std::ffi::OsStr::new(&everyone_read),
        ]);
        prober.assert_file_allowed(&unicode_control_file);

        // 1. Harden storage root with icacls (/reset + /inheritance:r + (OI)(CI)F).
        let root = outer.path().join("certon-storage");
        harden_storage_root(&root, &service_sid);
        assert_restricted_dacl(&root, sddl_scratch.path(), &service_sid, true, false, true);
        prober.assert_dir_denied(&root);

        let storage = Arc::new(FileStorage::new(&root));
        let cert_key = "certificates/acme/example.com/example.com.key";
        let destination = storage.filename(cert_key).unwrap();
        let cert_dir = destination.parent().unwrap().to_owned();

        // 2 & 3. Initial store paused at Stage::BeforeRename: verify nested directory
        //        (OI)(CI) inheritance and .certon-write-*.tmp staging DACL + access denial.
        let (entered, release) = gate(destination.clone(), Stage::BeforeRename);
        let initial_writer = tokio::spawn({
            let storage = Arc::clone(&storage);
            async move {
                storage
                    .store(cert_key, b"initial-private-key-v1")
                    .await
                    .unwrap();
            }
        });
        entered.recv_timeout(Duration::from_secs(10)).unwrap();

        for dir in [
            &root.join("certificates"),
            &root.join("certificates/acme"),
            &cert_dir,
        ] {
            assert_restricted_dacl(dir, sddl_scratch.path(), &service_sid, false, true, true);
            prober.assert_dir_denied(dir);
        }

        let staging_tmp = find_staging_temp_file(&cert_dir);
        assert_restricted_dacl(
            &staging_tmp,
            sddl_scratch.path(),
            &service_sid,
            false,
            true,
            false,
        );
        prober.assert_file_denied(&staging_tmp);

        drop(release);
        initial_writer.await.unwrap();
        assert_no_staging_temp_files(&cert_dir);

        // Verify initial committed .key: service account reads it; ordinary account is denied.
        assert_eq!(
            storage.load(cert_key).await.unwrap(),
            b"initial-private-key-v1"
        );
        assert_restricted_dacl(
            &destination,
            sddl_scratch.path(),
            &service_sid,
            false,
            true,
            false,
        );
        prober.assert_file_denied(&destination);

        // Verify snapshot, ACME account, custom accounts/, and locks/ inherit the same boundary.
        let snapshot_key = "certificates/acme/example.com/_certon/resource.v1.key";
        let acme_account_key = "acme/letsencrypt/users/admin/admin.key";
        let custom_account_key = "accounts/default/account.key";
        let unicode_secret_key = "certificates/acme/密钥-ü/私钥-ü.key";
        storage.store(snapshot_key, b"snapshot-v1").await.unwrap();
        storage
            .store(acme_account_key, b"acme-account-secret")
            .await
            .unwrap();
        storage
            .store(custom_account_key, b"account-secret")
            .await
            .unwrap();
        storage
            .store(unicode_secret_key, b"unicode-private-key")
            .await
            .unwrap();
        let lock_token = storage.lock("issue_cert_example.com").await.unwrap();
        let lock_file = storage.lock_filename("issue_cert_example.com");

        for dir in [
            &cert_dir.join("_certon"),
            &root.join("certificates/acme/密钥-ü"),
            &root.join("acme"),
            &root.join("acme/letsencrypt/users/admin"),
            &root.join("accounts"),
            &root.join("accounts/default"),
            &storage.lock_dir(),
        ] {
            assert_restricted_dacl(dir, sddl_scratch.path(), &service_sid, false, true, true);
            prober.assert_dir_denied(dir);
        }
        for secret_file in [
            storage.filename(snapshot_key).unwrap(),
            storage.filename(acme_account_key).unwrap(),
            storage.filename(custom_account_key).unwrap(),
            storage.filename(unicode_secret_key).unwrap(),
            lock_file,
        ] {
            assert_restricted_dacl(
                &secret_file,
                sddl_scratch.path(),
                &service_sid,
                false,
                true,
                false,
            );
            prober.assert_file_denied(&secret_file);
        }
        storage
            .unlock("issue_cert_example.com", &lock_token)
            .await
            .unwrap();

        // 4. Simulate pre-rotation ACL drift on the existing .key file (demonstrating
        //    SeChangeNotifyPrivilege bypass when a file's own ACL is loose), then rotate via
        //    FileStorage::store and verify .certon-write-*.tmp + atomic rename restores the
        //    inherited restricted DACL on the rotated .key file.
        run_icacls([
            destination.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new(&users_read),
            std::ffi::OsStr::new(&auth_read),
        ]);
        prober.assert_file_allowed(&destination);

        let (rot_entered, rot_release) = gate(destination.clone(), Stage::BeforeRename);
        let rotate_writer = tokio::spawn({
            let storage = Arc::clone(&storage);
            async move {
                storage
                    .store(cert_key, b"rotated-private-key-v2")
                    .await
                    .unwrap();
            }
        });
        rot_entered.recv_timeout(Duration::from_secs(10)).unwrap();

        let rot_staging_tmp = find_staging_temp_file(&cert_dir);
        assert_restricted_dacl(
            &rot_staging_tmp,
            sddl_scratch.path(),
            &service_sid,
            false,
            true,
            false,
        );
        prober.assert_file_denied(&rot_staging_tmp);

        drop(rot_release);
        rotate_writer.await.unwrap();
        assert_no_staging_temp_files(&cert_dir);

        assert_eq!(
            storage.load(cert_key).await.unwrap(),
            b"rotated-private-key-v2"
        );
        assert_restricted_dacl(
            &destination,
            sddl_scratch.path(),
            &service_sid,
            false,
            true,
            false,
        );
        prober.assert_file_denied(&destination);

        storage.delete(cert_key).await.unwrap();
        assert!(!storage.exists(cert_key).await.unwrap());
    }

    #[tokio::test]
    async fn windows_file_only_acl_without_directory_inheritance_leaks_on_rotation() {
        let outer = tempfile::tempdir().unwrap();
        let service_sid = current_user_sid();
        let mut prober = RestrictedTokenProber::spawn(&service_sid);

        // Parent directory intentionally left permissive for BUILTIN\Users & Authenticated Users.
        let unhardened_root = outer.path().join("unhardened-storage");
        std::fs::create_dir_all(&unhardened_root).unwrap();
        let users_inherit = format!("*{USERS_SID}:(OI)(CI)(RX)");
        let auth_inherit = format!("*{AUTHENTICATED_USERS_SID}:(OI)(CI)(RX)");
        run_icacls([
            unhardened_root.as_os_str(),
            std::ffi::OsStr::new("/grant"),
            std::ffi::OsStr::new(&users_inherit),
            std::ffi::OsStr::new(&auth_inherit),
        ]);

        let storage = FileStorage::new(&unhardened_root);
        let cert_key = "certificates/acme/example.com/example.com.key";
        let destination = storage.filename(cert_key).unwrap();
        storage.store(cert_key, b"initial-secret").await.unwrap();

        // Operator mistakenly locks ONLY the existing .key file, not the directory's (OI)(CI) DACL.
        run_icacls([destination.as_os_str(), std::ffi::OsStr::new("/reset")]);
        let service_file = format!("*{service_sid}:F");
        let system_file = format!("*{SYSTEM_SID}:F");
        let admins_file = format!("*{ADMINS_SID}:F");
        run_icacls([
            destination.as_os_str(),
            std::ffi::OsStr::new("/inheritance:r"),
            std::ffi::OsStr::new("/grant:r"),
            std::ffi::OsStr::new(&service_file),
            std::ffi::OsStr::new(&system_file),
            std::ffi::OsStr::new(&admins_file),
        ]);
        prober.assert_file_denied(&destination);

        // Certificate rotation creates a fresh .certon-write-*.tmp file in the permissive
        // directory and renames it over .key, carrying the permissive inherited DACL with it.
        storage.store(cert_key, b"renewed-secret").await.unwrap();
        prober.assert_file_allowed(&destination);
    }
}
