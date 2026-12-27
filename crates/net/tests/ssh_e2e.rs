//! Automated in-process real-SSH2, SFTP, and live -L / -R / -D SOCKS5 integration tests.
//! Runs an in-process russh::server on 127.0.0.1:0 with zero external sshd dependency.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status,
    StatusCode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use vaultcrt_core::config::{ForwardKind, PortForward};
use vaultcrt_core::traits::Transport;
use vaultcrt_net::sftp::remote;
use vaultcrt_net::ssh::session::{
    HostKeyChallenge, HostKeyDecision, HostKeyIssue, HostKeyPolicy, HostKeyPrompt, RunningForward,
    SshAuth, SshClient, SshConnectParams,
};

const TEST_USER: &str = "vaultcrt-test";
const TEST_PASS: &str = "s3cr3t-pass";

/// Minimal filesystem-backed SFTP server handler rooted at a temporary directory.
struct TestSftpHandler {
    root: PathBuf,
    next_handle: u64,
    open_files: HashMap<Vec<u8>, PathBuf>,
    open_dirs: HashMap<Vec<u8>, (PathBuf, bool)>,
}

impl TestSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle: 1,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self) -> String {
        let id = self.next_handle;
        self.next_handle += 1;
        format!("h-{id}")
    }

    fn resolve(&self, remote_path: &str) -> PathBuf {
        let trimmed = remote_path.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == "/" {
            return self.root.clone();
        }
        let p = PathBuf::from(trimmed);
        if p.starts_with(&self.root) {
            return p;
        }
        let rel = trimmed.trim_start_matches('/');
        self.root.join(rel)
    }

    fn attrs_for(meta: &std::fs::Metadata) -> FileAttributes {
        let mut a = FileAttributes::empty();
        a.size = Some(meta.len());
        let perm = if meta.file_type().is_symlink() {
            0o120777
        } else if meta.is_dir() {
            0o040755
        } else {
            0o100644
        };
        a.permissions = Some(perm);
        a
    }
}

impl russh_sftp::server::Handler for TestSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let resolved = self.resolve(path.as_ref());
        let display = resolved.to_string_lossy().to_string();
        Ok(Name {
            id,
            files: vec![File::dummy(display)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = self.resolve(path.as_ref());
        let meta = std::fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let p = self.resolve(path.as_ref());
        let meta = std::fs::symlink_metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_for(&meta),
        })
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let p = self.resolve(path.as_ref());
        if !p.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let h = self.alloc_handle();
        self.open_dirs.insert(h.as_bytes().to_vec(), (p, false));
        Ok(Handle {
            id,
            handle: h.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let Some((dir, done)) = self.open_dirs.get_mut(handle.as_ref()) else {
            return Err(StatusCode::Failure);
        };
        if *done {
            return Err(StatusCode::Eof);
        }
        *done = true;
        let mut files = Vec::new();
        let rd = std::fs::read_dir(dir.as_path()).map_err(|_| StatusCode::Failure)?;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let meta = entry.metadata().map_err(|_| StatusCode::Failure)?;
            files.push(File::new(name, Self::attrs_for(&meta)));
        }
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let p = self.resolve(filename.as_ref());
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(pflags.contains(OpenFlags::TRUNCATE))
                .open(&p)
                .map_err(|_| StatusCode::Failure)?;
        } else if !p.exists() {
            return Err(StatusCode::NoSuchFile);
        }
        let h = self.alloc_handle();
        self.open_files.insert(h.as_bytes().to_vec(), p);
        Ok(Handle {
            id,
            handle: h.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some(path) = self.open_files.get(handle.as_ref()) else {
            return Err(StatusCode::Failure);
        };
        let bytes = std::fs::read(path).map_err(|_| StatusCode::Failure)?;
        let start = offset as usize;
        if start >= bytes.len() {
            return Err(StatusCode::Eof);
        }
        let end = (start + len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[start..end].to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        use std::io::{Seek, SeekFrom, Write};
        let Some(path) = self.open_files.get(handle.as_ref()) else {
            return Err(StatusCode::Failure);
        };
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|_| StatusCode::Failure)?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let key: &[u8] = handle.as_ref();
        self.open_files.remove(key);
        self.open_dirs.remove(key);
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let p = self.resolve(path.as_ref());
        std::fs::create_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let from = self.resolve(oldpath.as_ref());
        let to = self.resolve(newpath.as_ref());
        // Test hook: a file whose name contains "noaside" cannot be moved aside to a
        // `.ternaryshell-old-` backup, simulating a server that refuses that rename.
        let from_name = from
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let to_name = to
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if from_name.contains("noaside") && to_name.contains("ternaryshell-old") {
            return Err(StatusCode::PermissionDenied);
        }
        std::fs::rename(from, to).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let p = self.resolve(filename.as_ref());
        std::fs::remove_file(p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let p = self.resolve(path.as_ref());
        std::fs::remove_dir(p).map_err(|_| StatusCode::Failure)?;
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: "en".into(),
        })
    }
}

struct TestSshHandler {
    sftp_root: PathBuf,
    channels: HashMap<ChannelId, Channel<Msg>>,
    shell_channels: HashSet<ChannelId>,
    remote_cancels: HashMap<u32, CancellationToken>,
}

impl server::Handler for TestSshHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == TEST_USER && password == TEST_PASS {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        self.channels.insert(id, channel);
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(
            channel,
            format!("ENV:{variable_name}={variable_value}\r\n").into_bytes(),
        )?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_channels.insert(channel);
        session.channel_success(channel)?;
        session.data(channel, b"WELCOME-VAULTCRT\r\n".to_vec())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shell_channels.contains(&channel) {
            let mut out = b"SHELL:".to_vec();
            out.extend_from_slice(data);
            session.data(channel, out)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp"
            && let Some(ch) = self.channels.remove(&channel)
        {
            session.channel_success(channel)?;
            let handler = TestSftpHandler::new(self.sftp_root.clone());
            russh_sftp::server::run(ch.into_stream(), handler).await;
            return Ok(());
        }
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(&target).await {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => {
                // Dropping reply rejects the direct-tcpip channel.
            }
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let bind_addr = if address.is_empty() {
            "127.0.0.1"
        } else {
            address
        };
        let listener = TcpListener::bind((bind_addr, *port as u16)).await?;
        let actual_port = u32::from(listener.local_addr()?.port());
        *port = actual_port;
        let handle = session.handle();
        let cancel = CancellationToken::new();
        let child_cancel = cancel.clone();
        let bind_owned = bind_addr.to_string();
        self.remote_cancels.insert(actual_port, cancel);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut inbound, peer)) = res else { break };
                        let h = handle.clone();
                        let addr = bind_owned.clone();
                        tokio::spawn(async move {
                            if let Ok(ch) = h.channel_open_forwarded_tcpip(
                                addr,
                                actual_port,
                                peer.ip().to_string(),
                                u32::from(peer.port()),
                            ).await {
                                let mut stream = ch.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut stream).await;
                            }
                        });
                    }
                }
            }
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if let Some(c) = self.remote_cancels.remove(&port) {
            c.cancel();
        }
        Ok(true)
    }
}

#[derive(Clone)]
struct TestSshServer {
    sftp_root: PathBuf,
}

impl server::Server for TestSshServer {
    type Handler = TestSshHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestSshHandler {
            sftp_root: self.sftp_root.clone(),
            channels: HashMap::new(),
            shell_channels: HashSet::new(),
            remote_cancels: HashMap::new(),
        }
    }
}

async fn start_test_ssh_server(sftp_root: PathBuf) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = TestSshServer { sftp_root };
    let task = tokio::spawn(async move {
        let _ = srv.run_on_socket(cfg, &listener).await;
    });
    (addr, task)
}

async fn start_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let mut resp = b"ECHO:".to_vec();
                    resp.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&resp).await;
                }
            });
        }
    });
    (addr, task)
}

fn base_params(
    addr: SocketAddr,
    known_hosts: PathBuf,
    prompt: Option<HostKeyPrompt>,
) -> SshConnectParams {
    SshConnectParams {
        host: "127.0.0.1".into(),
        port: addr.port(),
        username: TEST_USER.into(),
        auth: SshAuth::Password(TEST_PASS.to_string().into()),
        term_env: "xterm-256color".into(),
        cols: 80,
        rows: 24,
        keepalive_secs: 0,
        host_key_policy: HostKeyPolicy::AcceptNew,
        known_hosts_path: Some(known_hosts),
        user_known_hosts: None,
        host_key_prompt: prompt,
        jump_hops: Vec::new(),
        allow_legacy_ssh_algorithms: false,
        reuse_auth_on_jump_hosts: false,
        hop_auth_prompt: None,
        destination_auth_prompt: false,
        session_name: None,
        certificate_file: None,
        ssh_config_certificate_file: None,
        kbd_interactive_prompt: None,
        connect_timeout_secs: 0,
        forward_agent: false,
        ssh_algorithms: Default::default(),
        auto_key_file: None,
    }
}

#[tokio::test]
async fn auto_key_file_falls_back_to_password() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, server_task) = start_test_ssh_server(tmp.path().to_path_buf()).await;
    let mut params = base_params(addr, tmp.path().join("known_hosts"), None);
    params.auto_key_file = Some(tmp.path().join("missing_key"));
    let client = SshClient::connect(&params).await;
    assert!(client.is_ok(), "{:?}", client.err());
    server_task.abort();
}

#[tokio::test]
async fn ssh_auth_tofu_and_interactive_shell_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, server_task) = start_test_ssh_server(tmp.path().to_path_buf()).await;
    let kh = tmp.path().join("known_hosts");

    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = prompt_calls.clone();
    let prompt: HostKeyPrompt = Arc::new(move |ch: HostKeyChallenge| {
        let c = calls_clone.clone();
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
            assert_eq!(ch.issue, HostKeyIssue::Unknown);
            assert!(ch.fingerprint_sha256.starts_with("SHA256:"));
            HostKeyDecision::AcceptAndSave
        })
    });

    let client = SshClient::connect(&base_params(addr, kh.clone(), Some(prompt.clone())))
        .await
        .expect("SSH connect");
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

    // Second connection to the same server should be recognized from known_hosts without prompting.
    let client2 = SshClient::connect(&base_params(addr, kh, Some(prompt)))
        .await
        .expect("second SSH connect");
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);
    let _ = client2.disconnect().await;

    // Interactive shell round-trip.
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let recv_clone = received.clone();
    let shell = client
        .open_shell(
            "xterm-256color",
            80,
            24,
            Arc::new(move |bytes| recv_clone.lock().extend_from_slice(bytes)),
        )
        .await
        .expect("open shell");

    shell.send_bytes(b"hello-vaultcrt\r").unwrap();
    let mut got = String::new();
    for _ in 0..50 {
        got = String::from_utf8_lossy(&received.lock()).to_string();
        if got.contains("WELCOME-VAULTCRT") && got.contains("SHELL:hello-vaultcrt") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(got.contains("WELCOME-VAULTCRT"), "missing banner: {got:?}");
    assert!(
        got.contains("SHELL:hello-vaultcrt"),
        "missing shell echo: {got:?}"
    );

    let _ = shell.close();
    let _ = client.disconnect().await;
    server_task.abort();
}

#[tokio::test]
async fn sftp_list_upload_download_mkdir_rename_and_delete_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let kh = tmp.path().join("known_hosts");

    let client = SshClient::connect(&base_params(addr, kh, None))
        .await
        .expect("SSH connect");
    let sftp = client.open_sftp().await.expect("open SFTP");

    let payload = b"VaultCRT SFTP round-trip payload 0123456789\n";
    let local_src = tmp.path().join("upload.txt");
    std::fs::write(&local_src, payload).unwrap();

    let uploaded = remote::upload_file(&sftp, &local_src, "/upload.txt")
        .await
        .expect("SFTP upload");
    assert_eq!(uploaded, payload.len() as u64);

    remote::mkdir(&sftp, "/sub").await.expect("SFTP mkdir");
    let entries = remote::list(&sftp, "/").await.expect("SFTP list");
    assert!(
        entries
            .iter()
            .any(|e| e.name == "upload.txt" && e.size == payload.len() as u64)
    );
    assert!(entries.iter().any(|e| e.name == "sub" && e.is_dir));

    remote::rename(&sftp, "/upload.txt", "/renamed.txt")
        .await
        .expect("SFTP rename");

    let local_dst = tmp.path().join("downloaded.txt");
    let downloaded = remote::download_file(&sftp, "/renamed.txt", &local_dst)
        .await
        .expect("SFTP download");
    assert_eq!(downloaded, payload.len() as u64);
    assert_eq!(std::fs::read(&local_dst).unwrap(), payload);

    remote::remove(&sftp, "/renamed.txt")
        .await
        .expect("SFTP remove");
    let after = remote::list(&sftp, "/").await.expect("SFTP list after");
    assert!(!after.iter().any(|e| e.name == "renamed.txt"));

    // Navigate into subdirectory, upload/list/rename/download inside it, then remove directory.
    let home = remote::home(&sftp).await.expect("SFTP home");
    assert!(!home.is_empty());
    let sub_canon = remote::canonicalize(&sftp, "/sub")
        .await
        .expect("SFTP canonicalize /sub");
    let nested_remote = format!("{}/nested.txt", sub_canon.trim_end_matches('/'));
    remote::upload_file(&sftp, &local_src, &nested_remote)
        .await
        .expect("SFTP upload into subdir");
    let sub_entries = remote::list(&sftp, &sub_canon)
        .await
        .expect("SFTP list subdir");
    assert!(sub_entries.iter().any(|e| e.name == "nested.txt"));
    let nested_dl = tmp.path().join("nested_downloaded.txt");
    remote::download_file(&sftp, &nested_remote, &nested_dl)
        .await
        .expect("SFTP download from subdir");
    assert_eq!(std::fs::read(&nested_dl).unwrap(), payload);
    remote::remove(&sftp, &sub_canon)
        .await
        .expect("SFTP recursive remove subdir");
    let root_after = remote::list(&sftp, "/")
        .await
        .expect("SFTP list root after");
    assert!(!root_after.iter().any(|e| e.name == "sub"));

    let _ = client.disconnect().await;
    server_task.abort();
}

#[tokio::test]
async fn live_local_remote_and_dynamic_socks5_forwarding() {
    let tmp = tempfile::tempdir().unwrap();
    let (ssh_addr, server_task) = start_test_ssh_server(tmp.path().to_path_buf()).await;
    let (echo_addr, echo_task) = start_echo_server().await;
    let kh = tmp.path().join("known_hosts");

    let client = SshClient::connect(&base_params(ssh_addr, kh, None))
        .await
        .expect("SSH connect");

    // 1. Local (-L) forward through SSH direct-tcpip to echo_addr.
    let local_rule = PortForward {
        kind: ForwardKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    };
    let running_local = client
        .start_one_forward(&local_rule)
        .await
        .expect("start -L");
    let local_bound = match &running_local {
        RunningForward::Local(a) => a.bound_addr,
        _ => panic!("expected local forward"),
    };
    {
        let mut s = TcpStream::connect(local_bound).await.unwrap();
        s.write_all(b"local-tunnel").await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ECHO:local-tunnel");
    }

    // 2. Dynamic SOCKS5 (-D) forward through SSH direct-tcpip to echo_addr.
    let socks_rule = PortForward {
        kind: ForwardKind::Dynamic,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: String::new(),
        target_port: 0,
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    };
    let running_socks = client
        .start_one_forward(&socks_rule)
        .await
        .expect("start -D SOCKS5");
    let socks_bound = match &running_socks {
        RunningForward::Local(a) => a.bound_addr,
        _ => panic!("expected socks5 forward"),
    };
    {
        let mut s = TcpStream::connect(socks_bound).await.unwrap();
        // RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no-auth).
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);

        // CONNECT IPv4 127.0.0.1:echo_addr.port()
        let p = echo_addr.port().to_be_bytes();
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00, "SOCKS5 CONNECT failed: {reply:?}");

        s.write_all(b"socks5-tunnel").await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ECHO:socks5-tunnel");
    }

    // 3. Remote (-R) forward from server back through client to echo_addr.
    let remote_rule = PortForward {
        kind: ForwardKind::Remote,
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
        target_host: "127.0.0.1".into(),
        target_port: echo_addr.port(),
        enabled: true,
        allow_non_loopback: false,
        ..Default::default()
    };
    let running_remote = client
        .start_one_forward(&remote_rule)
        .await
        .expect("start -R");
    let remote_port = match &running_remote {
        RunningForward::Remote { port, .. } => *port as u16,
        _ => panic!("expected remote forward"),
    };
    {
        let mut s = TcpStream::connect(("127.0.0.1", remote_port))
            .await
            .unwrap();
        s.write_all(b"remote-tunnel").await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ECHO:remote-tunnel");
    }

    client.stop_forward(running_local).await.unwrap();
    client.stop_forward(running_socks).await.unwrap();
    client.stop_forward(running_remote).await.unwrap();
    let _ = client.disconnect().await;
    server_task.abort();
    echo_task.abort();
}

// ---------------------------------------------------------------------------
// F-06: per-hop ProxyJump authentication
// ---------------------------------------------------------------------------

type SeenPasswords = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
struct PwHandler {
    password: String,
    seen: SeenPasswords,
}

impl server::Handler for PwHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.seen.lock().push(password.to_string());
        if password == self.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        if let Ok(mut upstream) = TcpStream::connect(&target).await {
            reply.accept().await;
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            });
        }
        Ok(())
    }
}

struct PwServer {
    password: String,
    seen: SeenPasswords,
}

impl server::Server for PwServer {
    type Handler = PwHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        PwHandler {
            password: self.password.clone(),
            seen: self.seen.clone(),
        }
    }
}

async fn start_pw_server(password: &str) -> (SocketAddr, SeenPasswords) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: SeenPasswords = Arc::new(Mutex::new(Vec::new()));
    let mut srv = PwServer {
        password: password.to_string(),
        seen: seen.clone(),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    (addr, seen)
}

fn jump_to(addr: SocketAddr) -> vaultcrt_net::ssh_config::JumpHop {
    vaultcrt_net::ssh_config::JumpHop::new(
        "127.0.0.1".into(),
        addr.port(),
        Some(TEST_USER.into()),
        None,
    )
}

fn hop_prompt<F>(f: F) -> vaultcrt_net::ssh::session::HopAuthPrompt
where
    F: Fn(vaultcrt_net::ssh::session::HopAuthChallenge) -> Option<String> + Send + Sync + 'static,
{
    Arc::new(move |c| {
        let answer = f(c);
        Box::pin(async move { answer.map(|s| s.into()) })
    })
}

#[tokio::test]
async fn jump_hop_without_own_auth_never_gets_destination_password_by_default() {
    let (hop, hop_seen) = start_pw_server("hop-only-pass").await;
    let (dest, _) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(dest, dir.path().join("known_hosts"), None);
    params.jump_hops = vec![jump_to(hop)];
    assert!(!params.reuse_auth_on_jump_hosts);
    let err = SshClient::connect(&params).await.err().expect("must fail");
    assert!(format!("{err:#}").contains("jump hop 1/2"), "{err:#}");
    let seen = hop_seen.lock().clone();
    assert!(
        !seen.iter().any(|p| p == TEST_PASS),
        "destination password was sent to the jump host: {seen:?}"
    );
}

#[tokio::test]
async fn session_referenced_jump_hop_uses_its_own_credentials() {
    let (hop, hop_seen) = start_pw_server("hop-own-pass").await;
    let (dest, _) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(dest, dir.path().join("known_hosts"), None);
    let mut h = jump_to(hop);
    h.auth = Some(SshAuth::Password("hop-own-pass".to_string().into()));
    h.session_name = Some("bastion".into());
    params.jump_hops = vec![h];
    SshClient::connect(&params)
        .await
        .expect("own hop credentials should authenticate");
    assert_eq!(hop_seen.lock().clone(), vec!["hop-own-pass".to_string()]);
}

#[tokio::test]
async fn hop_auth_prompt_runs_in_hop_order_then_destination() {
    use vaultcrt_net::ssh::session::HopAuthChallenge;
    let (hop1, _) = start_pw_server("hop1-pass").await;
    let (hop2, _) = start_pw_server("hop2-pass").await;
    let (dest, _) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(dest, dir.path().join("known_hosts"), None);
    params.jump_hops = vec![jump_to(hop1), jump_to(hop2)];
    params.auth = SshAuth::None;
    params.destination_auth_prompt = true;
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    params.hop_auth_prompt = Some(hop_prompt(move |c: HopAuthChallenge| {
        log2.lock().push(c.label());
        if c.is_destination {
            Some(TEST_PASS.to_string())
        } else if c.index == 1 {
            Some("hop1-pass".to_string())
        } else {
            Some("hop2-pass".to_string())
        }
    }));
    SshClient::connect(&params)
        .await
        .expect("prompted hops should connect");
    assert_eq!(
        log.lock().clone(),
        vec![
            "Jump hop 1/3".to_string(),
            "Jump hop 2/3".to_string(),
            "Destination 3/3".to_string()
        ]
    );
}

#[tokio::test]
async fn hop_auth_prompt_cancel_aborts_cleanly() {
    let (hop1, _) = start_pw_server("hop1-pass").await;
    let (hop2, hop2_seen) = start_pw_server("hop2-pass").await;
    let (dest, dest_seen) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(dest, dir.path().join("known_hosts"), None);
    params.jump_hops = vec![jump_to(hop1), jump_to(hop2)];
    let calls = Arc::new(AtomicUsize::new(0));
    let calls2 = calls.clone();
    params.hop_auth_prompt = Some(hop_prompt(move |c| {
        calls2.fetch_add(1, Ordering::SeqCst);
        if c.index == 1 {
            Some("hop1-pass".to_string())
        } else {
            None
        }
    }));
    let err = SshClient::connect(&params)
        .await
        .err()
        .expect("cancel must fail");
    assert!(format!("{err:#}").contains("cancelled by user"), "{err:#}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(hop2_seen.lock().is_empty());
    assert!(dest_seen.lock().is_empty());
}

#[tokio::test]
async fn reuse_auth_on_jump_hosts_allows_destination_credentials() {
    let (hop, hop_seen) = start_pw_server(TEST_PASS).await;
    let (dest, _) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(dest, dir.path().join("known_hosts"), None);
    params.jump_hops = vec![jump_to(hop)];
    params.reuse_auth_on_jump_hosts = true;
    SshClient::connect(&params)
        .await
        .expect("reuse opt-in should authenticate the hop with destination credentials");
    assert_eq!(hop_seen.lock().clone(), vec![TEST_PASS.to_string()]);
}

/// Server that holds an Ed25519 host key and a host certificate for it signed by `ca`.
async fn start_cert_ssh_server() -> (SocketAddr, russh::keys::PublicKey, russh::keys::PublicKey) {
    use russh::keys::ssh_key::certificate;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    getrandom::fill(&mut seed).unwrap();
    let ca_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = certificate::Builder::new(
        vec![3u8; 32],
        host_key.public_key().key_data().clone(),
        now - 3600,
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(certificate::CertType::Host)
        .unwrap()
        .valid_principal("127.0.0.1")
        .unwrap();
    let cert = builder.sign(&ca_key).unwrap();

    let mut cfg = server::Config::default();
    cfg.keys.push(host_key.clone());
    cfg.certificates.push(cert);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = TestSshServer {
        sftp_root: std::env::temp_dir(),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    (
        addr,
        host_key.public_key().clone(),
        ca_key.public_key().clone(),
    )
}

fn openssh_parts(key: &russh::keys::PublicKey) -> String {
    let text = key.to_openssh().unwrap();
    let mut it = text.split_whitespace();
    format!("{} {}", it.next().unwrap(), it.next().unwrap())
}

#[tokio::test]
async fn host_cert_server_connects_via_plain_key_without_cert_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, host_pub, _ca_pub) = start_cert_ssh_server().await;
    let kh = tmp.path().join("known_hosts");
    // The plain host key is already trusted; there is no @cert-authority entry.
    vaultcrt_net::ssh::known_hosts::learn(&kh, "127.0.0.1", addr.port(), &host_pub).unwrap();

    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let calls = prompt_calls.clone();
    let prompt: HostKeyPrompt = Arc::new(move |_ch: HostKeyChallenge| {
        let c = calls.clone();
        Box::pin(async move {
            c.fetch_add(1, Ordering::SeqCst);
            HostKeyDecision::Reject
        })
    });
    let _client = SshClient::connect(&base_params(addr, kh.clone(), Some(prompt)))
        .await
        .expect("trusted plain host key should connect when no CA is configured");
    assert_eq!(
        prompt_calls.load(Ordering::SeqCst),
        0,
        "no host key prompt expected"
    );
}

#[tokio::test]
async fn host_cert_server_with_trusted_ca_accepts_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, _host_pub, ca_pub) = start_cert_ssh_server().await;
    let kh = tmp.path().join("known_hosts");
    std::fs::write(
        &kh,
        format!("@cert-authority * {}\n", openssh_parts(&ca_pub)),
    )
    .unwrap();
    let prompt: HostKeyPrompt = Arc::new(|_ch: HostKeyChallenge| {
        Box::pin(async move { panic!("certificate signed by trusted CA must not prompt") })
    });
    let _client = SshClient::connect(&base_params(addr, kh.clone(), Some(prompt)))
        .await
        .expect("certificate signed by trusted CA should be accepted");
}

#[tokio::test]
async fn host_cert_server_with_other_ca_trusted_rejects_untrusted_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, host_pub, _ca_pub) = start_cert_ssh_server().await;
    let kh = tmp.path().join("known_hosts");
    // A CA entry matches the host, so the certificate is negotiated, but it names a
    // different CA. Even though the plain key is trusted, the bad certificate is refused.
    let mut seed = [9u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let other_ca = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    vaultcrt_net::ssh::known_hosts::learn(&kh, "127.0.0.1", addr.port(), &host_pub).unwrap();
    let mut text = std::fs::read_to_string(&kh).unwrap();
    text.push_str(&format!(
        "@cert-authority * {}\n",
        openssh_parts(other_ca.public_key())
    ));
    std::fs::write(&kh, text).unwrap();
    let err = SshClient::connect(&base_params(addr, kh, None))
        .await
        .err()
        .expect("certificate from an untrusted CA must be refused");
    let msg = format!("{err:#}");
    assert!(msg.contains("host certificate"), "{msg}");
}

// ---------------------------------------------------------------------------
// alpha.13 wave 1: keyboard-interactive, client certificates, timeout, agent forwarding
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum KbdMode {
    /// Password auth rejected; keyboard-interactive asks password then OTP (two rounds).
    PasswordThenOtp,
    /// Public key accepted partially, then keyboard-interactive OTP required.
    KeyPartialThenOtp,
}

#[derive(Clone)]
struct KbdHandler {
    mode: KbdMode,
    round: u8,
}

fn kbd_partial(name: &'static str, prompts: &'static [(&'static str, bool)]) -> Auth {
    Auth::Partial {
        name: name.into(),
        instructions: "Enter your credentials".into(),
        prompts: std::borrow::Cow::Owned(
            prompts
                .iter()
                .map(|(p, e)| (std::borrow::Cow::Borrowed(*p), *e))
                .collect(),
        ),
    }
}

impl server::Handler for KbdHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.mode == KbdMode::KeyPartialThenOtp {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: true,
            })
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let answers: Vec<String> = response
            .map(|r| r.map(|b| String::from_utf8_lossy(&b).to_string()).collect())
            .unwrap_or_default();
        match (self.mode, self.round) {
            (KbdMode::PasswordThenOtp, 0) => {
                self.round = 1;
                Ok(kbd_partial("Login", &[("Password: ", false)]))
            }
            (KbdMode::PasswordThenOtp, 1) => {
                if answers.first().map(String::as_str) != Some(TEST_PASS) {
                    return Ok(Auth::reject());
                }
                self.round = 2;
                Ok(kbd_partial("OTP", &[("Verification code: ", false)]))
            }
            (KbdMode::PasswordThenOtp, _) => {
                if answers.first().map(String::as_str) == Some("123456") {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
            (KbdMode::KeyPartialThenOtp, 0) => {
                self.round = 1;
                Ok(kbd_partial("OTP", &[("Verification code: ", true)]))
            }
            (KbdMode::KeyPartialThenOtp, _) => {
                if answers.first().map(String::as_str) == Some("123456") {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }
}

struct KbdServer {
    mode: KbdMode,
}

impl server::Server for KbdServer {
    type Handler = KbdHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        KbdHandler {
            mode: self.mode,
            round: 0,
        }
    }
}

async fn start_kbd_server(mode: KbdMode) -> SocketAddr {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = KbdServer { mode };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    addr
}

type KbdLog = Arc<Mutex<Vec<(String, Vec<(String, bool)>)>>>;

fn kbd_prompt<F>(f: F) -> vaultcrt_net::ssh::session::KbdInteractivePrompt
where
    F: Fn(&vaultcrt_net::ssh::session::KbdInteractiveChallenge) -> Option<Vec<String>>
        + Send
        + Sync
        + 'static,
{
    Arc::new(move |c| {
        let answer = f(&c);
        Box::pin(
            async move { answer.map(|v| v.into_iter().map(zeroize::Zeroizing::new).collect()) },
        )
    })
}

#[tokio::test]
async fn keyboard_interactive_falls_back_after_password_rejection_and_handles_rounds() {
    let addr = start_kbd_server(KbdMode::PasswordThenOtp).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    let log: KbdLog = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    params.kbd_interactive_prompt = Some(kbd_prompt(move |c| {
        log2.lock().push((
            c.name.clone(),
            c.prompts
                .iter()
                .map(|p| (p.prompt.clone(), p.echo))
                .collect(),
        ));
        // The password prompt is answered automatically with the entered password;
        // only the OTP round reaches the user.
        Some(vec!["123456".to_string()])
    }));
    SshClient::connect(&params)
        .await
        .expect("keyboard-interactive fallback should authenticate");
    let seen = log.lock().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].0, "OTP");
    assert_eq!(seen[0].1, vec![("Verification code: ".to_string(), false)]);
}

#[tokio::test]
async fn keyboard_interactive_cancel_aborts() {
    let addr = start_kbd_server(KbdMode::PasswordThenOtp).await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.kbd_interactive_prompt = Some(kbd_prompt(|_| None));
    let err = SshClient::connect(&params)
        .await
        .err()
        .expect("cancel fails");
    assert!(format!("{err:#}").contains("cancelled by user"), "{err:#}");
    assert_eq!(
        vaultcrt_net::ssh::session::classify_connect_error(&err),
        vaultcrt_net::ssh::session::ConnectFailure::Cancelled
    );
}

#[tokio::test]
async fn keyboard_interactive_required_after_partial_key_success() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("id_ed25519");
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .unwrap()
            .success()
    );
    let addr = start_kbd_server(KbdMode::KeyPartialThenOtp).await;
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.auth = SshAuth::KeyFile {
        path: key_path,
        passphrase: None,
        certificate: None,
    };
    let asked = Arc::new(AtomicUsize::new(0));
    let asked2 = asked.clone();
    params.kbd_interactive_prompt = Some(kbd_prompt(move |c| {
        asked2.fetch_add(1, Ordering::SeqCst);
        assert!(c.is_destination);
        assert!(c.prompts[0].echo);
        Some(vec!["123456".to_string()])
    }));
    SshClient::connect(&params)
        .await
        .expect("partial success should continue with keyboard-interactive");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// Server accepting only a user certificate signed by `ca` (plain keys rejected).
#[derive(Clone)]
struct UserCertHandler {
    ca: russh::keys::PublicKey,
    plain_attempts: Arc<AtomicUsize>,
}

impl server::Handler for UserCertHandler {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.plain_attempts.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        if certificate.signature_key() == self.ca.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }
}

struct UserCertServer {
    ca: russh::keys::PublicKey,
    plain_attempts: Arc<AtomicUsize>,
}

impl server::Server for UserCertServer {
    type Handler = UserCertHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        UserCertHandler {
            ca: self.ca.clone(),
            plain_attempts: self.plain_attempts.clone(),
        }
    }
}

async fn start_user_cert_server(ca: russh::keys::PublicKey) -> (SocketAddr, Arc<AtomicUsize>) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let plain_attempts = Arc::new(AtomicUsize::new(0));
    let mut srv = UserCertServer {
        ca,
        plain_attempts: plain_attempts.clone(),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    (addr, plain_attempts)
}

fn run_keygen(args: &[&str], path: &std::path::Path) {
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(args)
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

fn read_pub(path: &std::path::Path) -> russh::keys::PublicKey {
    let text = std::fs::read_to_string(path).unwrap();
    russh::keys::parse_public_key_base64(text.split_whitespace().nth(1).unwrap()).unwrap()
}

#[tokio::test]
async fn client_certificate_sibling_authenticates_and_plain_key_fallback_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &ca);
    let key = dir.path().join("id_user");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-s"])
            .arg(&ca)
            .args(["-I", "test", "-n", TEST_USER])
            .arg(key.with_extension("pub"))
            .status()
            .unwrap()
            .success()
    );
    assert!(dir.path().join("id_user-cert.pub").is_file());
    let ca_pub = read_pub(&ca.with_extension("pub"));

    // Certificate-only server: sibling certificate is used automatically.
    let (addr, _) = start_user_cert_server(ca_pub).await;
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.auth = SshAuth::KeyFile {
        path: key.clone(),
        passphrase: None,
        certificate: None,
    };
    SshClient::connect(&params)
        .await
        .expect("sibling certificate should authenticate");

    // Password server that rejects certificates/keys: certificate rejected, plain key
    // rejected, so authentication fails, but the plain key was attempted as fallback.
    let (pw_addr, _) = start_pw_server(TEST_PASS).await;
    let mut params = base_params(pw_addr, dir.path().join("known_hosts2"), None);
    params.auth = SshAuth::KeyFile {
        path: key,
        passphrase: None,
        certificate: None,
    };
    assert!(SshClient::connect(&params).await.is_err());
}

#[tokio::test]
async fn client_certificate_rejected_falls_back_to_plain_key() {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &ca);
    let key = dir.path().join("id_user");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    assert!(
        std::process::Command::new("ssh-keygen")
            .args(["-q", "-s"])
            .arg(&ca)
            .args(["-I", "test", "-n", TEST_USER])
            .arg(key.with_extension("pub"))
            .status()
            .unwrap()
            .success()
    );
    // Server that accepts the plain public key only.
    let user_pub = read_pub(&key.with_extension("pub"));
    let addr = start_plain_key_server(user_pub).await;
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.auth = SshAuth::KeyFile {
        path: key,
        passphrase: None,
        certificate: None,
    };
    SshClient::connect(&params)
        .await
        .expect("plain key fallback should authenticate after certificate rejection");
}

#[derive(Clone)]
struct PlainKeyHandler {
    key: russh::keys::PublicKey,
}

impl server::Handler for PlainKeyHandler {
    type Error = anyhow::Error;
    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key.public_key == &self.key {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }
}

struct PlainKeyServer {
    key: russh::keys::PublicKey,
}

impl server::Server for PlainKeyServer {
    type Handler = PlainKeyHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        PlainKeyHandler {
            key: self.key.clone(),
        }
    }
}

async fn start_plain_key_server(key: russh::keys::PublicKey) -> SocketAddr {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let host = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(host);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut srv = PlainKeyServer { key };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    addr
}

#[tokio::test]
async fn connect_timeout_fails_when_server_never_answers() {
    // A listener that accepts but never sends an SSH banner.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.connect_timeout_secs = 1;
    let started = std::time::Instant::now();
    let err = SshClient::connect(&params)
        .await
        .err()
        .expect("must time out");
    assert_eq!(
        vaultcrt_net::ssh::session::classify_connect_error(&err),
        vaultcrt_net::ssh::session::ConnectFailure::Timeout,
        "{err:#}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn connect_timeout_excludes_host_key_prompt_time() {
    let (addr, _) = start_pw_server(TEST_PASS).await;
    let dir = tempfile::tempdir().unwrap();
    let prompt: HostKeyPrompt = Arc::new(|_c: HostKeyChallenge| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            HostKeyDecision::AcceptOnce
        })
    });
    let mut params = base_params(addr, dir.path().join("known_hosts"), Some(prompt));
    params.host_key_policy = HostKeyPolicy::Strict;
    params.connect_timeout_secs = 1;
    SshClient::connect(&params)
        .await
        .expect("time spent in the host-key prompt must not count toward the timeout");
}

// Agent forwarding ------------------------------------------------------------

#[cfg(unix)]
static AGENT_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(unix)]
#[derive(Clone)]
struct AgentFwdHandler {
    handle: Arc<Mutex<Option<server::Handle>>>,
    opened: Arc<Mutex<Option<bool>>>,
}

#[cfg(unix)]
impl server::Handler for AgentFwdHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == TEST_PASS {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        *self.handle.lock() = Some(session.handle());
        Ok(true)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let handle = self.handle.lock().clone();
        let opened = self.opened.clone();
        tokio::spawn(async move {
            let Some(handle) = handle else {
                *opened.lock() = Some(false);
                return;
            };
            match handle.channel_open_agent().await {
                Ok(mut ch) => {
                    // Ask the forwarded agent for its identities.
                    let _ = ch.data(&[0, 0, 0, 1, 11][..]).await;
                    let ok = matches!(
                        tokio::time::timeout(Duration::from_secs(5), ch.wait()).await,
                        Ok(Some(russh::ChannelMsg::Data { .. }))
                    );
                    *opened.lock() = Some(ok);
                }
                Err(_) => *opened.lock() = Some(false),
            }
        });
        Ok(())
    }
}

#[cfg(unix)]
struct AgentFwdServer {
    opened: Arc<Mutex<Option<bool>>>,
}

#[cfg(unix)]
impl server::Server for AgentFwdServer {
    type Handler = AgentFwdHandler;
    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        AgentFwdHandler {
            handle: Arc::new(Mutex::new(None)),
            opened: self.opened.clone(),
        }
    }
}

#[cfg(unix)]
async fn start_agent_fwd_server() -> (SocketAddr, Arc<Mutex<Option<bool>>>) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = server::Config::default();
    cfg.keys.push(key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let opened = Arc::new(Mutex::new(None));
    let mut srv = AgentFwdServer {
        opened: opened.clone(),
    };
    tokio::spawn(async move {
        let _ = srv.run_on_socket(Arc::new(cfg), &listener).await;
    });
    (addr, opened)
}

#[cfg(unix)]
#[tokio::test]
async fn agent_forwarding_relays_when_enabled_and_rejects_when_disabled() {
    let _guard = AGENT_ENV_LOCK.lock().await;
    let enabled = with_agent_env(true).await;
    let disabled = with_agent_env(false).await;
    assert_eq!(enabled, Some(true), "forwarded agent should answer");
    assert_eq!(
        disabled,
        Some(false),
        "agent channel must be rejected when disabled"
    );
}

#[cfg(unix)]
async fn with_agent_env(forward: bool) -> Option<bool> {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let mut agent = std::process::Command::new("ssh-agent")
        .arg("-a")
        .arg(&sock)
        .arg("-D")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let key = dir.path().join("id");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f"], &key);
    let _ = std::process::Command::new("ssh-add")
        .arg(&key)
        .env("SSH_AUTH_SOCK", &sock)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let prev = std::env::var_os("SSH_AUTH_SOCK");
    unsafe {
        std::env::set_var("SSH_AUTH_SOCK", &sock);
    }
    let (addr, opened) = start_agent_fwd_server().await;
    let mut params = base_params(addr, dir.path().join("known_hosts"), None);
    params.forward_agent = forward;
    let client = SshClient::connect(&params).await.unwrap();
    let sink: vaultcrt_net::OutputSink = Arc::new(|_| {});
    let _shell = client.open_shell("xterm", 80, 24, sink).await.unwrap();
    let mut result = None;
    for _ in 0..100 {
        result = *opened.lock();
        if result.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    unsafe {
        match prev {
            Some(p) => std::env::set_var("SSH_AUTH_SOCK", p),
            None => std::env::remove_var("SSH_AUTH_SOCK"),
        }
    }
    let _ = agent.kill();
    let _ = agent.wait();
    result
}

// ----- Queued SFTP transfers (progress, cancel, recursion, overwrite prompts) -----

use vaultcrt_net::sftp::transfer::{
    OverwriteDecision, SharedTransfer, TransferControl, TransferRoot, run_transfers,
};

async fn connect_sftp(
    addr: SocketAddr,
    kh: PathBuf,
) -> (SshClient, Arc<russh_sftp::client::SftpSession>) {
    let client = SshClient::connect(&base_params(addr, kh, None))
        .await
        .expect("SSH connect");
    let sftp = client.open_sftp().await.expect("open SFTP");
    (client, sftp)
}

fn write_tree(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("tree/sub/deep")).unwrap();
    std::fs::write(root.join("tree/a.txt"), b"aaaa").unwrap();
    std::fs::write(root.join("tree/sub/b.txt"), vec![b'b'; 200_000]).unwrap();
    std::fs::write(root.join("tree/sub/deep/c.txt"), b"cc").unwrap();
}

#[tokio::test]
async fn queued_upload_and_download_recurse_and_report_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let src = tmp.path().join("src");
    write_tree(&src);
    std::fs::write(src.join("single.txt"), b"single").unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![
            TransferRoot::Upload {
                local: src.join("tree"),
                remote_dir: "/".into(),
            },
            TransferRoot::Upload {
                local: src.join("single.txt"),
                remote_dir: "/".into(),
            },
        ],
        &control,
    )
    .await;
    assert_eq!(summary.uploaded, 4, "{summary:?}");
    assert!(!summary.cancelled);
    let p = control.progress();
    assert!(p.finished);
    assert_eq!(p.bytes_total, 4 + 200_000 + 2 + 6);
    assert_eq!(p.bytes_done, p.bytes_total);
    assert_eq!(p.files_done, 4);
    assert_eq!(
        std::fs::read(sftp_root.join("tree/sub/deep/c.txt")).unwrap(),
        b"cc"
    );
    assert_eq!(
        std::fs::read(sftp_root.join("single.txt")).unwrap(),
        b"single"
    );

    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Download {
            remote: "/tree".into(),
            local_dir: dst.clone(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.downloaded, 3, "{summary:?}");
    assert_eq!(
        std::fs::read(dst.join("tree/sub/b.txt")).unwrap(),
        vec![b'b'; 200_000]
    );
    assert_eq!(
        std::fs::read(dst.join("tree/sub/deep/c.txt")).unwrap(),
        b"cc"
    );
    let p = control.progress();
    assert_eq!(p.bytes_done, 200_006);
    assert_eq!(p.files_total, 3);

    let _ = client.disconnect().await;
    server_task.abort();
}

async fn wait_for_prompt_after(
    control: &SharedTransfer,
    previous: Option<&str>,
) -> vaultcrt_net::sftp::transfer::OverwritePrompt {
    for _ in 0..500 {
        if let Some(p) = control.pending_prompt()
            && previous != Some(p.destination.as_str())
        {
            return p;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no overwrite prompt appeared");
}

#[tokio::test]
async fn overwrite_prompt_skip_overwrite_and_apply_to_all() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    for n in ["x.txt", "y.txt", "z.txt"] {
        std::fs::write(src.join(n), format!("new {n}")).unwrap();
        std::fs::write(sftp_root.join(n), format!("old {n}")).unwrap();
    }
    let control = TransferControl::new();
    let task = {
        let (sftp, control) = (sftp.clone(), control.clone());
        let roots = ["x.txt", "y.txt", "z.txt"]
            .iter()
            .map(|n| TransferRoot::Upload {
                local: src.join(n),
                remote_dir: "/".into(),
            })
            .collect();
        tokio::spawn(async move { run_transfers(&sftp, roots, &control).await })
    };
    let prompt = wait_for_prompt_after(&control, None).await;
    assert!(prompt.destination.ends_with("x.txt"), "{prompt:?}");
    control.answer(OverwriteDecision::Skip, false);
    let prompt = wait_for_prompt_after(&control, Some("/x.txt")).await;
    assert!(prompt.destination.ends_with("y.txt"), "{prompt:?}");
    // Overwrite y and z without asking again.
    control.answer(OverwriteDecision::Overwrite, true);
    let summary = task.await.unwrap();
    assert_eq!(summary.uploaded, 2, "{summary:?}");
    assert_eq!(summary.skipped, 1, "{summary:?}");
    assert_eq!(
        std::fs::read(sftp_root.join("x.txt")).unwrap(),
        b"old x.txt"
    );
    assert_eq!(
        std::fs::read(sftp_root.join("y.txt")).unwrap(),
        b"new y.txt"
    );
    assert_eq!(
        std::fs::read(sftp_root.join("z.txt")).unwrap(),
        b"new z.txt"
    );
    // No temporary partial files left behind.
    for e in std::fs::read_dir(&sftp_root).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.contains("vaultcrt-part"), "{name}");
    }

    // Download overwrite: cancel from the prompt stops the queue and keeps originals.
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(dst.join("y.txt"), b"local y").unwrap();
    let control = TransferControl::new();
    let task = {
        let (sftp, control, dst) = (sftp.clone(), control.clone(), dst.clone());
        tokio::spawn(async move {
            run_transfers(
                &sftp,
                vec![TransferRoot::Download {
                    remote: "/y.txt".into(),
                    local_dir: dst,
                }],
                &control,
            )
            .await
        })
    };
    wait_for_prompt_after(&control, None).await;
    control.answer(OverwriteDecision::Cancel, false);
    let summary = task.await.unwrap();
    assert!(summary.cancelled, "{summary:?}");
    assert_eq!(std::fs::read(dst.join("y.txt")).unwrap(), b"local y");

    let _ = client.disconnect().await;
    server_task.abort();
}

#[tokio::test]
async fn cancel_stops_queue_and_removes_partial_files() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let src = tmp.path().join("big.bin");
    std::fs::write(&src, vec![7u8; 64 * 1024 * 1024]).unwrap();
    std::fs::write(sftp_root.join("big.bin"), b"original").unwrap();
    let control = TransferControl::new();
    let task = {
        let (sftp, control, src) = (sftp.clone(), control.clone(), src.clone());
        tokio::spawn(async move {
            run_transfers(
                &sftp,
                vec![TransferRoot::Upload {
                    local: src,
                    remote_dir: "/".into(),
                }],
                &control,
            )
            .await
        })
    };
    // Existing destination: approve overwrite, then cancel mid-transfer.
    wait_for_prompt_after(&control, None).await;
    control.answer(OverwriteDecision::Overwrite, false);
    for _ in 0..1000 {
        if control.progress().bytes_done > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    control.cancel();
    let summary = task.await.unwrap();
    assert!(summary.cancelled, "{summary:?}");
    assert_eq!(
        std::fs::read(sftp_root.join("big.bin")).unwrap(),
        b"original"
    );
    for e in std::fs::read_dir(&sftp_root).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().to_string();
        assert!(!name.contains("vaultcrt-part"), "partial left: {name}");
    }

    let _ = client.disconnect().await;
    server_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn recursive_transfers_skip_symlinks_and_never_write_through_them() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    // Upload: a folder containing a symlink to a file and to a folder.
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("d/inner")).unwrap();
    std::fs::write(src.join("d/ok.txt"), b"ok").unwrap();
    std::fs::write(src.join("outside.txt"), b"outside").unwrap();
    std::os::unix::fs::symlink(src.join("outside.txt"), src.join("d/link.txt")).unwrap();
    std::os::unix::fs::symlink(src.join("d/inner"), src.join("d/linkdir")).unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Upload {
            local: src.join("d"),
            remote_dir: "/".into(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.uploaded, 1, "{summary:?}");
    assert!(summary.notes.iter().any(|n| n.contains("Skipped symlink")));
    assert!(!sftp_root.join("d/link.txt").exists());
    assert!(!sftp_root.join("d/linkdir").exists());

    // Download: remote symlinks are skipped; a local symlink at the destination is replaced
    // itself rather than written through.
    std::os::unix::fs::symlink(sftp_root.join("d/ok.txt"), sftp_root.join("d/rlink")).unwrap();
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(dst.join("d")).unwrap();
    let victim = tmp.path().join("victim.txt");
    std::fs::write(&victim, b"victim").unwrap();
    std::os::unix::fs::symlink(&victim, dst.join("d/ok.txt")).unwrap();
    let control = TransferControl::new();
    let task = {
        let (sftp, control, dst) = (sftp.clone(), control.clone(), dst.clone());
        tokio::spawn(async move {
            run_transfers(
                &sftp,
                vec![TransferRoot::Download {
                    remote: "/d".into(),
                    local_dir: dst,
                }],
                &control,
            )
            .await
        })
    };
    wait_for_prompt_after(&control, None).await;
    control.answer(OverwriteDecision::Overwrite, true);
    let summary = task.await.unwrap();
    assert_eq!(summary.downloaded, 1, "{summary:?}");
    assert!(summary.notes.iter().any(|n| n.contains("Skipped symlink")));
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert!(
        !dst.join("d/ok.txt")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(dst.join("d/ok.txt")).unwrap(), b"ok");
    assert!(!dst.join("d/rlink").exists());

    let _ = client.disconnect().await;
    server_task.abort();
}

fn leftovers(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|n| n.contains("vaultcrt-part") || n.contains("ternaryshell-old"))
        .collect()
}

async fn overwrite_all(
    sftp: &Arc<russh_sftp::client::SftpSession>,
    roots: Vec<TransferRoot>,
) -> vaultcrt_net::sftp::transfer::TransferSummary {
    let control = TransferControl::new();
    let task = {
        let (sftp, control) = (sftp.clone(), control.clone());
        tokio::spawn(async move { run_transfers(&sftp, roots, &control).await })
    };
    loop {
        if task.is_finished() {
            break;
        }
        if control.pending_prompt().is_some() {
            control.answer(OverwriteDecision::Overwrite, true);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.await.unwrap()
}

#[tokio::test]
async fn remote_overwrite_that_cannot_move_original_aside_leaves_it_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let src = tmp.path().join("noaside.txt");
    std::fs::write(&src, b"new contents").unwrap();
    std::fs::write(sftp_root.join("noaside.txt"), b"original").unwrap();
    let summary = overwrite_all(
        &sftp,
        vec![TransferRoot::Upload {
            local: src,
            remote_dir: "/".into(),
        }],
    )
    .await;
    assert_eq!(summary.uploaded, 0, "{summary:?}");
    assert_eq!(summary.skipped, 1, "{summary:?}");
    assert!(
        summary.notes.iter().any(|n| n.contains("left unchanged")),
        "{summary:?}"
    );
    assert_eq!(
        std::fs::read(sftp_root.join("noaside.txt")).unwrap(),
        b"original"
    );
    assert!(
        leftovers(&sftp_root).is_empty(),
        "{:?}",
        leftovers(&sftp_root)
    );

    let _ = client.disconnect().await;
    server_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn remote_symlink_overwrite_replaces_the_link_and_keeps_its_target() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let target = sftp_root.join("target.txt");
    std::fs::write(&target, b"target").unwrap();
    std::os::unix::fs::symlink(&target, sftp_root.join("link.txt")).unwrap();
    let src = tmp.path().join("link.txt");
    std::fs::write(&src, b"replacement").unwrap();
    let summary = overwrite_all(
        &sftp,
        vec![TransferRoot::Upload {
            local: src,
            remote_dir: "/".into(),
        }],
    )
    .await;
    assert_eq!(summary.uploaded, 1, "{summary:?}");
    assert_eq!(std::fs::read(&target).unwrap(), b"target");
    assert!(
        !sftp_root
            .join("link.txt")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read(sftp_root.join("link.txt")).unwrap(),
        b"replacement"
    );
    assert!(
        leftovers(&sftp_root).is_empty(),
        "{:?}",
        leftovers(&sftp_root)
    );

    let _ = client.disconnect().await;
    server_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn directly_selected_symlinks_to_files_are_transferred_under_their_own_name() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    // Upload a directly selected symlink to a file.
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("folder")).unwrap();
    std::fs::write(src.join("real.txt"), b"real contents").unwrap();
    std::os::unix::fs::symlink(src.join("real.txt"), src.join("alias.txt")).unwrap();
    std::os::unix::fs::symlink(src.join("folder"), src.join("aliasdir")).unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Upload {
            local: src.join("alias.txt"),
            remote_dir: "/".into(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.uploaded, 1, "{summary:?}");
    assert_eq!(
        std::fs::read(sftp_root.join("alias.txt")).unwrap(),
        b"real contents"
    );
    assert!(
        !sftp_root
            .join("alias.txt")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // A directly selected symlink to a folder is skipped with a note.
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Upload {
            local: src.join("aliasdir"),
            remote_dir: "/".into(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.uploaded, 0, "{summary:?}");
    assert!(
        summary
            .notes
            .iter()
            .any(|n| n.contains("points to a folder")),
        "{summary:?}"
    );
    assert!(!sftp_root.join("aliasdir").exists());

    // Download a directly selected remote symlink to a file.
    std::fs::write(sftp_root.join("server.txt"), b"server contents").unwrap();
    std::os::unix::fs::symlink("server.txt", sftp_root.join("slink.txt")).unwrap();
    std::os::unix::fs::symlink(".", sftp_root.join("dlink")).unwrap();
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Download {
            remote: "/slink.txt".into(),
            local_dir: dst.clone(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.downloaded, 1, "{summary:?}");
    assert_eq!(
        std::fs::read(dst.join("slink.txt")).unwrap(),
        b"server contents"
    );

    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Download {
            remote: "/dlink".into(),
            local_dir: dst.clone(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.downloaded, 0, "{summary:?}");
    assert!(
        summary
            .notes
            .iter()
            .any(|n| n.contains("points to a folder")),
        "{summary:?}"
    );
    assert!(!dst.join("dlink").exists());

    let _ = client.disconnect().await;
    server_task.abort();
}

#[tokio::test]
async fn long_file_names_transfer_without_exceeding_name_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let sftp_root = tmp.path().join("remote_root");
    std::fs::create_dir_all(&sftp_root).unwrap();
    let (addr, server_task) = start_test_ssh_server(sftp_root.clone()).await;
    let (client, sftp) = connect_sftp(addr, tmp.path().join("known_hosts")).await;

    let name = format!("{}.txt", "n".repeat(236));
    assert_eq!(name.len(), 240);
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join(&name), b"long upload").unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Upload {
            local: src.join(&name),
            remote_dir: "/".into(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.uploaded, 1, "{summary:?}");
    assert_eq!(
        std::fs::read(sftp_root.join(&name)).unwrap(),
        b"long upload"
    );

    // Overwrite it so the remote backup name is exercised too.
    std::fs::write(src.join(&name), b"long upload 2").unwrap();
    let summary = overwrite_all(
        &sftp,
        vec![TransferRoot::Upload {
            local: src.join(&name),
            remote_dir: "/".into(),
        }],
    )
    .await;
    assert_eq!(summary.uploaded, 1, "{summary:?}");
    assert_eq!(
        std::fs::read(sftp_root.join(&name)).unwrap(),
        b"long upload 2"
    );
    assert!(
        leftovers(&sftp_root).is_empty(),
        "{:?}",
        leftovers(&sftp_root)
    );

    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&dst).unwrap();
    let control = TransferControl::new();
    let summary = run_transfers(
        &sftp,
        vec![TransferRoot::Download {
            remote: format!("/{name}"),
            local_dir: dst.clone(),
        }],
        &control,
    )
    .await;
    assert_eq!(summary.downloaded, 1, "{summary:?}");
    assert_eq!(std::fs::read(dst.join(&name)).unwrap(), b"long upload 2");
    assert!(leftovers(&dst).is_empty(), "{:?}", leftovers(&dst));

    let _ = client.disconnect().await;
    server_task.abort();
}

#[tokio::test]
async fn environment_is_sent_before_the_shell_and_custom_algorithms_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, _server_task) = start_test_ssh_server(tmp.path().to_path_buf()).await;
    let mut params = base_params(addr, tmp.path().join("known_hosts"), None);
    params.ssh_algorithms.ciphers = "aes256-ctr".into();
    params.ssh_algorithms.kex = "curve25519-sha256".into();
    let client = SshClient::connect(&params).await.expect("SSH connect");
    let received = Arc::new(Mutex::new(Vec::<u8>::new()));
    let recv_clone = received.clone();
    let env = vaultcrt_core::shorthand::parse_environment("LANG=C.UTF-8").unwrap();
    let _shell = client
        .open_shell_with_env(
            "xterm",
            80,
            24,
            Arc::new(move |bytes| recv_clone.lock().extend_from_slice(bytes)),
            &env,
        )
        .await
        .expect("open shell");
    let mut got = String::new();
    for _ in 0..80 {
        got = String::from_utf8_lossy(&received.lock()).to_string();
        if got.contains("WELCOME-VAULTCRT") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let at = got.find("ENV:LANG=C.UTF-8").expect("env request");
    assert!(at < got.find("WELCOME-VAULTCRT").unwrap());
    let _ = client.disconnect().await;

    params.ssh_algorithms.ciphers = "aes128-cbc".into();
    assert!(SshClient::connect(&params).await.is_err());
}

#[tokio::test]
async fn pubkey_accepted_algorithms_filters_publickey_auth() {
    let dir = tempfile::tempdir().unwrap();
    let mut seed = [7u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let client_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let key_path = dir.path().join("id_ed25519");
    std::fs::write(
        &key_path,
        client_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap(),
    )
    .unwrap();

    // Reuse start_kbd_server with a minimal key-only server: start_kbd_server accepts any
    // public key in KeyPartialThenOtp (returning partial_success) — instead start a tiny
    // dedicated Ed25519 publickey server so we verify full authentication success and skip.
    struct PubkeyOnlyHandler;
    impl server::Handler for PubkeyOnlyHandler {
        type Error = anyhow::Error;
        async fn auth_publickey(
            &mut self,
            user: &str,
            _key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            if user == TEST_USER {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }
    }
    struct PubkeyOnlyServer;
    impl server::Server for PubkeyOnlyServer {
        type Handler = PubkeyOnlyHandler;
        fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
            PubkeyOnlyHandler
        }
    }
    let mut hseed = [8u8; 32];
    getrandom::fill(&mut hseed).unwrap();
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&hseed));
    let mut cfg = server::Config::default();
    cfg.keys.push(host_key);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = Arc::new(cfg);
    let srv = tokio::spawn(async move {
        let mut s = PubkeyOnlyServer;
        let _ = s.run_on_socket(cfg, &listener).await;
    });

    let kh = dir.path().join("known_hosts");
    let mut params = base_params(addr, kh, None);
    params.auth = SshAuth::KeyFile {
        path: key_path,
        passphrase: None,
        certificate: None,
    };

    // Allowing ssh-ed25519 succeeds.
    params.ssh_algorithms.pubkey = "ssh-ed25519".into();
    let c = SshClient::connect(&params)
        .await
        .expect("ssh-ed25519 allowed should authenticate");
    let _ = c.disconnect().await;

    // Restricting to rsa-sha2-256 skips the Ed25519 key and fails publickey auth.
    params.ssh_algorithms.pubkey = "rsa-sha2-256".into();
    assert!(
        SshClient::connect(&params).await.is_err(),
        "Ed25519 key should be skipped when PubkeyAcceptedAlgorithms only allows rsa-sha2-256"
    );

    // Empty list keeps default behavior and succeeds.
    params.ssh_algorithms.pubkey.clear();
    let c = SshClient::connect(&params)
        .await
        .expect("empty pubkey list should keep default behavior");
    let _ = c.disconnect().await;

    srv.abort();
}
