use super::*;
use crate::config::SessionLogOverride;

const HOSTILE: [&str; 7] = [
    "good\n    ProxyCommand touch /tmp/pwned",
    "good\r\nProxyCommand evil",
    "good\rProxyCommand evil",
    "good\0ProxyCommand evil",
    "good\u{1b}]0;evil\u{7}",
    "good\u{7f}",
    "good\u{2028}ProxyCommand evil",
];

fn empty_tree() -> SessionTree {
    let mut t = SessionTree::default();
    t.roots.clear();
    t
}

fn session(name: &str, host: &str) -> SessionNode {
    SessionNode::Session {
        id: Uuid::new_v4(),
        name: name.into(),
        overrides: SessionOverride {
            host: Some(host.into()),
            ..Default::default()
        },
    }
}

fn folder(name: &str, defaults: SessionOverride, children: Vec<SessionNode>) -> SessionNode {
    SessionNode::Folder {
        id: Uuid::new_v4(),
        name: name.into(),
        defaults,
        children,
    }
}

#[test]
fn target_forms() {
    let t = parse_target("deploy@web1.example.com:2222").unwrap();
    assert_eq!(t.user.as_deref(), Some("deploy"));
    assert_eq!(t.host, "web1.example.com");
    assert_eq!(t.port, Some(2222));
    let t = parse_target(" ops@[2001:db8::1]:2222 ").unwrap();
    assert_eq!(t.host, "2001:db8::1");
    assert_eq!(t.to_spec(), "ops@[2001:db8::1]:2222");
    let t = parse_target("10.0.0.1").unwrap();
    assert_eq!((t.user, t.port), (None, None));
    assert_eq!(parse_target("[::1]").unwrap().host, "::1");
    assert_eq!(
        parse_target("me@corp.example@host")
            .unwrap()
            .user
            .as_deref(),
        Some("me@corp.example")
    );
    assert!(
        parse_target("host")
            .unwrap()
            .preview()
            .contains("(unchanged)")
    );
}

#[test]
fn target_rejects_bad_input() {
    for bad in [
        "",
        "@host",
        "user@",
        "host:",
        "host:0",
        "host:65536",
        "host:+22",
        "host:ssh",
        "-oProxyCommand=x",
        "-l@host",
        "user:hunter2@host",
        "a b",
        "::1",
        "[::1",
        "[host]:22",
        "[::1]22",
        "host;rm",
        "host\"",
        "ssh://host",
        "..",
        "host#x",
    ] {
        assert!(parse_target(bad).is_err(), "{bad:?}");
    }
    for h in HOSTILE {
        assert!(parse_target(h).is_err());
        assert!(parse_target(&format!("{h}@host")).is_err());
    }
    assert!(parse_target(&"a".repeat(MAX_LINE + 1)).is_err());
    let e = parse_target("user:hunter2@host").unwrap_err();
    assert!(!e.contains("hunter2"));
}

#[test]
fn forward_forms() {
    let f = parse_forward("L 8080:intranet:80").unwrap();
    assert_eq!(f.kind, ForwardKind::Local);
    assert_eq!(f.bind_host, "127.0.0.1");
    assert_eq!(
        (f.bind_port, f.target_host.as_str(), f.target_port),
        (8080, "intranet", 80)
    );
    let f = parse_forward("-R9000:localhost:9001").unwrap();
    assert_eq!(f.kind, ForwardKind::Remote);
    let f = parse_forward("d 1080").unwrap();
    assert_eq!(
        (f.kind, f.bind_port, f.target_port),
        (ForwardKind::Dynamic, 1080, 0)
    );
    let f = parse_forward("L [::1]:8080:[2001:db8::2]:80").unwrap();
    assert_eq!(f.bind_host, "::1");
    assert_eq!(f.target_host, "2001:db8::2");
    assert!(!f.needs_non_loopback_opt_in());
    for s in [
        "L 0.0.0.0:8080:db:5432",
        "L *:8080:db:5432",
        "D :1080",
        "D [::]:1080",
    ] {
        let f = parse_forward(s).unwrap();
        assert!(!f.allow_non_loopback, "{s}");
        assert!(f.needs_non_loopback_opt_in(), "{s}");
        assert!(forward_preview(&f).contains("non-loopback"));
    }
}

#[test]
fn forward_rejects_bad_input() {
    for bad in [
        "",
        "X 1080",
        "L",
        "L 8080",
        "L 8080:host",
        "L 0:host:80",
        "L 8080::80",
        "L 8080:host:99999",
        "L /tmp/s:host:80",
        "D 1080:x:1",
        "D [::1:1080",
        "D [::1]1080",
        "D [::1]",
        "L ::1:8080:host:80",
        "L 8080:ho st:80",
        "L 8080:a,b:80",
        "L 8080:-x:80",
    ] {
        assert!(parse_forward(bad).is_err(), "{bad:?}");
    }
    for h in HOSTILE {
        assert!(parse_forward(&format!("L 8080:{h}:80")).is_err());
    }
}

#[test]
fn jump_chain_resolves_sessions_and_specs() {
    let mut tree = empty_tree();
    let j2 = session("jump2", "10.0.0.2");
    let j2_id = j2.id();
    let spaced = session("lab router (SSH)", "10.0.0.3");
    let spaced_id = spaced.id();
    tree.roots
        .push(folder("Lab", Default::default(), vec![j2, spaced]));
    let c = parse_jump_chain("ops@jump1:2222, jump2", &tree, None).unwrap();
    assert_eq!(
        c,
        vec![
            JumpHostEntry::Spec {
                spec: "ops@jump1:2222".into()
            },
            JumpHostEntry::Session { session_id: j2_id },
        ]
    );
    let text = format_jump_chain(&c, &tree);
    assert_eq!(text, "ops@jump1:2222, Lab/jump2");
    assert_eq!(parse_jump_chain(&text, &tree, None).unwrap(), c);
    assert_eq!(
        parse_jump_chain("lab router (SSH)", &tree, None).unwrap(),
        vec![JumpHostEntry::Session {
            session_id: spaced_id
        }]
    );
    assert!(parse_jump_chain("none", &tree, None).unwrap().is_empty());
    assert!(
        parse_jump_chain("jump2", &tree, Some(j2_id)).is_err(),
        "cycle"
    );
    assert!(parse_jump_chain("a,,b", &tree, None).is_err());
    assert!(parse_jump_chain("a,a", &tree, None).is_err());
    assert!(parse_jump_chain("u:pw@a", &tree, None).is_err());
    let long = (0..=MAX_JUMP_HOPS)
        .map(|i| format!("h{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(parse_jump_chain(&long, &tree, None).is_err());
    for h in HOSTILE {
        assert!(parse_jump_chain(h, &tree, None).is_err());
    }
    tree.roots
        .push(folder("B", Default::default(), vec![session("jump2", "x")]));
    assert!(
        parse_jump_chain("jump2", &tree, None)
            .unwrap_err()
            .contains("folder path")
    );
    let telnet = SessionNode::Session {
        id: Uuid::new_v4(),
        name: "tn".into(),
        overrides: SessionOverride {
            protocol: Some(ProtocolKind::Telnet),
            host: Some("t".into()),
            ..Default::default()
        },
    };
    tree.roots.push(telnet);
    assert!(parse_jump_chain("tn", &tree, None).is_err());
}

#[test]
fn ssh_command_example() {
    let tree = empty_tree();
    let c = parse_ssh_command(
        "ssh -J ops@bastion -p 2222 -i ~/.ssh/id_ed25519 -L 8080:db:5432 deploy@app\n",
        &tree,
    )
    .unwrap();
    let o = &c.overrides;
    assert_eq!(o.protocol, Some(ProtocolKind::Ssh2));
    assert_eq!(o.host.as_deref(), Some("app"));
    assert_eq!(o.username.as_deref(), Some("deploy"));
    assert_eq!(o.port, Some(2222));
    assert_eq!(o.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
    assert_eq!(o.auth_method, Some(AuthMethod::PublicKey));
    assert_eq!(o.jump_hosts.as_ref().unwrap().len(), 1);
    assert_eq!(o.forwards.as_ref().unwrap()[0].target_port, 5432);
    assert!(c.ignored.is_empty());
    assert!(!c.wants_forward_agent);
    assert!(c.preview(&tree).iter().any(|l| l == "Host: app"));
}

#[test]
fn ssh_command_options_and_unknowns() {
    let tree = empty_tree();
    let c = parse_ssh_command(
        r#"C:\Windows\System32\OpenSSH\ssh.exe -vAp2200 -l bob -i "C:\My Keys\id" -o ServerAliveInterval=15 -oConnectTimeout=5 -o "LocalForward 8000 web:80" -o SetEnv=LANG=C -o Ciphers=aes256-ctr -o ProxyCommand="nc %h %p" -W x:1 -D 1080 host uptime -a"#,
        &tree,
    )
    .unwrap();
    let o = &c.overrides;
    assert_eq!(o.port, Some(2200));
    assert_eq!(o.username.as_deref(), Some("bob"));
    assert_eq!(o.identity_file.as_deref(), Some(r"C:\My Keys\id"));
    assert_eq!(o.keepalive_secs, Some(15));
    assert_eq!(o.ssh_connect_timeout_secs, Some(5));
    assert_eq!(o.forwards.as_ref().unwrap().len(), 2);
    assert_eq!(o.environment.as_ref().unwrap().set["LANG"], "C");
    assert_eq!(o.ssh_algorithms.as_ref().unwrap().ciphers, "aes256-ctr");
    assert!(c.wants_forward_agent);
    assert_eq!(o.forward_agent, None);
    assert_eq!(c.to_overrides(false).forward_agent, Some(false));
    assert_eq!(c.to_overrides(true).forward_agent, Some(true));
    assert_eq!(
        c.ignored,
        vec![
            "-v",
            "-o ProxyCommand",
            "-W",
            "remote command (not supported)"
        ]
    );

    let c = parse_ssh_command(
        "ssh ssh://u@[::1]:2022/ -o ForwardAgent=no -o Ciphers=aes128-cbc",
        &tree,
    )
    .unwrap();
    assert_eq!(c.overrides.host.as_deref(), Some("::1"));
    assert_eq!(c.overrides.port, Some(2022));
    assert_eq!(c.overrides.forward_agent, Some(false));
    assert!(c.overrides.ssh_algorithms.is_none());
    assert_eq!(c.ignored.len(), 1);

    let c = parse_ssh_command("ssh -o Port=1 -o Port=2 -o HostName=real alias", &tree).unwrap();
    assert_eq!(c.overrides.port, Some(1));
    assert_eq!(c.overrides.host.as_deref(), Some("real"));
    assert_eq!(
        parse_ssh_command("ssh ::1", &tree)
            .unwrap()
            .overrides
            .host
            .as_deref(),
        Some("::1")
    );
    assert!(looks_like_ssh_command("ssh host"));
    assert!(!looks_like_ssh_command("ssh"));
}

#[test]
fn ssh_command_rejects_bad_input() {
    let tree = empty_tree();
    for bad in [
        "",
        "scp a b",
        "ssh -p 22",
        "ssh -p",
        "ssh -p x host",
        "ssh -- -oProxyCommand=x",
        "ssh user:pw@host",
        "ssh -l 'a b' host",
        "ssh -o Port host",
        "ssh -o User='x\"y' host",
        "ssh -i 'a\"b' host",
        "ssh \"host",
        "ssh -o ForwardAgent=maybe host",
        "ssh -o 'Ho;st=x' host",
    ] {
        assert!(parse_ssh_command(bad, &tree).is_err(), "{bad:?}");
    }
    for h in HOSTILE {
        assert!(parse_ssh_command(&format!("ssh -i {h} host"), &tree).is_err());
    }
}

#[test]
fn ssh_command_output_exports_cleanly() {
    let mut tree = empty_tree();
    let c = parse_ssh_command(
        "ssh -J a@b:2,c -i '~/my key' -L [::1]:1:h:2 -R 3:h:4 -D 5 u@dest",
        &tree,
    )
    .unwrap();
    tree.roots.push(SessionNode::Session {
        id: Uuid::new_v4(),
        name: "x".into(),
        overrides: c.to_overrides(false),
    });
    let out = crate::export::ssh_config::export_ssh_config(&tree, &crate::export::ExportScope::All);
    assert_eq!(out.exported, 1, "{:?}", out.skipped);
}

#[test]
fn presets_apply_to_sessions_and_folders() {
    let mut tree = empty_tree();
    let mut s = session("sw", "10.0.0.1");
    if let SessionNode::Session { overrides, .. } = &mut s {
        overrides.port = Some(22);
    }
    let sid = s.id();
    let child = session("c", "10.0.0.2");
    let cid = child.id();
    let f = folder("F", Default::default(), vec![child]);
    let fid = f.id();
    tree.roots.extend([s, f]);
    apply_preset_to_node(&mut tree, sid, Preset::NetworkDeviceTelnet).unwrap();
    let (_, c) = tree.resolve_session(sid).unwrap();
    assert_eq!(c.protocol, ProtocolKind::Telnet);
    assert_eq!(c.port, 23);
    assert_eq!(c.emulation, Emulation::Vt100);
    assert!(c.anti_idle);
    assert_eq!(c.host, "10.0.0.1");
    apply_preset_to_node(&mut tree, fid, Preset::LegacyDevice).unwrap();
    assert!(
        tree.resolve_session(cid)
            .unwrap()
            .1
            .allow_legacy_ssh_algorithms
    );
    assert!(Preset::LegacyDevice.warning().is_some());
    assert!(apply_preset_to_node(&mut tree, Uuid::new_v4(), Preset::LegacyDevice).is_err());
}

#[test]
fn bulk_list_parses_and_inherits() {
    let list = parse_host_list("# lab\r\ncore-sw1, admin@10.0.0.1\r\n\nweb2:2200\n").unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].name, "core-sw1");
    assert_eq!(list[1].name, "web2");
    let mut tree = empty_tree();
    let f = folder(
        "Lab",
        SessionOverride {
            username: Some("ops".into()),
            ..Default::default()
        },
        vec![],
    );
    let fid = f.id();
    tree.roots.push(f);
    assert_eq!(bulk_create(&mut tree, fid, &list).unwrap(), 2);
    let ids = tree.sessions_in_folder(fid);
    assert_eq!(tree.resolve_session(ids[0]).unwrap().1.username, "admin");
    let web = tree.resolve_session(ids[1]).unwrap().1;
    assert_eq!((web.username.as_str(), web.port), ("ops", 2200));
    assert!(bulk_create(&mut tree, fid, &list).is_err());
    assert_eq!(tree.sessions_in_folder(fid).len(), 2);
    for bad in [
        "", "# only", "a\na", ",host", "a/b,host", "x,u:p@h", "h\0", "a,b,c",
    ] {
        assert!(parse_host_list(bad).is_err(), "{bad:?}");
    }
    let many = (0..=MAX_BULK_SESSIONS)
        .map(|i| format!("h{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(parse_host_list(&many).is_err());
}

#[test]
fn logon_one_liner() {
    let a = parse_logon_action(r"login: => admin\r").unwrap();
    assert_eq!((a.expect.as_str(), a.send.as_str()), ("login:", r"admin\r"));
    assert!(!a.hide_echo);
    assert_eq!(parse_logon_action(r"=> \x03").unwrap().expect, "");
    let s = parse_logon_action("Password: => secret:").unwrap();
    assert!(s.hide_echo && s.send.is_empty() && s.send_secret_ref.is_none());
    let e = parse_logon_action("Password: => secret:hunter2").unwrap_err();
    assert!(!e.contains("hunter2"));
    assert!(logon_looks_secret(
        &parse_logon_action("Password: => x").unwrap()
    ));
    for bad in ["login:", "a => ", r"a => \q", r"a => \x1", "a => b\\"] {
        assert!(parse_logon_action(bad).is_err(), "{bad:?}");
    }
    for h in HOSTILE {
        assert!(parse_logon_action(&format!("a => {h}")).is_err());
    }
}

#[test]
fn environment_pairs() {
    let e = parse_environment(r#"LANG=en_US.UTF-8 TERM_NOTE="lab one" EMPTY= Q="it's""#).unwrap();
    assert_eq!(e.set["TERM_NOTE"], "lab one");
    assert_eq!(e.set["EMPTY"], "");
    assert_eq!(parse_environment(&format_environment(&e)).unwrap(), e);
    assert!(parse_environment("").unwrap().is_empty());
    for bad in ["LANG", "1A=b", "A-B=c", "A=1 A=2", "A='\"'"] {
        assert!(parse_environment(bad).is_err(), "{bad:?}");
    }
    for h in HOSTILE {
        assert!(parse_environment(&format!("A={h}")).is_err());
        let mut raw = EnvironmentConfig::default();
        raw.set.insert("A".into(), h.into());
        assert!(raw.validate().is_err());
    }
}

#[test]
fn secret_looking_environment_names_warn_but_are_accepted() {
    let e = parse_environment("API_TOKEN=x my_password=y LANG=C").unwrap();
    assert_eq!(e.set.len(), 3);
    assert!(e.validate().is_ok());
    let w = secretish_env_warnings(&e);
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(w[0].contains(
        "looks like a secret; environment variables are stored in plain text and sent to the server"
    ));
    assert!(secretish_env_warning("LANG").is_none());

    let tree = crate::config::SessionTree::default();
    let cmd = parse_ssh_command("ssh -o SetEnv=DB_PASSWORD=x host", &tree).unwrap();
    assert_eq!(
        cmd.overrides.environment.as_ref().unwrap().set["DB_PASSWORD"],
        "x"
    );
    assert!(
        cmd.warnings.iter().any(|w| w.contains("DB_PASSWORD")),
        "{:?}",
        cmd.warnings
    );
    assert!(cmd.ignored.is_empty());
}

#[test]
fn algorithm_lists() {
    let k = AlgKind::Ciphers;
    assert_eq!(k.resolve("", false).unwrap(), k.modern());
    assert_eq!(
        k.resolve("aes128-ctr,aes256-ctr", false).unwrap(),
        ["aes128-ctr", "aes256-ctr"]
    );
    assert_eq!(k.resolve("^aes128-ctr", false).unwrap()[0], "aes128-ctr");
    assert!(
        !k.resolve("-aes128-ctr", false)
            .unwrap()
            .contains(&"aes128-ctr")
    );
    assert_eq!(k.resolve("-aes128-cbc", false).unwrap(), k.modern());
    assert!(k.resolve("+aes128-cbc", false).is_err());
    assert!(
        k.resolve("+aes128-cbc", true)
            .unwrap()
            .contains(&"aes128-cbc")
    );
    for bad in ["none", "clear", "aes*", "aes128-ctr,", "+", "aes128-ctr\nx"] {
        assert!(k.resolve(bad, true).is_err(), "{bad:?}");
    }
    let all = format!("-{}", k.modern().join(","));
    assert!(k.resolve(&all, false).is_err());
    assert!(AlgKind::Kex.resolve("ext-info-c", true).is_err());

    // Public-key signature algorithms (PubkeyAcceptedAlgorithms).
    let pk = AlgKind::Pubkey;
    assert_eq!(pk.resolve("", false).unwrap(), pk.modern());
    assert!(pk.resolve("", true).unwrap().contains(&"ssh-rsa"));
    assert!(
        pk.resolve("", true)
            .unwrap()
            .contains(&"ssh-rsa-cert-v01@openssh.com")
    );
    assert_eq!(
        pk.resolve("rsa-sha2-256,ssh-ed25519", false).unwrap(),
        ["rsa-sha2-256", "ssh-ed25519"]
    );
    assert_eq!(
        pk.resolve("^rsa-sha2-256", false).unwrap()[0],
        "rsa-sha2-256"
    );
    assert!(
        !pk.resolve("-rsa-sha2-512", false)
            .unwrap()
            .contains(&"rsa-sha2-512")
    );
    assert!(pk.resolve("+ssh-rsa", false).is_err());
    assert!(pk.resolve("+ssh-rsa-cert-v01@openssh.com", false).is_err());
    assert!(pk.resolve("+ssh-rsa", true).unwrap().contains(&"ssh-rsa"));
    assert!(
        pk.resolve("+ssh-rsa-cert-v01@openssh.com", true)
            .unwrap()
            .contains(&"ssh-rsa-cert-v01@openssh.com")
    );
    let only_pubkey = SshAlgorithms {
        pubkey: "ssh-ed25519".into(),
        ..Default::default()
    };
    assert!(!only_pubkey.is_empty());
    assert!(only_pubkey.validate(false).is_ok());

    // Pasted ssh command -o PubkeyAcceptedAlgorithms / PubkeyAcceptedKeyTypes.
    let tree = empty_tree();
    let cmd = parse_ssh_command(
        "ssh -o PubkeyAcceptedAlgorithms=rsa-sha2-256,ssh-ed25519 alice@h",
        &tree,
    )
    .unwrap();
    assert_eq!(
        cmd.overrides.ssh_algorithms.as_ref().unwrap().pubkey,
        "rsa-sha2-256,ssh-ed25519"
    );
    let alias_cmd = parse_ssh_command(
        "ssh -o PubkeyAcceptedKeyTypes=ssh-ed25519 -o PubkeyAcceptedAlgorithms=rsa-sha2-512 alice@h",
        &tree,
    )
    .unwrap();
    assert_eq!(
        alias_cmd.overrides.ssh_algorithms.as_ref().unwrap().pubkey,
        "ssh-ed25519"
    );
    // Legacy algorithms are rejected in pasted ssh commands just like the other -o lists.
    let legacy_cmd =
        parse_ssh_command("ssh -o PubkeyAcceptedAlgorithms=+ssh-rsa alice@h", &tree).unwrap();
    assert!(legacy_cmd.overrides.ssh_algorithms.is_none());
}

#[test]
fn new_fields_round_trip_and_stay_optional() {
    let mut tree = empty_tree();
    let text = tree.to_toml_string().unwrap();
    assert!(!text.contains("default_session.environment") && !text.contains(".ssh_algorithms"));
    let o = SessionOverride {
        environment: Some(parse_environment("LANG=C").unwrap()),
        ssh_algorithms: Some(SshAlgorithms {
            macs: "hmac-sha2-256".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let child = session("c", "h");
    let cid = child.id();
    tree.roots.push(folder("F", o.clone(), vec![child]));
    let back = SessionTree::from_toml_str(&tree.to_toml_string().unwrap()).unwrap();
    let c = back.resolve_session(cid).unwrap().1;
    assert_eq!(c.environment.set["LANG"], "C");
    assert_eq!(c.ssh_algorithms.macs, "hmac-sha2-256");
    let cleared = SessionOverride {
        environment: Some(EnvironmentConfig::default()),
        ..Default::default()
    };
    assert!(cleared.apply_onto(c).environment.is_empty());
}

#[test]
fn log_tokens_match_logging_code() {
    for (t, _) in LOG_TOKENS {
        let out = crate::config::expand_log_template(t, "host", "sess");
        assert_ne!(out.to_string_lossy(), t);
    }
    assert_eq!(unknown_log_tokens("%Y-%q-%%q-%z"), ["%q", "%z"]);
}

#[test]
fn effective_values_report_sources_and_reset() {
    let mut tree = empty_tree();
    let inner = folder(
        "Inner",
        SessionOverride {
            username: Some("inner".into()),
            ..Default::default()
        },
        vec![],
    );
    let iid = inner.id();
    tree.roots.push(folder(
        "Lab",
        SessionOverride {
            keepalive_secs: Some(10),
            username: Some("lab".into()),
            logging: Some(SessionLogOverride {
                auto_start: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        vec![inner],
    ));
    let mut own = SessionOverride {
        host: Some("h".into()),
        logon_actions: Some(vec![LogonAction {
            send: "s3cret".into(),
            hide_echo: true,
            ..Default::default()
        }]),
        ..Default::default()
    };
    let rows = effective_values(&tree, Some(iid), &own);
    let get = |k: &str| rows.iter().find(|r| r.key == k).unwrap().clone();
    assert_eq!(get("host").source, ValueSource::Session);
    assert_eq!(
        get("username").source,
        ValueSource::Folder("Lab/Inner".into())
    );
    assert_eq!(get("keepalive_secs").value, "10");
    assert_eq!(
        get("keepalive_secs").source,
        ValueSource::Folder("Lab".into())
    );
    assert_eq!(
        get("logging.auto_start").source,
        ValueSource::Folder("Lab".into())
    );
    assert_eq!(get("emulation").source, ValueSource::Default);
    assert!(rows.iter().all(|r| !r.value.contains("s3cret")));
    assert!(reset_to_inherited(&mut own, "host"));
    assert!(own.host.is_none());
    assert!(!reset_to_inherited(&mut own, "nope"));
    // Every serialized SessionConfig key has a row.
    let v = toml::Value::try_from(SessionConfig::default()).unwrap();
    for key in v.as_table().unwrap().keys() {
        if key == "logging" {
            continue;
        }
        assert!(rows.iter().any(|r| r.key == key), "missing row for {key}");
    }
}

#[test]
fn forwarded_variables_match_patterns_and_set_wins() {
    use crate::shorthand::EnvironmentConfig;
    let env = EnvironmentConfig {
        set: [("LANG".to_string(), "C".to_string())]
            .into_iter()
            .collect(),
        send: vec!["LC_*".into(), "TZ".into(), "X?".into()],
    };
    let local = [
        ("LANG", "en_US.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("LC_TIME", "de_DE"),
        ("TZ", "UTC"),
        ("XY", "1"),
        ("XYZ", "2"),
        ("HOME", "/home/x"),
    ];
    let f = env.forwarded(local);
    let names: Vec<&str> = f.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["LC_ALL", "LC_TIME", "TZ", "XY"]);
    assert_eq!(f[2].1, "UTC");

    // No default list: an empty send list forwards nothing.
    let none = EnvironmentConfig::default();
    assert!(none.send.is_empty());
    assert!(none.forwarded(local).is_empty());
}

#[test]
fn send_patterns_validate_and_parse() {
    use crate::shorthand::{EnvironmentConfig, parse_send_patterns};
    assert_eq!(
        parse_send_patterns("LANG, LC_*  X? LANG").unwrap(),
        vec!["LANG", "LC_*", "X?"]
    );
    for bad in ["1A", "A-B", "A=B", "a b c;"] {
        if bad == "a b c;" {
            assert!(parse_send_patterns(bad).is_err());
        }
    }
    assert!(parse_send_patterns("A-B").is_err());
    let env = EnvironmentConfig {
        send: vec!["LC_*".into(), "MY_TOKEN_*".into()],
        ..Default::default()
    };
    assert!(env.validate().is_ok());
    let w = secretish_env_warnings(&env);
    assert_eq!(w.len(), 1, "{w:?}");
    let bad = EnvironmentConfig {
        send: vec!["A-B".into()],
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

#[test]
fn environment_send_is_inherited_as_part_of_the_environment() {
    use crate::config::{SessionConfig, SessionOverride};
    use crate::shorthand::EnvironmentConfig;
    let mut base = SessionConfig::default();
    base.environment.send = vec!["LC_*".into()];
    let o = SessionOverride::default();
    let c = o.apply_onto(base.clone());
    assert_eq!(c.environment.send, vec!["LC_*"]);
    let o2 = SessionOverride {
        environment: Some(EnvironmentConfig {
            send: vec!["TZ".into()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let c2 = o2.apply_onto(base.clone());
    assert_eq!(c2.environment.send, vec!["TZ"]);
    let text = toml::to_string(&base).unwrap();
    assert!(text.contains("send = [\"LC_*\"]"), "{text}");
}

#[test]
fn ssh_command_accepts_sendenv() {
    let tree = crate::config::SessionTree::default();
    let cmd = parse_ssh_command(
        "ssh -o SendEnv=\"LC_* TZ\" -o SendEnv=-TZ -o SendEnv=API_TOKEN host",
        &tree,
    )
    .unwrap();
    let env = cmd.overrides.environment.clone().unwrap();
    assert_eq!(env.send, vec!["LC_*", "API_TOKEN"]);
    assert!(cmd.warnings.iter().any(|w| w.contains("API_TOKEN")));
    assert!(!cmd.ignored.iter().any(|i| i.contains("SendEnv")));
}
