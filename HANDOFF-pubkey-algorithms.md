# Handoff: PubkeyAcceptedAlgorithms (alpha.16)

## Goal
Full `ssh_algorithms.pubkey` support: model, connect path (russh publickey/cert/agent), UI, importers, exporter, tests, docs. Do not tag.

## Done
- Surveyed code. Clone: /workspace/vaultcrt-pubkey, branch wip/pubkey-algorithms.

## russh 0.66.2 findings
- `authenticate_publickey(user, PrivateKeyWithHashAlg)`: the RSA hash is fixed per attempt (None = ssh-rsa SHA-1). Probe then sign.
- `authenticate_openssh_cert`: cert type and signature use key.hash_alg().
- `authenticate_publickey_with(user, pubkey, hash_alg, agent)`: agent sign flags 2/4/0 for sha256/sha512/sha1.
- `best_supported_rsa_hash()` reads server-sig-algs.
- Agent-held certificates are not used by VaultCRT today (filtered out).
- Server advertises server-sig-algs = its preferred host key list.

## Design decisions
- AlgKind::Pubkey added; modern list follows OpenSSH default PubkeyAcceptedAlgorithms order (cert variants first, then plain), plus mldsa composites; legacy: ssh-rsa-cert-v01, ssh-dss-cert-v01, ssh-rsa, ssh-dss.
- Empty pubkey list keeps today's behavior (server-best RSA hash, no SHA-1 unless legacy).
- Non-empty list: candidates for the key filtered/ordered by the list; RSA tries each allowed hash in list order; cert uses cert-variant names; none usable -> skip with log, fall through.
- SecureCRT: no per-session public-key signature algorithm list found.

## Progress
- Model: SshAlgorithms.pubkey + AlgKind::Pubkey (modern = OpenSSH default order incl. cert variants, sk, mldsa; legacy = ssh-rsa/ssh-dss and their cert variants).
- ssh_config importer: PubkeyAcceptedAlgorithms and alias PubkeyAcceptedKeyTypes (alias normalized so first occurrence of either wins).
- Exporter writes PubkeyAcceptedAlgorithms.
- Pasted ssh command -o PubkeyAcceptedAlgorithms= / PubkeyAcceptedKeyTypes= (same rules as other -o lists: legacy rejected there).
- Connect path: pubkey_plan filters/orders signature algorithms; RSA tries each allowed hash; certs use cert-variant names; agent keys too; skip logs warning and probes methods so Auto/kbd-interactive fallback continues. Empty list = previous behavior. custom_algorithms validates the pubkey list.
- Clippy clean on workspace.

## Next steps
- Implement model, connect path, importers, exporter, tests, docs. Push WIP often.
