use crate::crypto::*;
use serde::{Deserialize, Serialize};

pub const PROTO_V: u8 = 1;
pub const DEFAULT_PORT: u16 = 47820;
pub const DISCOVERY_UDP_PORT: u16 = 47821;
pub const MDNS_SERVICE: &str = "_plcguard._tcp.local.";
pub const CTX_CERT: &str = "plcguard/cert/v1";
pub const CTX_TA: &str = "plcguard/ta-payload/v1";
pub const CTX_SRV: &str = "plcguard/server-proof/v1";
pub const CTX_PEER: &str = "plcguard/peer-proof/v1";
pub const CTX_SESSION: &str = "plcguard/session/v1";

pub fn valid_student_id(s: &str) -> bool {
    s.len() == 9 && s.starts_with("81") && s.bytes().all(|b| b.is_ascii_digit())
}

// ------------------------------------------------------------- certificates

/// Issued by the central TA (root key) to every other TA.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cert {
    pub ta_id: String,
    pub name: String,
    pub pubkey: PubKey,
    pub exam_id: String,
}

/// A statement from a TA: either signed by the root key directly (central
/// authority) or by a TA key together with a root-signed certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Authored {
    pub cert: Option<Signed>,
    pub body: Signed,
}

#[derive(Clone, Debug)]
pub struct Author {
    pub ta_id: String,
    pub name: String,
    pub is_root: bool,
}

impl Authored {
    pub fn by_root(root: &Identity, p: &TaPayload) -> Self {
        Authored { cert: None, body: Signed::new(root, CTX_TA, p) }
    }
    pub fn by_ta(id: &Identity, cert: &Signed, p: &TaPayload) -> Self {
        Authored { cert: Some(cert.clone()), body: Signed::new(id, CTX_TA, p) }
    }
    /// Verify the chain up to `root` and decode the payload.
    pub fn open(&self, root: &PubKey, exam_id: Option<&str>) -> Result<(Author, TaPayload)> {
        let author = if self.body.signer == *root {
            Author { ta_id: "central".into(), name: "central".into(), is_root: true }
        } else {
            let c = self.cert.as_ref().ok_or_else(|| CryptoError::Unauthorised("no cert".into()))?;
            if c.signer != *root {
                return Err(CryptoError::Unauthorised("cert not issued by root".into()));
            }
            let cert: Cert = c.open(CTX_CERT)?;
            if cert.pubkey != self.body.signer {
                return Err(CryptoError::Unauthorised("cert/key mismatch".into()));
            }
            if let Some(e) = exam_id {
                if cert.exam_id != e {
                    return Err(CryptoError::Unauthorised("wrong exam".into()));
                }
            }
            Author { ta_id: cert.ta_id, name: cert.name, is_root: false }
        };
        let p: TaPayload = self.body.open(CTX_TA)?;
        if p.root_only() && !author.is_root {
            return Err(CryptoError::Unauthorised("root-only payload".into()));
        }
        Ok((author, p))
    }
}

// --------------------------------------------------------------- TA payloads

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ExamSpec {
    pub exam_id: String,
    pub name: String,
    pub allowlist: Vec<String>,
    pub ignore_procs: Vec<String>,
    pub heartbeat_s: u32,
    pub silence_warn_s: u32,
    /// Outage shorter than this is only logged, never flagged as cheating.
    pub grace_s: u32,
    pub version: u64,
    /// Process names treated as browsers: ANY destination outside the allow-list is a violation.
    /// Entries are lowercase, without ".exe"; a trailing '*' means prefix match.
    #[serde(default = "default_browsers")]
    pub browser_procs: Vec<String>,
    /// For non-browser processes only: connecting to these sites is a violation.
    #[serde(default = "default_blocked")]
    pub blocked_domains: Vec<String>,
    /// A running process with one of these names (VPN / proxy / tunnel clients) is itself a violation.
    #[serde(default = "default_vpn")]
    pub vpn_procs: Vec<String>,
    /// Browser background services allowed in precise mode (exact domains, never opens other sites).
    #[serde(default = "default_infra")]
    pub infra_domains: Vec<String>,
    /// Running programs (AI assistants, coding agents, local LLM runners) that count as a violation.
    #[serde(default = "default_ai_procs")]
    pub ai_procs: Vec<String>,
    /// Virtual-machine / emulator software that counts as a violation when running.
    #[serde(default = "default_vm_procs")]
    pub vm_procs: Vec<String>,
    /// A stretch of absence (silence, app closed, firewall off) shorter than this is ignored when presence is computed.
    #[serde(default = "default_presence_tolerance")]
    pub presence_tolerance_s: u32,
    /// Wi-Fi network name (SSID, e.g. "UT-WiFi") of the central TA.
    /// When set, students must be connected to this Wi-Fi network to connect (allows 2.4/5 GHz & hall APs).
    #[serde(default)]
    pub required_ssid: Option<String>,
    /// Optional strict Wi-Fi Access Point BSSID lock.
    #[serde(default)]
    pub required_bssid: Option<String>,
}


pub fn default_vpn() -> Vec<String> {
    [
        "xray", "v2ray", "v2rayn", "v2rayng", "clash", "clash for windows", "clash-verge", "clash-meta", "mihomo", "sing-box", "nekoray",
        "nekobox", "hiddify", "hiddifynext", "openvpn", "openvpn-gui", "openvpnserv", "wireguard", "wg-quick", "psiphon3", "psiphon", "lantern",
        "tor", "obfs4proxy", "ultrasurf", "nordvpn", "nordvpn-service", "expressvpn", "expressvpnd", "protonvpn", "protonvpn.client", "surfshark",
        "windscribe", "warp-svc", "warp-cli", "cloudflare warp", "outline", "shadowsocks", "ss-local", "sslocal", "trojan", "hysteria", "tuic",
        "naiveproxy", "brook", "tailscaled", "tailscale", "zerotier-one", "windscribeservice", "hotspotshield", "tunnelbear", "cyberghost",
        "privateinternetaccess", "pia-client", "mullvad-vpn", "mullvad-daemon", "strongswan", "charon", "openconnect", "anyconnect", "vpnui",
        "forticlient", "globalprotect", "pangpa", "tun2socks", "gost", "frpc", "ngrok",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Background services of the browsers themselves (updates, safe-browsing, secure-DNS, OCSP …).
/// Only used in precise mode, by exact domain, so they never open up google.com search etc.
pub fn default_infra() -> Vec<String> {
    [
        // Chrome / Chromium
        "clients1.google.com", "clients2.google.com", "clients4.google.com", "update.googleapis.com", "safebrowsing.googleapis.com",
        "optimizationguide-pa.googleapis.com", "content-autofill.googleapis.com", "edgedl.me.gvt1.com", "gvt1.com", "gvt2.com",
        "accounts.google.com", "www.gstatic.com", "ssl.gstatic.com", "fonts.googleapis.com", "fonts.gstatic.com",
        "mtalk.google.com", "android.clients.google.com", "clients3.google.com", "clients5.google.com", "connectivitycheck.gstatic.com",
        "sb-ssl.google.com", "safebrowsing.google.com", "clientservices.googleapis.com", "tools.google.com", "dl.google.com",
        "redirector.gvt1.com", "fcm.googleapis.com", "fcmregistrations.googleapis.com", "play.googleapis.com", "android.googleapis.com",
        "time.google.com", "ogs.google.com", "id.google.com", "content-autofill.googleapis.com", "update.googleapis.com",
        // Firefox
        "mozilla.org", "mozilla.com", "mozilla.net", "firefox.com", "mozaws.net",
        // Edge
        "edge.microsoft.com", "config.edge.microsoft.com", "msedge.api.cdp.microsoft.com", "smartscreen.microsoft.com",
        // secure DNS (the real sites are still seen through SNI)
        "dns.google", "cloudflare-dns.com", "chrome.cloudflare-dns.com", "dns.quad9.net", "dns.adguard.com",
        // certificate revocation
        "ocsp.digicert.com", "ocsp.pki.goog", "o.lencr.org", "ocsp.sectigo.com", "ocsp.globalsign.com", "crl.microsoft.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}
pub fn default_browsers() -> Vec<String> {
    [
        "chrome", "chromium", "chromium-browser", "google-chrome", "google chrome*", "firefox", "firefox-bin", "librewolf", "waterfox",
        "msedge", "microsoft-edge", "microsoft edge*", "brave", "brave-browser", "brave browser*", "opera", "opera_gx", "vivaldi",
        "yandex", "browser", "arc", "tor", "safari", "com.apple.webkit.networking",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn default_blocked() -> Vec<String> {
    [
        // AI assistants
        "chatgpt.com", "chat.openai.com", "openai.com", "api.openai.com", "claude.ai", "anthropic.com", "gemini.google.com",
        "copilot.microsoft.com", "perplexity.ai", "deepseek.com", "chat.deepseek.com", "poe.com", "character.ai", "grok.com",
        "x.ai", "mistral.ai", "chat.mistral.ai", "huggingface.co", "phind.com", "blackbox.ai", "chat.qwen.ai", "kimi.com",
        // AI APIs / coding agents (Claude Code, Codex, Cursor, Windsurf, Antigravity, Copilot, z.ai, Gemini …)
        "api.anthropic.com", "statsig.anthropic.com", "console.anthropic.com", "z.ai", "api.z.ai", "bigmodel.cn", "open.bigmodel.cn",
        "cursor.sh", "cursor.com", "codeium.com", "windsurf.com", "githubcopilot.com", "copilot-proxy.githubusercontent.com",
        "generativelanguage.googleapis.com", "aistudio.google.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
        "oaiusercontent.com", "groq.com", "openrouter.ai", "together.ai", "together.xyz", "fireworks.ai", "api.x.ai", "moonshot.cn",
        "dashscope.aliyuncs.com", "qwen.ai", "cohere.com", "replicate.com", "ollama.com", "cerebras.ai", "sambanova.ai",
        // Iranian AI front-ends (extend this list)
        "gapgpt.app", "avalai.ir",
        // search engines
        "google.com", "www.google.com", "bing.com", "www.bing.com", "duckduckgo.com", "search.brave.com", "yahoo.com", "yandex.com",
        // Q&A / answer sites
        "stackoverflow.com", "chegg.com", "coursehero.com", "quizlet.com", "brainly.com", "geeksforgeeks.org", "w3schools.com",
        "reddit.com", "github.com", "translate.google.com", "wolframalpha.com", "wikipedia.org",
        // messengers
        "web.telegram.org", "telegram.org", "discord.com", "web.whatsapp.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RosterEntry {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pending,
    Running,
    Paused,
    Ended,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SharedFileMeta {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct UploadedFileMeta {
    pub id: String,
    pub student_id: String,
    pub name: String,
    pub size: u64,
    pub ts_ms: i64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum TaPayload {
    Spec(ExamSpec),
    Roster { version: u64, students: Vec<RosterEntry> },
    State {
        version: u64,
        phase: Phase,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        #[serde(default)]
        paused_ms: i64,
        #[serde(default)]
        pause_start_ms: Option<i64>,
        #[serde(default)]
        paused_intervals: Vec<(i64, i64)>,
    },
    /// File repository state (metadata only – never sends file bytes until a student downloads).
    Repo {
        version: u64,
        files_visible: bool,
        uploads_open: bool,
        max_upload_mb: u32,
        files: Vec<SharedFileMeta>,
    },
    /// Remote close of the red overlay. `student_id = None` clears everyone.
    ClearOverlay { cmd_id: String, student_id: Option<String>, ts_ms: i64 },
    /// A TA lets one student run in offline mode (or withdraws it).
    OfflineGrant { cmd_id: String, student_id: String, allow: bool, ts_ms: i64 },
    /// Direct TA signal to one student: OS notification, soft blue border, or mellow continuous sound.
    Signal {
        cmd_id: String,
        student_id: String,
        #[serde(default)]
        notify: Option<String>,
        #[serde(default)]
        image: Option<String>,
        #[serde(default)]
        blue_border: Option<bool>,
        #[serde(default)]
        sound: Option<bool>,
        ts_ms: i64,
    },
    /// Per-student answer to Hello.
    Verdict { student_id: String, session: String, accepted: bool, reason: String },
    /// Any TA: grants or revokes a narrow per-student, per-item exemption for THIS exam only.
    Exemption {
        cmd_id: String,
        student_id: String,
        category: String,
        item: String,
        allow: bool,
        ts_ms: i64,
    },
    /// Any TA: rejects/dismisses a student's false-positive report so the student sees it was rejected.
    FpDismiss {
        cmd_id: String,
        student_id: String,
        category: String,
        item: String,
        ts_ms: i64,
    },
}
impl TaPayload {
    pub fn root_only(&self) -> bool {
        matches!(self, TaPayload::Spec(_) | TaPayload::Roster { .. } | TaPayload::State { .. } | TaPayload::Repo { .. })
    }
}

// ----------------------------------------------------------- student → TA

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub student_id: String,
    pub session: String,
    pub seq: u64,
    pub ts_ms: i64,
    pub nonce: Nonce12,
    pub ct: HexBytes,
    /// Signature by the session key over `aad ‖ ct`.
    pub sig: Sig,
    /// Present on the first (Hello) envelope of a session only.
    pub session_pub: Option<PubKey>,
}
impl Envelope {
    pub fn aad(student_id: &str, session: &str, seq: u64, ts_ms: i64) -> Vec<u8> {
        format!("{student_id}|{session}|{seq}|{ts_ms}").into_bytes()
    }
    pub fn build(key: &[u8; 32], sess: &Identity, student_id: &str, session: &str, seq: u64, ts_ms: i64, msg: &StudentMsg, with_pub: bool) -> Envelope {
        let aad = Self::aad(student_id, session, seq, ts_ms);
        let plain = serde_json::to_vec(msg).expect("serialisable");
        let (nonce, ct) = seal(key, &aad, &plain);
        let mut signed = aad.clone();
        signed.extend_from_slice(&ct);
        Envelope {
            student_id: student_id.into(),
            session: session.into(),
            seq,
            ts_ms,
            nonce,
            sig: sess.sign(CTX_SESSION, &signed),
            ct: HexBytes(ct),
            session_pub: with_pub.then(|| sess.pubkey()),
        }
    }
    /// Decrypt with the student key; the caller checks the session signature.
    pub fn decrypt(&self, key: &[u8; 32]) -> Result<StudentMsg> {
        let aad = Self::aad(&self.student_id, &self.session, self.seq, self.ts_ms);
        let plain = open(key, &aad, &self.nonce, &self.ct.0)?;
        serde_json::from_slice(&plain).map_err(|e| CryptoError::Malformed(e.to_string()))
    }
    pub fn check_sig(&self, pk: &PubKey) -> Result<()> {
        let mut signed = Self::aad(&self.student_id, &self.session, self.seq, self.ts_ms);
        signed.extend_from_slice(&self.ct.0);
        verify(pk, CTX_SESSION, &signed, &self.sig)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum StudentMsg {
    Hello {
        ta_nonce: Nonce16,
        host: String,
        os: String,
        app_ver: String,
        privileged: bool,
        /// Current Wi-Fi network name (SSID) of the student machine, if connected to Wi-Fi.
        #[serde(default)]
        ssid: Option<String>,
        /// Current Wi-Fi Access Point BSSID of the student machine, if connected to Wi-Fi.
        #[serde(default)]
        bssid: Option<String>,
        /// Stable hardware fingerprint of the student machine (locked per exam).
        #[serde(default)]
        hwid: String,
    },
    Heartbeat { connections: u32 },
    Violation {
        ip: String,
        port: u16,
        process: String,
        pid: u32,
        detail: String,
        /// Site name when known (SNI / DNS); empty otherwise.
        #[serde(default)]
        domain: String,
    },
    OverlayShown { reason: String },
    AppClosing,
    /// End-of-exam summary produced locally.
    FinalLog { total_conns: u64, violations: u64, entries: Vec<ConnEntry> },
    /// The system firewall that confines this machine was switched on / off (or found removed).
    Firewall { active: bool, detail: String },
    /// The student asks to run the exam in offline mode (network off) because the firewall does not work.
    OfflineRequest { reason: String },
    /// Sealed log of an offline session (nonce ‖ ciphertext, see `student_engine::offline`).
    OfflineLog { blob: HexBytes, entries: u32 },
    /// Result of the check made right after the firewall came on: forbidden sites must fail, allowed ones must open.
    SelfTest { passed: bool, detail: String },
    /// The network of this machine changed (Wi-Fi off, other Wi-Fi, other network …); sent with the real time of the change.
    NetChange { detail: String },
    /// Student reports a suspected false-positive finding to the TA (works both before and during exam).
    FalsePositiveReport {
        category: String,
        item: String,
        #[serde(default)]
        note: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnEntry {
    pub ts_ms: i64,
    pub ip: String,
    pub port: u16,
    pub process: String,
    pub allowed: bool,
}

// -------------------------------------------------------------- stored event

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventRecord {
    pub student_id: String,
    pub session: String,
    pub seq: u64,
    pub ts_ms: i64,
    pub recv_ms: i64,
    pub via: String,
    pub kind: String,
    pub data: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeqHave {
    pub student_id: String,
    pub session: String,
    pub max_seq: u64,
    pub count: u64,
}

// ------------------------------------------------------------------- frames

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "f", rename_all = "snake_case")]
pub enum Frame {
    // ---- student ↔ TA
    StudentHello { client_nonce: Nonce16 },
    ServerHello { root: PubKey, exam_id: String, ta_cert: Option<Signed>, ta_nonce: Nonce16, proof: Sig, ta_key: PubKey },
    Env(Envelope),
    Auth(Authored),
    Ack { session: String, upto: u64 },
    Err { msg: String },
    // ---- TA ↔ TA
    PeerHello { cert: Option<Signed>, ta_key: PubKey, nonce: Nonce16 },
    PeerReply { cert: Option<Signed>, ta_key: PubKey, nonce: Nonce16, proof: Sig },
    PeerProof { proof: Sig },
    Sync { have: Vec<SeqHave> },
    Events(Vec<EventRecord>),
    Live(EventRecord),
    /// Saved default lists (last-writer-wins set), merged between TAs.
    Library { entries: Vec<LibEntry> },
    // ---- TA enrolment
    JoinRequest { ta_id: String, name: String, pubkey: PubKey },
    JoinPending,
    JoinGranted { root: PubKey, exam_id: String, cert: Signed },
    JoinDenied,
    // ---- File repository (downloads & encrypted student uploads)
    FileDownloadReq { student_id: String, file_id: String, auth_tag: HexBytes },
    QueueStatus { position: u32 },
    FileDownloadReady { size: u64, sha256: String },
    FileChunk { seq: u32, data: HexBytes },
    FileDone { sha256: String },
    FileUploadReq { student_id: String, name: String, size: u64, upload_nonce: Nonce16, auth_tag: HexBytes },
    FileUploadReady,
    FileUploadChunk { seq: u32, nonce: Nonce12, ct: HexBytes },
    FileUploadDone,
    FileUploadOk { file: UploadedFileMeta },
    FileDeleteReq { student_id: String, file_id: String, auth_tag: HexBytes },
    FileDeleteOk,
    MyUploadsReq { student_id: String, auth_tag: HexBytes },
    MyUploads { files: Vec<UploadedFileMeta> },
}

/// Bytes a TA signs to prove it owns its key for this connection.
pub fn proof_bytes(a: &Nonce16, b: &Nonce16) -> Vec<u8> {
    let mut v = a.0.to_vec();
    v.extend_from_slice(&b.0);
    v
}

/// Desktop AI assistants / coding agents / local LLM runners (lowercase, no ".exe").
pub fn default_ai_procs() -> Vec<String> {
    [
        // Coding agents & desktop AI apps
        "claude", "claude code", "cursor", "windsurf", "antigravity", "codex", "aider", "chatgpt", "copilot", "copilotapp", "perplexity",
        "trae", "kiro", "opencode", "goose", "chatbox", "cherry studio", "cherrystudio",
        // Local LLM runners & inference servers (work offline even with firewall on!)
        "ollama", "ollama app", "ollama_llama_server",
        "lm studio", "lmstudio", "lms",
        "llama-server", "llama-cli", "llama-run", "llama-simple", "llamafile",
        "koboldcpp", "koboldcpp_nocuda", "koboldcpp_cu12",
        "jan", "cortex", "cortex-server",
        "gpt4all", "gpt4all-chat",
        "msty", "anythingllm", "anythingllm desktop",
        "local-ai", "localai", "open-webui", "vllm", "tabby", "ramalama", "exo", "mlx_lm", "sglang", "text-generation-launcher",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

// ------------------------------------------------------------ saved default lists

/// All the editable lists of an exam.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct Lists {
    pub allowlist: Vec<String>,
    pub ignore: Vec<String>,
    pub browsers: Vec<String>,
    pub blocked: Vec<String>,
    pub infra: Vec<String>,
    pub vpn: Vec<String>,
    pub ai: Vec<String>,
}

impl Lists {
    pub const NAMES: [&'static str; 7] = ["allowlist", "ignore", "browsers", "blocked", "infra", "vpn", "ai"];

    /// Factory defaults.
    pub fn builtin() -> Self {
        Lists {
            allowlist: vec!["elearn.ut.ac.ir".into()],
            ignore: vec![],
            browsers: default_browsers(),
            blocked: default_blocked(),
            infra: default_infra(),
            vpn: default_vpn(),
            ai: default_ai_procs(),
        }
    }
    pub fn get(&self, name: &str) -> &Vec<String> {
        match name {
            "allowlist" => &self.allowlist,
            "ignore" => &self.ignore,
            "browsers" => &self.browsers,
            "blocked" => &self.blocked,
            "infra" => &self.infra,
            "vpn" => &self.vpn,
            _ => &self.ai,
        }
    }
    pub fn set(&mut self, name: &str, v: Vec<String>) {
        match name {
            "allowlist" => self.allowlist = v,
            "ignore" => self.ignore = v,
            "browsers" => self.browsers = v,
            "blocked" => self.blocked = v,
            "infra" => self.infra = v,
            "vpn" => self.vpn = v,
            _ => self.ai = v,
        }
    }
    /// Trim, lowercase, drop empties and duplicates (keeps order).
    pub fn cleaned(mut self) -> Self {
        for n in Self::NAMES {
            let mut seen = std::collections::HashSet::new();
            let v: Vec<String> = self
                .get(n)
                .iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty() && seen.insert(s.clone()))
                .collect();
            self.set(n, v);
        }
        self
    }
}

/// One element of the saved-lists set. Merging keeps the newest `ts` per (list, value),
/// so additions union across TAs and removals (present = false) propagate too.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LibEntry {
    pub list: String,
    pub value: String,
    pub present: bool,
    pub ts: i64,
}

/// Virtual machines / emulators / container hosts: their traffic leaves through NAT and would skip the host filter.
pub fn default_vm_procs() -> Vec<String> {
    [
        "virtualbox", "virtualboxvm", "vboxheadless", "vboxsvc", "vboxmanage", "vmware", "vmware-vmx", "vmplayer", "vmwp", "vmmem", "vmmemwsl",
        "vmmemmsvm", "qemu", "qemu-kvm", "qemu-system-x86_64", "qemu-system-aarch64", "qemu-system-i386", "prl_vm_app", "prl_client_app",
        "parallels vm", "utm", "multipass", "multipassd", "bluestacks", "hd-player", "nox", "memu", "ldplayer", "dnplayer", "genymotion",
        "com.docker.backend", "docker desktop", "limactl", "vagrant",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

pub fn default_presence_tolerance() -> u32 {
    10
}
