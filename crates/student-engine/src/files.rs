//! Student-side file downloads (with queue status, auto-retry & SHA-256 verification)
//! and encrypted student uploads (with queue status, size limit & delete/list).

use crate::{Shared, StudentEngine};
use plcguard_core::crypto::{derive_key, mac_tag, seal, sha256_hex, Nonce16};
use plcguard_core::protocol::*;
use plcguard_core::wire::{read_frame, write_frame};
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

const CHUNK_SIZE: usize = 64 * 1024;
const MAX_DOWNLOAD_RETRIES: u32 = 5;

#[derive(Clone, Debug, Serialize, Default)]
pub struct TransferStatus {
    pub name: String,
    /// "queued" | "transferring" | "retrying" | "done" | "error"
    pub phase: String,
    pub queue_pos: u32,
    pub pct: u8,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StudentRepo {
    pub version: u64,
    pub files_visible: bool,
    pub uploads_open: bool,
    pub max_upload_mb: u32,
    pub files: Vec<SharedFileMeta>,
}

fn candidate_addrs(sh: &Shared) -> Vec<String> {
    let mut links: Vec<_> = sh
        .tas
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|t| t.connected)
        .cloned()
        .collect();
    // Prefer the central TA ("مرکز") first since it hosts the shared repository and upload vault.
    links.sort_by_key(|t| (t.name != "مرکز", t.addr.clone()));
    links.into_iter().map(|t| t.addr).collect()
}

fn sanitize_name(raw: &str) -> String {
    let base = Path::new(raw).file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let clean: String = base
        .chars()
        .map(|c| if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = clean.trim().trim_matches('.');
    if trimmed.is_empty() { "file".into() } else { trimmed.to_string() }
}

async fn download_once(sh: &Arc<Shared>, addr: &str, meta: &SharedFileMeta) -> Result<Vec<u8>, (String, bool)> {
    let mut s = timeout(Duration::from_secs(8), TcpStream::connect(addr))
        .await
        .map_err(|_| ("اتصال به TA زمان‌بر شد".to_string(), true))?
        .map_err(|e| (format!("اتصال ناموفق: {e}"), true))?;
    let _ = s.set_nodelay(true);
    let sid = sh.cfg.student_id.clone();
    let auth_tag = mac_tag(&sh.key, "plcguard/dl/v1", format!("{sid}|{}", meta.id).as_bytes());
    write_frame(&mut s, &Frame::FileDownloadReq { student_id: sid, file_id: meta.id.clone(), auth_tag })
        .await
        .map_err(|e| (format!("ارسال درخواست ناموفق: {e}"), true))?;

    let mut expected_size = meta.size;
    let mut expected_sha = meta.sha256.clone();
    let mut buf: Vec<u8> = Vec::with_capacity(meta.size.min(64 * 1024 * 1024) as usize);
    let mut last_pct: u8 = 255;

    loop {
        let f: Frame = timeout(Duration::from_secs(60), read_frame(&mut s))
            .await
            .map_err(|_| ("پاسخ از TA دیر رسید".to_string(), true))?
            .map_err(|e| (format!("اتصال در حین دانلود قطع شد: {e}"), true))?;
        match f {
            Frame::QueueStatus { position } => {
                let name = meta.name.clone();
                sh.update_ui(|u| {
                    u.dl_status = Some(TransferStatus {
                        name,
                        phase: "queued".into(),
                        queue_pos: position,
                        pct: 0,
                        detail: format!("در صف دانلود (نفر {position})…"),
                    });
                });
            }
            Frame::FileDownloadReady { size, sha256 } => {
                expected_size = size;
                expected_sha = sha256;
                let name = meta.name.clone();
                sh.update_ui(|u| {
                    u.dl_status = Some(TransferStatus {
                        name,
                        phase: "transferring".into(),
                        queue_pos: 0,
                        pct: 0,
                        detail: "در حال دانلود…".into(),
                    });
                });
            }
            Frame::FileChunk { data, .. } => {
                buf.extend_from_slice(&data.0);
                let pct = if expected_size == 0 {
                    100
                } else {
                    ((buf.len() as u64 * 100) / expected_size).min(99) as u8
                };
                if pct != last_pct {
                    last_pct = pct;
                    let name = meta.name.clone();
                    sh.update_ui(|u| {
                        u.dl_status = Some(TransferStatus {
                            name,
                            phase: "transferring".into(),
                            queue_pos: 0,
                            pct,
                            detail: format!("در حال دانلود ({pct}٪)…"),
                        });
                    });
                }
            }
            Frame::FileDone { sha256 } => {
                let want = if sha256.is_empty() { expected_sha } else { sha256 };
                if !want.is_empty() && sha256_hex(&buf) != want {
                    return Err(("فایل ناقص یا خراب دریافت شد (تلاش مجدد)".into(), true));
                }
                return Ok(buf);
            }
            Frame::Err { msg } => {
                // Non-retryable only when files are hidden or auth failed.
                let retryable = msg.contains("موجود نیست");
                return Err((msg, retryable));
            }
            _ => return Err(("پاسخ نامعتبر از TA".into(), true)),
        }
    }
}

impl StudentEngine {
    /// Downloads a shared file from the TA repository with automatic retries, queue feedback, and SHA-256 verification.
    pub async fn download_file(&self, file_id: &str, dest_dir: &Path) -> Result<String, String> {
        let sh = self.sh.clone();
        let meta = {
            let r = sh.repo.lock().unwrap_or_else(|e| e.into_inner());
            if !r.files_visible {
                return Err("فایل‌های دانلودی در حال حاضر مخفی هستند".into());
            }
            r.files.iter().find(|f| f.id == file_id).cloned().ok_or("فایل موردنظر یافت نشد")?
        };
        let mut last_err = "هیچ TA متصلی یافت نشد".to_string();
        for attempt in 1..=MAX_DOWNLOAD_RETRIES {
            let addrs = candidate_addrs(&sh);
            if addrs.is_empty() {
                last_err = "اتصال به TA برقرار نیست".into();
            } else {
                for addr in addrs {
                    match download_once(&sh, &addr, &meta).await {
                        Ok(bytes) => {
                            std::fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
                            let out_path = dest_dir.join(sanitize_name(&meta.name));
                            std::fs::write(&out_path, &bytes).map_err(|e| format!("ذخیره فایل ناموفق بود: {e}"))?;
                            let p = out_path.to_string_lossy().into_owned();
                            let name = meta.name.clone();
                            let p2 = p.clone();
                            sh.update_ui(|u| {
                                u.dl_status = Some(TransferStatus {
                                    name,
                                    phase: "done".into(),
                                    queue_pos: 0,
                                    pct: 100,
                                    detail: format!("ذخیره شد: {p2}"),
                                });
                            });
                            return Ok(p);
                        }
                        Err((msg, false)) => {
                            let name = meta.name.clone();
                            let m2 = msg.clone();
                            sh.update_ui(|u| {
                                u.dl_status = Some(TransferStatus {
                                    name,
                                    phase: "error".into(),
                                    queue_pos: 0,
                                    pct: 0,
                                    detail: m2,
                                });
                            });
                            return Err(msg);
                        }
                        Err((msg, true)) => {
                            last_err = msg;
                        }
                    }
                }
            }
            if attempt < MAX_DOWNLOAD_RETRIES {
                let name = meta.name.clone();
                let wait_s = attempt as u64;
                sh.update_ui(|u| {
                    u.dl_status = Some(TransferStatus {
                        name,
                        phase: "retrying".into(),
                        queue_pos: 0,
                        pct: 0,
                        detail: format!("دانلود ناموفق بود؛ تلاش مجدد ({attempt}/{MAX_DOWNLOAD_RETRIES})…"),
                    });
                });
                sleep(Duration::from_secs(wait_s)).await;
            }
        }
        let name = meta.name.clone();
        let e2 = last_err.clone();
        sh.update_ui(|u| {
            u.dl_status = Some(TransferStatus { name, phase: "error".into(), queue_pos: 0, pct: 0, detail: e2 });
        });
        Err(last_err)
    }

    /// Uploads a file encrypted with ChaCha20-Poly1305 to the TA, respecting size limit and upload queue.
    pub async fn upload_file(&self, name: &str, src_path: &Path) -> Result<UploadedFileMeta, String> {
        let sh = self.sh.clone();
        let (open_now, max_mb) = {
            let r = sh.repo.lock().unwrap_or_else(|e| e.into_inner());
            (r.uploads_open, r.max_upload_mb)
        };
        if !open_now {
            return Err("آپلود فایل در حال حاضر بسته است".into());
        }
        let meta_fs = std::fs::metadata(src_path).map_err(|e| format!("خواندن فایل ناموفق بود: {e}"))?;
        let size = meta_fs.len();
        let max_bytes = max_mb as u64 * 1024 * 1024;
        if size > max_bytes {
            return Err(format!("حجم فایل بیشتر از سقف مجاز ({max_mb} مگابایت) است"));
        }
        let clean = sanitize_name(name);
        let p_read = src_path.to_path_buf();
        let data = tokio::task::spawn_blocking(move || std::fs::read(&p_read))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("خواندن فایل ناموفق بود: {e}"))?;
        let addrs = candidate_addrs(&sh);
        let addr = addrs.first().cloned().ok_or("اتصال به TA برقرار نیست")?;

        let mut s = timeout(Duration::from_secs(8), TcpStream::connect(&addr))
            .await
            .map_err(|_| "اتصال به TA زمان‌بر شد".to_string())?
            .map_err(|e| format!("اتصال ناموفق: {e}"))?;
        let _ = s.set_nodelay(true);

        let sid = sh.cfg.student_id.clone();
        let upload_nonce = Nonce16::random();
        let auth_tag = mac_tag(&sh.key, "plcguard/ul/v1", format!("{sid}|{clean}|{size}|{}", upload_nonce.to_hex()).as_bytes());
        write_frame(
            &mut s,
            &Frame::FileUploadReq { student_id: sid.clone(), name: clean.clone(), size, upload_nonce, auth_tag },
        )
        .await
        .map_err(|e| format!("ارسال درخواست ناموفق: {e}"))?;

        // Wait for queue turn until TA says FileUploadReady.
        loop {
            let f: Frame = timeout(Duration::from_secs(60), read_frame(&mut s))
                .await
                .map_err(|_| "پاسخ از TA دیر رسید".to_string())?
                .map_err(|e| format!("اتصال قطع شد: {e}"))?;
            match f {
                Frame::QueueStatus { position } => {
                    let n = clean.clone();
                    sh.update_ui(|u| {
                        u.ul_status = Some(TransferStatus {
                            name: n,
                            phase: "queued".into(),
                            queue_pos: position,
                            pct: 0,
                            detail: format!("شما در صف آپلود هستید (نفر {position})…"),
                        });
                    });
                }
                Frame::FileUploadReady => break,
                Frame::Err { msg } => {
                    let n = clean.clone();
                    let m2 = msg.clone();
                    sh.update_ui(|u| {
                        u.ul_status = Some(TransferStatus { name: n, phase: "error".into(), queue_pos: 0, pct: 0, detail: m2 });
                    });
                    return Err(msg);
                }
                _ => return Err("پاسخ نامعتبر از TA".into()),
            }
        }

        let tx_key = derive_key(&sh.key, &upload_nonce.0, b"plcguard/upload/v1");
        let mut sent = 0usize;
        let mut last_pct: u8 = 255;
        for (i, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
            let seq = i as u32;
            let aad = format!("{sid}|{clean}|{seq}");
            let (nonce, ct) = seal(&tx_key, aad.as_bytes(), chunk);
            write_frame(&mut s, &Frame::FileUploadChunk { seq, nonce, ct: plcguard_core::crypto::HexBytes(ct) })
                .await
                .map_err(|e| format!("ارسال بسته آپلود ناموفق: {e}"))?;
            sent += chunk.len();
            let pct = if data.is_empty() { 100 } else { ((sent as u64 * 100) / data.len() as u64).min(99) as u8 };
            if pct != last_pct {
                last_pct = pct;
                let n = clean.clone();
                sh.update_ui(|u| {
                    u.ul_status = Some(TransferStatus {
                        name: n,
                        phase: "transferring".into(),
                        queue_pos: 0,
                        pct,
                        detail: format!("در حال آپلود رمزنگاری‌شده ({pct}٪)…"),
                    });
                });
            }
        }
        write_frame(&mut s, &Frame::FileUploadDone)
            .await
            .map_err(|e| format!("پایان آپلود ناموفق: {e}"))?;

        let reply: Frame = timeout(Duration::from_secs(60), read_frame(&mut s))
            .await
            .map_err(|_| "تأیید آپلود از TA نرسید".to_string())?
            .map_err(|e| format!("اتصال قطع شد: {e}"))?;
        match reply {
            Frame::FileUploadOk { file } => {
                let f2 = file.clone();
                let n = clean.clone();
                sh.update_ui(|u| {
                    u.my_uploads.push(f2);
                    u.ul_status = Some(TransferStatus { name: n, phase: "done".into(), queue_pos: 0, pct: 100, detail: "با موفقیت آپلود و رمزنگاری شد".into() });
                });
                Ok(file)
            }
            Frame::Err { msg } => {
                let n = clean.clone();
                let m2 = msg.clone();
                sh.update_ui(|u| {
                    u.ul_status = Some(TransferStatus { name: n, phase: "error".into(), queue_pos: 0, pct: 0, detail: m2 });
                });
                Err(msg)
            }
            _ => Err("پاسخ نامعتبر از TA".into()),
        }
    }

    /// Deletes one of the student's own uploaded files (while uploads are open).
    pub async fn delete_upload(&self, file_id: &str) -> Result<(), String> {
        let sh = self.sh.clone();
        let addr = candidate_addrs(&sh).first().cloned().ok_or("اتصال به TA برقرار نیست")?;
        let mut s = timeout(Duration::from_secs(8), TcpStream::connect(&addr))
            .await
            .map_err(|_| "اتصال به TA زمان‌بر شد".to_string())?
            .map_err(|e| format!("اتصال ناموفق: {e}"))?;
        let sid = sh.cfg.student_id.clone();
        let auth_tag = mac_tag(&sh.key, "plcguard/del/v1", format!("{sid}|{file_id}").as_bytes());
        write_frame(&mut s, &Frame::FileDeleteReq { student_id: sid, file_id: file_id.into(), auth_tag })
            .await
            .map_err(|e| format!("ارسال درخواست حذف ناموفق: {e}"))?;
        let reply: Frame = timeout(Duration::from_secs(15), read_frame(&mut s))
            .await
            .map_err(|_| "پاسخ حذف از TA نرسید".to_string())?
            .map_err(|e| format!("اتصال قطع شد: {e}"))?;
        match reply {
            Frame::FileDeleteOk => {
                let fid = file_id.to_string();
                sh.update_ui(|u| u.my_uploads.retain(|f| f.id != fid));
                Ok(())
            }
            Frame::Err { msg } => Err(msg),
            _ => Err("پاسخ نامعتبر".into()),
        }
    }

    /// Fetches the student's own uploaded files list from the TA.
    pub async fn refresh_my_uploads(&self) -> Result<Vec<UploadedFileMeta>, String> {
        let sh = self.sh.clone();
        let addr = candidate_addrs(&sh).first().cloned().ok_or("اتصال به TA برقرار نیست")?;
        let mut s = timeout(Duration::from_secs(8), TcpStream::connect(&addr))
            .await
            .map_err(|_| "اتصال به TA زمان‌بر شد".to_string())?
            .map_err(|e| format!("اتصال ناموفق: {e}"))?;
        let sid = sh.cfg.student_id.clone();
        let auth_tag = mac_tag(&sh.key, "plcguard/list/v1", sid.as_bytes());
        write_frame(&mut s, &Frame::MyUploadsReq { student_id: sid, auth_tag })
            .await
            .map_err(|e| e.to_string())?;
        let reply: Frame = timeout(Duration::from_secs(15), read_frame(&mut s))
            .await
            .map_err(|_| "پاسخ از TA نرسید".to_string())?
            .map_err(|e| e.to_string())?;
        match reply {
            Frame::MyUploads { files } => {
                let f2 = files.clone();
                sh.update_ui(|u| u.my_uploads = f2);
                Ok(files)
            }
            Frame::Err { msg } => Err(msg),
            _ => Err("پاسخ نامعتبر".into()),
        }
    }
}
