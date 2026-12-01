//! TA-side file repository (shared downloads + encrypted student uploads) with FIFO concurrency queues.

use crate::{Inner, Signer, TaEngine};
use plcguard_core::crypto::{derive_key, mac_tag, open, seal, sha256_hex, student_key, HexBytes, Nonce12, Nonce16};
use plcguard_core::now_ms;
use plcguard_core::protocol::*;
use plcguard_core::wire::{read_frame, write_frame};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

pub const MAX_CONCURRENT_DOWNLOADS: usize = 5;
pub const MAX_CONCURRENT_UPLOADS: usize = 5;
pub const DEFAULT_MAX_UPLOAD_MB: u32 = 20;
const CHUNK_SIZE: usize = 64 * 1024;

type E = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug)]
pub struct RepoState {
    pub version: u64,
    pub files_visible: bool,
    pub uploads_open: bool,
    pub max_upload_mb: u32,
    pub files: Vec<SharedFileMeta>,
    pub auth: Option<Authored>,
}

impl Default for RepoState {
    fn default() -> Self {
        RepoState {
            version: 0,
            files_visible: false,
            uploads_open: false,
            max_upload_mb: DEFAULT_MAX_UPLOAD_MB,
            files: vec![],
            auth: None,
        }
    }
}

/// Strictly-FIFO concurrency limiter that reports each waiter's live queue position.
pub struct TransferQueue {
    sem: Arc<Semaphore>,
    waiting: Mutex<VecDeque<u64>>,
    next_ticket: AtomicU64,
}

impl TransferQueue {
    pub fn new(max_concurrent: usize) -> Self {
        TransferQueue {
            sem: Arc::new(Semaphore::new(max_concurrent.max(1))),
            waiting: Mutex::new(VecDeque::new()),
            next_ticket: AtomicU64::new(1),
        }
    }

    pub fn queued_count(&self) -> usize {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub async fn acquire(&self, s: &mut TcpStream) -> Result<OwnedSemaphorePermit, E> {
        if let Ok(p) = self.sem.clone().try_acquire_owned() {
            return Ok(p);
        }
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        let pos0 = {
            let mut w = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
            w.push_back(ticket);
            w.len() as u32
        };
        if write_frame(s, &Frame::QueueStatus { position: pos0 }).await.is_err() {
            self.remove_ticket(ticket);
            return Err("disconnected while queued".into());
        }
        let acq = self.sem.clone().acquire_owned();
        tokio::pin!(acq);
        let mut tick = tokio::time::interval(Duration::from_millis(700));
        loop {
            tokio::select! {
                res = &mut acq => {
                    self.remove_ticket(ticket);
                    return res.map_err(|e| e.into());
                }
                _ = tick.tick() => {
                    let pos = {
                        let w = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
                        w.iter().position(|&t| t == ticket).map(|i| i as u32 + 1).unwrap_or(1)
                    };
                    if write_frame(s, &Frame::QueueStatus { position: pos }).await.is_err() {
                        self.remove_ticket(ticket);
                        return Err("disconnected while queued".into());
                    }
                }
            }
        }
    }

    fn remove_ticket(&self, ticket: u64) {
        let mut w = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = w.iter().position(|&t| t == ticket) {
            w.remove(i);
        }
    }
}

pub fn sanitize_name(raw: &str) -> String {
    let base = Path::new(raw).file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let clean: String = base
        .chars()
        .map(|c| if matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = clean.trim().trim_matches('.');
    if trimmed.is_empty() { "file".into() } else { trimmed.to_string() }
}

fn shared_dir(inn: &Inner) -> PathBuf {
    inn.cfg.data_dir.join("files").join("shared")
}

fn uploads_dir(inn: &Inner) -> PathBuf {
    inn.cfg.data_dir.join("files").join("uploads")
}

fn vault_key(signer: &Signer, file_id: &str) -> [u8; 32] {
    let secret_hex = match signer {
        Signer::Root(id) => id.to_hex(),
        Signer::Ta { id, .. } => id.to_hex(),
    };
    let raw = data_encoding::HEXLOWER.decode(secret_hex.as_bytes()).unwrap_or_default();
    let mut seed = [0u8; 32];
    let n = raw.len().min(32);
    seed[..n].copy_from_slice(&raw[..n]);
    derive_key(&seed, file_id.as_bytes(), b"plcguard/ta-vault/v1")
}

fn persist_uploads(inn: &Inner) {
    let list = inn.uploads.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Ok(json) = serde_json::to_string(&list) {
        inn.store.lock().unwrap_or_else(|e| e.into_inner()).kv_set("uploads", &json);
    }
}

pub fn restore_uploads(inn: &Inner) {
    if let Some(json) = inn.store.lock().unwrap_or_else(|e| e.into_inner()).kv_get("uploads") {
        if let Ok(list) = serde_json::from_str::<Vec<UploadedFileMeta>>(&json) {
            *inn.uploads.lock().unwrap_or_else(|e| e.into_inner()) = list;
        }
    }
}

pub fn wipe_files(inn: &Inner) {
    inn.uploads.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let _ = std::fs::remove_dir_all(inn.cfg.data_dir.join("files"));
}

// ------------------------------------------------------------------ TA API

impl TaEngine {
    fn publish_repo(&self, f: impl FnOnce(&mut RepoState)) -> Result<(), String> {
        let ex = self.central()?;
        let mut next = self.inn.repo.lock().unwrap_or_else(|e| e.into_inner()).clone();
        f(&mut next);
        next.version += 1;
        let payload = TaPayload::Repo {
            version: next.version,
            files_visible: next.files_visible,
            uploads_open: next.uploads_open,
            max_upload_mb: next.max_upload_mb,
            files: next.files,
        };
        self.publish(&ex, payload);
        Ok(())
    }

    /// Central only: add a local file to the exam download repository.
    pub fn add_shared_file(&self, name: &str, src_path: &Path) -> Result<SharedFileMeta, String> {
        let _ = self.central()?;
        let data = std::fs::read(src_path).map_err(|e| format!("خواندن فایل ناموفق بود: {e}"))?;
        let id = Nonce12::random().to_hex();
        let clean = sanitize_name(name);
        let dir = shared_dir(&self.inn);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(&id), &data).map_err(|e| format!("ذخیره فایل ناموفق بود: {e}"))?;
        let meta = SharedFileMeta { id, name: clean, size: data.len() as u64, sha256: sha256_hex(&data) };
        let m2 = meta.clone();
        self.publish_repo(|r| r.files.push(m2))?;
        Ok(meta)
    }

    /// Central only: remove a file from the exam download repository.
    pub fn remove_shared_file(&self, file_id: &str) -> Result<(), String> {
        let _ = self.central()?;
        let _ = std::fs::remove_file(shared_dir(&self.inn).join(file_id));
        self.publish_repo(|r| r.files.retain(|f| f.id != file_id))
    }

    /// Central only: show or hide shared downloadable files for all students.
    pub fn set_files_visible(&self, visible: bool) -> Result<(), String> {
        self.publish_repo(|r| r.files_visible = visible)
    }

    /// Central only: open or close student uploads.
    pub fn set_uploads_open(&self, open: bool) -> Result<(), String> {
        self.publish_repo(|r| r.uploads_open = open)
    }

    /// Central only: set maximum allowed upload size per file (in MB).
    pub fn set_max_upload_mb(&self, max_mb: u32) -> Result<(), String> {
        let clamped = max_mb.clamp(1, 500);
        self.publish_repo(|r| r.max_upload_mb = clamped)
    }

    /// Decrypts a student's uploaded file into memory (TA-only vault key).
    pub(crate) fn decrypt_upload_bytes(&self, file_id: &str) -> Result<(UploadedFileMeta, Vec<u8>), String> {
        let ex = self.inn.exam().ok_or("آزمونی تنظیم نشده")?;
        let meta = self
            .inn
            .uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|u| u.id == file_id)
            .cloned()
            .ok_or("فایل یافت نشد")?;
        let enc_path = uploads_dir(&self.inn).join(&meta.student_id).join(format!("{}.plcenc", meta.id));
        let blob = std::fs::read(&enc_path).map_err(|e| format!("فایل رمزگذاری‌شده یافت نشد: {e}"))?;
        if blob.len() < 12 {
            return Err("فایل رمزگذاری‌شده خراب است".into());
        }
        let mut n = [0u8; 12];
        n.copy_from_slice(&blob[..12]);
        let key = vault_key(&ex.signer, &meta.id);
        let aad = format!("{}|{}|{}", meta.student_id, meta.id, meta.name);
        let plain = open(&key, aad.as_bytes(), &Nonce12(n), &blob[12..]).map_err(|_| "رمزگشایی فایل ناموفق بود".to_string())?;
        Ok((meta, plain))
    }

    /// Decrypts a student's uploaded file (stored encrypted with TA-only vault key) into `dest_dir`.
    pub fn export_upload(&self, file_id: &str, dest_dir: &Path) -> Result<String, String> {
        let (meta, plain) = self.decrypt_upload_bytes(file_id)?;
        std::fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
        let out_name = format!("{}_{}", meta.student_id, sanitize_name(&meta.name));
        let out_path = dest_dir.join(out_name);
        std::fs::write(&out_path, &plain).map_err(|e| format!("ذخیره فایل ناموفق بود: {e}"))?;
        Ok(out_path.to_string_lossy().into_owned())
    }

    /// Decrypts and exports all uploaded student files into `dest_dir`.
    pub fn export_all_uploads(&self, dest_dir: &Path) -> Result<(usize, String), String> {
        let list = self.inn.uploads.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if list.is_empty() {
            return Err("هیچ فایلی توسط دانشجوها آپلود نشده است".into());
        }
        std::fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
        let mut count = 0usize;
        for m in &list {
            if self.export_upload(&m.id, dest_dir).is_ok() {
                count += 1;
            }
        }
        Ok((count, dest_dir.to_string_lossy().into_owned()))
    }
}

// ------------------------------------------------------------------ TCP handlers

pub async fn handle_download(inn: Arc<Inner>, mut s: TcpStream, student_id: String, file_id: String, auth_tag: HexBytes) -> Result<(), E> {
    let Some(ex) = inn.exam() else {
        write_frame(&mut s, &Frame::Err { msg: "آزمونی تنظیم نشده".into() }).await?;
        return Ok(());
    };
    let key = student_key(&ex.room, &student_id);
    let expected = mac_tag(&key, "plcguard/dl/v1", format!("{student_id}|{file_id}").as_bytes());
    if auth_tag != expected {
        write_frame(&mut s, &Frame::Err { msg: "احراز هویت نامعتبر".into() }).await?;
        return Ok(());
    }
    let meta = {
        let r = inn.repo.lock().unwrap_or_else(|e| e.into_inner());
        if !r.files_visible {
            None
        } else {
            r.files.iter().find(|f| f.id == file_id).cloned()
        }
    };
    let Some(meta) = meta else {
        write_frame(&mut s, &Frame::Err { msg: "فایل در دسترس یا قابل مشاهده نیست".into() }).await?;
        return Ok(());
    };
    let path = shared_dir(&inn).join(&meta.id);
    if !path.exists() {
        write_frame(&mut s, &Frame::Err { msg: "فایل روی این TA موجود نیست".into() }).await?;
        return Ok(());
    }

    let _permit = inn.dl_queue.acquire(&mut s).await?;
    // Re-check visibility in case TA hid files while the student was queued.
    if !inn.repo.lock().unwrap_or_else(|e| e.into_inner()).files_visible {
        write_frame(&mut s, &Frame::Err { msg: "دانلود فایل‌ها توسط TA غیرفعال شد".into() }).await?;
        return Ok(());
    }
    let p2 = path.clone();
    let data = tokio::task::spawn_blocking(move || std::fs::read(&p2)).await??;
    write_frame(&mut s, &Frame::FileDownloadReady { size: data.len() as u64, sha256: meta.sha256.clone() }).await?;
    for (i, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
        write_frame(&mut s, &Frame::FileChunk { seq: i as u32, data: HexBytes(chunk.to_vec()) }).await?;
    }
    write_frame(&mut s, &Frame::FileDone { sha256: meta.sha256 }).await?;
    Ok(())
}

pub async fn handle_upload(
    inn: Arc<Inner>,
    mut s: TcpStream,
    student_id: String,
    name: String,
    size: u64,
    upload_nonce: Nonce16,
    auth_tag: HexBytes,
) -> Result<(), E> {
    let Some(ex) = inn.exam() else {
        write_frame(&mut s, &Frame::Err { msg: "آزمونی تنظیم نشده".into() }).await?;
        return Ok(());
    };
    let in_roster = inn.roster.lock().unwrap_or_else(|e| e.into_inner()).1.iter().any(|r| r.id == student_id);
    if !in_roster {
        write_frame(&mut s, &Frame::Err { msg: "شماره دانشجویی در لیست نیست".into() }).await?;
        return Ok(());
    }
    let key = student_key(&ex.room, &student_id);
    let expected = mac_tag(&key, "plcguard/ul/v1", format!("{student_id}|{name}|{size}|{}", upload_nonce.to_hex()).as_bytes());
    if auth_tag != expected {
        write_frame(&mut s, &Frame::Err { msg: "احراز هویت نامعتبر".into() }).await?;
        return Ok(());
    }
    let (open_now, max_mb) = {
        let r = inn.repo.lock().unwrap_or_else(|e| e.into_inner());
        (r.uploads_open, r.max_upload_mb)
    };
    if !open_now {
        write_frame(&mut s, &Frame::Err { msg: "آپلود فایل در حال حاضر بسته است".into() }).await?;
        return Ok(());
    }
    let max_bytes = max_mb as u64 * 1024 * 1024;
    if size > max_bytes {
        write_frame(&mut s, &Frame::Err { msg: format!("حجم فایل بیشتر از سقف مجاز ({max_mb} مگابایت) است") }).await?;
        return Ok(());
    }

    let _permit = inn.ul_queue.acquire(&mut s).await?;
    if !inn.repo.lock().unwrap_or_else(|e| e.into_inner()).uploads_open {
        write_frame(&mut s, &Frame::Err { msg: "آپلود فایل توسط TA بسته شد".into() }).await?;
        return Ok(());
    }

    write_frame(&mut s, &Frame::FileUploadReady).await?;

    let tx_key = derive_key(&key, &upload_nonce.0, b"plcguard/upload/v1");
    let mut plain = Vec::with_capacity(size.min(64 * 1024 * 1024) as usize);
    let mut expected_seq = 0u32;
    loop {
        let f: Frame = timeout(Duration::from_secs(60), read_frame(&mut s)).await??;
        match f {
            Frame::FileUploadChunk { seq, nonce, ct } => {
                if seq != expected_seq {
                    write_frame(&mut s, &Frame::Err { msg: "ترتیب بسته‌های آپلود نامعتبر است".into() }).await?;
                    return Ok(());
                }
                let aad = format!("{student_id}|{name}|{seq}");
                let dec = match open(&tx_key, aad.as_bytes(), &nonce, &ct.0) {
                    Ok(d) => d,
                    Err(_) => {
                        write_frame(&mut s, &Frame::Err { msg: "رمزگشایی بسته آپلود ناموفق بود".into() }).await?;
                        return Ok(());
                    }
                };
                if (plain.len() + dec.len()) as u64 > max_bytes {
                    write_frame(&mut s, &Frame::Err { msg: format!("حجم فایل از سقف مجاز ({max_mb} مگابایت) بیشتر شد") }).await?;
                    return Ok(());
                }
                plain.extend_from_slice(&dec);
                expected_seq += 1;
            }
            Frame::FileUploadDone => break,
            _ => {
                write_frame(&mut s, &Frame::Err { msg: "فریم نامعتبر در آپلود".into() }).await?;
                return Ok(());
            }
        }
    }

    let clean = sanitize_name(&name);
    let file_id = Nonce12::random().to_hex();
    let sha = sha256_hex(&plain);
    let meta = UploadedFileMeta {
        id: file_id.clone(),
        student_id: student_id.clone(),
        name: clean.clone(),
        size: plain.len() as u64,
        ts_ms: now_ms(),
        sha256: sha,
    };

    // Seal at rest with TA-only vault key (only this TA can decrypt & export it).
    let vkey = vault_key(&ex.signer, &file_id);
    let aad = format!("{student_id}|{file_id}|{clean}");
    let (vnonce, vct) = seal(&vkey, aad.as_bytes(), &plain);
    let mut blob = Vec::with_capacity(12 + vct.len());
    blob.extend_from_slice(&vnonce.0);
    blob.extend_from_slice(&vct);
    let dir = uploads_dir(&inn).join(&student_id);
    let out_file = dir.join(format!("{file_id}.plcenc"));
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&out_file, &blob)
    })
    .await??;

    {
        let mut u = inn.uploads.lock().unwrap_or_else(|e| e.into_inner());
        u.push(meta.clone());
    }
    persist_uploads(&inn);
    inn.alert(&student_id, "upload", format!("فایل آپلود شد: {clean} ({} KB)", (meta.size + 1023) / 1024), "info");
    inn.dirty();

    write_frame(&mut s, &Frame::FileUploadOk { file: meta }).await?;
    Ok(())
}

pub async fn handle_delete_upload(inn: Arc<Inner>, mut s: TcpStream, student_id: String, file_id: String, auth_tag: HexBytes) -> Result<(), E> {
    let Some(ex) = inn.exam() else {
        write_frame(&mut s, &Frame::Err { msg: "آزمونی تنظیم نشده".into() }).await?;
        return Ok(());
    };
    let key = student_key(&ex.room, &student_id);
    let expected = mac_tag(&key, "plcguard/del/v1", format!("{student_id}|{file_id}").as_bytes());
    if auth_tag != expected {
        write_frame(&mut s, &Frame::Err { msg: "احراز هویت نامعتبر".into() }).await?;
        return Ok(());
    }
    if !inn.repo.lock().unwrap_or_else(|e| e.into_inner()).uploads_open {
        write_frame(&mut s, &Frame::Err { msg: "آپلود بسته است؛ امکان حذف فایل وجود ندارد".into() }).await?;
        return Ok(());
    }
    let removed = {
        let mut u = inn.uploads.lock().unwrap_or_else(|e| e.into_inner());
        let before = u.len();
        u.retain(|f| !(f.id == file_id && f.student_id == student_id));
        u.len() < before
    };
    if !removed {
        write_frame(&mut s, &Frame::Err { msg: "فایل یافت نشد".into() }).await?;
        return Ok(());
    }
    let del_path = uploads_dir(&inn).join(&student_id).join(format!("{file_id}.plcenc"));
    let _ = tokio::task::spawn_blocking(move || std::fs::remove_file(&del_path)).await;
    persist_uploads(&inn);
    inn.dirty();
    write_frame(&mut s, &Frame::FileDeleteOk).await?;
    Ok(())
}

pub async fn handle_my_uploads(inn: Arc<Inner>, mut s: TcpStream, student_id: String, auth_tag: HexBytes) -> Result<(), E> {
    let Some(ex) = inn.exam() else {
        write_frame(&mut s, &Frame::Err { msg: "آزمونی تنظیم نشده".into() }).await?;
        return Ok(());
    };
    let key = student_key(&ex.room, &student_id);
    let expected = mac_tag(&key, "plcguard/list/v1", student_id.as_bytes());
    if auth_tag != expected {
        write_frame(&mut s, &Frame::Err { msg: "احراز هویت نامعتبر".into() }).await?;
        return Ok(());
    }
    let files: Vec<UploadedFileMeta> = inn
        .uploads
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|f| f.student_id == student_id)
        .cloned()
        .collect();
    write_frame(&mut s, &Frame::MyUploads { files }).await?;
    Ok(())
}
