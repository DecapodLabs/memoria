//! A successful read may be shared by processes using the same bare store.
//! The stamp is disposable. It never authorizes a write or a retry.
use super::{conflict, sha256_hex, Refs};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

pub(super) struct Gate {
    _lock: File,
    stamp: PathBuf,
}

fn io_error(_: std::io::Error) -> String {
    conflict("local synchronization cache unavailable")
}

impl Gate {
    pub(super) fn open(root: &Path, endpoint: &str) -> Result<Self, String> {
        let local = root.join(".local");
        match fs::create_dir(&local) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            result => result.map_err(io_error)?,
        }
        if !local.symlink_metadata().map_err(io_error)?.is_dir() {
            return Err(conflict("invalid host state directory"));
        }
        let path = local.join("control.lock");
        let lock = match File::create_new(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !path.symlink_metadata().map_err(io_error)?.is_file() {
                    return Err(conflict("invalid control lock"));
                }
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(io_error)?
            }
            result => result.map_err(io_error)?,
        };
        let start = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => return Err(conflict("control synchronization busy")),
            }
        }
        Ok(Self {
            _lock: lock,
            stamp: local.join(format!("control-{endpoint}.read")),
        })
    }

    fn digest(live: &Refs, observed: &Refs) -> String {
        sha256_hex(&serde_json::to_vec(&(live, observed)).expect("string maps"))
    }

    pub(super) fn fresh(&self, age: Duration, live: &Refs, observed: &Refs) -> bool {
        if age.is_zero() || !observed.contains_key("meta/manifest") {
            return false;
        }
        let Ok(metadata) = self.stamp.symlink_metadata() else {
            return false;
        };
        if !metadata.is_file() || metadata.len() != 64 {
            return false;
        }
        let Some(elapsed) = metadata
            .modified()
            .ok()
            .and_then(|time| SystemTime::now().duration_since(time).ok())
        else {
            return false;
        };
        if elapsed >= age.min(Duration::from_secs(60)) {
            return false;
        }
        let mut saved = [0; 64];
        File::open(&self.stamp)
            .and_then(|mut f| f.read_exact(&mut saved))
            .is_ok()
            && saved == Self::digest(live, observed).as_bytes()
    }

    pub(super) fn invalidate(&self) -> Result<(), String> {
        match fs::remove_file(&self.stamp) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result.map_err(io_error),
        }
    }

    pub(super) fn record(&self, live: &Refs, observed: &Refs) {
        // A failed stamp write merely disables coalescing. Never report a
        // failed publication after the Git transaction has already committed.
        if let Ok(mut f) = File::create_new(&self.stamp) {
            let _ = f.write_all(Self::digest(live, observed).as_bytes());
        }
    }
}
