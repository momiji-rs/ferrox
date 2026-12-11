use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Bodies larger than 112 KiB spill from memory to an unlinked temp file.
pub const BODY_SPILL_THRESHOLD: usize = 112 * 1024;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Creates a private, unlinked (on Unix) temporary file in the OS temp directory.
pub fn create_unlinked_tempfile() -> io::Result<File> {
    let dir: PathBuf = std::env::temp_dir();
    let pid = std::process::id();
    for attempt in 0..64u64 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("ferrox-body-{pid}-{seq}-{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(file) => {
                #[cfg(unix)]
                let _ = std::fs::remove_file(&path);
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary body file",
    ))
}

#[derive(Debug)]
pub enum FinishedBody {
    Empty,
    Memory(Vec<u8>),
    File { file: File, len: u64 },
}

#[derive(Debug)]
pub enum BodyBuffer {
    Memory(Vec<u8>),
    File { file: File, len: u64 },
}

impl Default for BodyBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl BodyBuffer {
    #[inline]
    pub fn new() -> Self {
        Self::Memory(Vec::new())
    }

    #[inline]
    pub fn len(&self) -> u64 {
        match self {
            Self::Memory(v) => v.len() as u64,
            Self::File { len, .. } => *len,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::Memory(v) => {
                if v.len().saturating_add(data.len()) <= BODY_SPILL_THRESHOLD {
                    v.extend_from_slice(data);
                    Ok(())
                } else {
                    let mut file = create_unlinked_tempfile()?;
                    if !v.is_empty() {
                        file.write_all(v)?;
                    }
                    file.write_all(data)?;
                    let new_len = (v.len() as u64).saturating_add(data.len() as u64);
                    *self = Self::File { file, len: new_len };
                    Ok(())
                }
            }
            Self::File { file, len } => {
                file.write_all(data)?;
                *len = len.saturating_add(data.len() as u64);
                Ok(())
            }
        }
    }

    pub fn finish(self) -> io::Result<FinishedBody> {
        match self {
            Self::Memory(v) => {
                if v.is_empty() {
                    Ok(FinishedBody::Empty)
                } else {
                    Ok(FinishedBody::Memory(v))
                }
            }
            Self::File { mut file, len } => {
                file.seek(SeekFrom::Start(0))?;
                Ok(FinishedBody::File { file, len })
            }
        }
    }
}
