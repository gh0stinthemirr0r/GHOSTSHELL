//! File serving relative to an open root. Uploads retain the parent directory
//! handle until the temporary file has been synced and renamed.
use cap_std::fs::{Dir, OpenOptions};
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use std::io::{self, Read, Write};
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};

fn relative(name: &str) -> napi::Result<&Path> {
    let path = Path::new(name);
    if name.contains(':')
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(napi::Error::from_reason("Access violation"));
    }
    Ok(path)
}

fn io_error(err: io::Error) -> napi::Error {
    let message = match err.kind() {
        io::ErrorKind::NotFound => "File not found",
        io::ErrorKind::PermissionDenied => "Access violation",
        _ => "File operation failed",
    };
    napi::Error::from_reason(message)
}

#[napi]
pub struct ServedDirectory(Mutex<Option<Dir>>);

impl ServedDirectory {
    fn pinned(dir: Dir) -> Self {
        Self(Mutex::new(Some(dir)))
    }

    fn root(&self) -> napi::Result<Dir> {
        self.0
            .lock()
            .map_err(|_| napi::Error::from_reason("Directory unavailable"))?
            .as_ref()
            .ok_or_else(|| napi::Error::from_reason("Directory closed"))?
            .try_clone()
            .map_err(io_error)
    }
}

#[napi(object)]
pub struct ServedEntry {
    pub name: String,
    pub directory: bool,
}

#[napi]
impl ServedDirectory {
    #[napi(constructor)]
    pub fn new(root: String) -> napi::Result<Self> {
        Dir::open_ambient_dir(root, cap_std::ambient_authority())
            .map(Self::pinned)
            .map_err(io_error)
    }

    #[napi]
    pub fn close(&self) {
        if let Ok(mut root) = self.0.lock() {
            root.take();
        }
    }

    #[napi]
    pub fn ensure_directory(&self, name: String) -> napi::Result<Self> {
        let path = relative(&name)?;
        let root = self.root()?;
        root.create_dir_all(path).map_err(io_error)?;
        root.open_dir(path).map(Self::pinned).map_err(io_error)
    }

    #[napi]
    pub async fn append(&self, name: String, data: Buffer) -> napi::Result<()> {
        let path = relative(&name)?.to_owned();
        let root = self.root()?;
        tokio::task::spawn_blocking(move || -> napi::Result<()> {
            let parent = path
                .parent()
                .ok_or_else(|| napi::Error::from_reason("Invalid destination"))?;
            if !parent.as_os_str().is_empty() {
                root.create_dir_all(parent).map_err(io_error)?;
            }
            let mut file = root
                .open_with(path, OpenOptions::new().append(true).create(true))
                .map_err(io_error)?;
            if !file.metadata().map_err(io_error)?.is_file() {
                return Err(napi::Error::from_reason("Not a regular file"));
            }
            file.write_all(&data)
                .and_then(|_| file.sync_all())
                .map_err(io_error)
        })
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?
    }

    #[napi]
    pub fn is_directory(&self, name: String) -> napi::Result<bool> {
        Ok(self
            .root()?
            .metadata(relative(&name)?)
            .map_err(io_error)?
            .is_dir())
    }

    #[napi]
    pub fn list(&self, name: String) -> napi::Result<Vec<ServedEntry>> {
        let entries = self.root()?.read_dir(relative(&name)?).map_err(io_error)?;
        entries
            .map(|e| {
                let entry = e.map_err(io_error)?;
                Ok(ServedEntry {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    directory: entry.file_type().map_err(io_error)?.is_dir(),
                })
            })
            .collect()
    }

    #[napi]
    pub fn open_file(&self, name: String) -> napi::Result<ServedFile> {
        let file = self.root()?.open(relative(&name)?).map_err(io_error)?;
        let meta = file.metadata().map_err(io_error)?;
        if !meta.is_file() {
            return Err(napi::Error::from_reason("Not a regular file"));
        }
        Ok(ServedFile {
            size: meta.len() as f64,
            file: Arc::new(Mutex::new(Some(file.into_std()))),
        })
    }

    #[napi]
    pub async fn persist(
        &self,
        name: String,
        stage_name: String,
        data: Buffer,
    ) -> napi::Result<()> {
        let file = relative(&name)?.to_owned();
        if relative(&stage_name)?.components().count() != 1
            || !stage_name.starts_with(".ghostshell-upload-")
        {
            return Err(napi::Error::from_reason("Invalid staging name"));
        }
        let root = self.root()?;
        tokio::task::spawn_blocking(move || -> napi::Result<()> {
            let parent = file
                .parent()
                .ok_or_else(|| napi::Error::from_reason("Invalid destination"))?;
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            root.create_dir_all(parent).map_err(io_error)?;
            let dir = root.open_dir(parent).map_err(io_error)?;
            let dest = file
                .file_name()
                .ok_or_else(|| napi::Error::from_reason("Invalid destination"))?;
            if let Ok(existing) = dir.symlink_metadata(dest) {
                if !existing.is_file() {
                    return Err(napi::Error::from_reason("Access violation"));
                }
            }
            let mut stage = dir
                .open_with(&stage_name, OpenOptions::new().write(true).create_new(true))
                .map_err(io_error)?;
            let result = stage.write_all(&data).and_then(|_| stage.sync_all());
            drop(stage);
            let result = result.and_then(|_| dir.rename(&stage_name, &dir, dest));
            if result.is_err() {
                let _ = dir.remove_file(&stage_name);
            }
            result.map_err(io_error)
        })
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?
    }
}

#[napi]
pub struct ServedFile {
    size: f64,
    file: Arc<Mutex<Option<std::fs::File>>>,
}

#[napi]
impl ServedFile {
    #[napi(getter)]
    pub fn size(&self) -> f64 {
        self.size
    }

    #[napi]
    pub async fn read_chunk(&self, bytes: u32) -> napi::Result<Buffer> {
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || -> napi::Result<Buffer> {
            let mut guard = file
                .lock()
                .map_err(|_| napi::Error::from_reason("File unavailable"))?;
            let file = guard
                .as_mut()
                .ok_or_else(|| napi::Error::from_reason("File closed"))?;
            let mut chunk = vec![0; bytes.clamp(1, 262144) as usize];
            // Fill a TFTP block even when the OS returns a short read before EOF.
            let mut n = 0;
            while n < chunk.len() {
                let count = file.read(&mut chunk[n..]).map_err(io_error)?;
                if count == 0 {
                    break;
                }
                n += count;
            }
            chunk.truncate(n);
            Ok(chunk.into())
        })
        .await
        .map_err(|e| napi::Error::from_reason(e.to_string()))?
    }

    #[napi]
    pub fn close(&self) {
        if let Ok(mut f) = self.file.lock() {
            f.take();
        }
    }
}
