//! Storage: one file a key in a directory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// the most a value may hold (hassmic's storage is small; this only stops accidents)
pub const VALUE_MAX: usize = 1 << 20;
pub const KEY_MAX: usize = 128;

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Self {
        Store { dir: dir.to_path_buf() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// a key's file name: the key itself when it is plain ([A-Za-z0-9_-][A-Za-z0-9._-]*), else "x-" and its hex
    pub fn file_name(key: &str) -> Option<String> {
        if key.is_empty() || key.len() > KEY_MAX {
            return None;
        }
        let plain = key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            && !key.starts_with('.')
            && !key.starts_with("x-");
        if plain {
            return Some(key.to_string());
        }
        let mut s = String::from("x-");
        for b in key.bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        Some(s)
    }

    pub fn get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        let name = Self::file_name(key).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        match fs::read(self.dir.join(name)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// written whole or not at all (a temporary file renamed over the old one)
    pub fn put(&self, key: &str, value: &[u8]) -> io::Result<()> {
        let name = Self::file_name(key).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if value.len() > VALUE_MAX {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!(".{name}.tmp"));
        fs::write(&tmp, value)?;
        fs::rename(&tmp, self.dir.join(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(Store::file_name("identity").as_deref(), Some("identity"));
        assert_eq!(Store::file_name("pair.AB-cd_1").as_deref(), Some("pair.AB-cd_1"));
        assert_eq!(Store::file_name("../x").as_deref(), Some("x-2e2e2f78"));
        assert_eq!(Store::file_name("x-1").as_deref(), Some("x-782d31"));
        assert_eq!(Store::file_name(".hidden").as_deref(), Some("x-2e68696464656e"));
        assert_eq!(Store::file_name(""), None);
        assert_eq!(Store::file_name(&"a".repeat(KEY_MAX + 1)), None);
    }
}
