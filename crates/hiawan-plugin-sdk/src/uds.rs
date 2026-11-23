//! Минимальный AF_UNIX NDJSON клиент с авто-реконнектом и backoff.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_BACKOFF_MS: [u64; 5] = [100, 200, 500, 1000, 2000];
pub const MAX_FRAME: usize = 16 * 1024;

#[derive(Debug)]
pub struct UdsNdjsonClient {
    path: PathBuf,
    stream: Option<UnixStream>,
    failures: u32,
    pub last_backoff_ms: u64,
}

impl UdsNdjsonClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        UdsNdjsonClient {
            path: path.into(),
            stream: None,
            failures: 0,
            last_backoff_ms: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    pub fn close(&mut self) {
        self.stream = None;
    }

    fn backoff_ms(failures: u32) -> u64 {
        let i = failures as usize;
        if i >= DEFAULT_BACKOFF_MS.len() {
            *DEFAULT_BACKOFF_MS.last().unwrap_or(&2000)
        } else {
            DEFAULT_BACKOFF_MS[i]
        }
    }

    pub fn connect(&mut self) -> io::Result<()> {
        let s = UnixStream::connect(&self.path)?;
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        self.stream = Some(s);
        self.failures = 0;
        self.last_backoff_ms = 0;
        Ok(())
    }

    pub fn ensure_connected(&mut self) -> io::Result<()> {
        if self.stream.is_some() {
            return Ok(());
        }
        self.connect()
    }

    /// Отправить одну NDJSON строку. При ошибке закрывает соединение.
    pub fn send_line(&mut self, line: &str) -> io::Result<()> {
        if line.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame too large",
            ));
        }
        if self.stream.is_none() {
            self.connect()?;
        }
        let res = (|| -> io::Result<()> {
            let s = self.stream.as_mut().ok_or_else(Self::no_stream_error)?;
            s.write_all(line.as_bytes())?;
            s.write_all(b"\n")?;
            s.flush()
        })();
        if res.is_err() {
            self.stream = None;
            self.failures = self.failures.saturating_add(1);
            self.last_backoff_ms = Self::backoff_ms(self.failures.saturating_sub(1));
        } else {
            self.failures = 0;
            self.last_backoff_ms = 0;
        }
        res
    }

    /// Попытка отправки с авто-реконнектом (одна повторная попытка).
    pub fn send_line_reconnect(&mut self, line: &str) -> io::Result<()> {
        if self.send_line(line).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(self.last_backoff_ms.min(2000)));
        self.send_line(line)
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    fn no_stream_error() -> io::Error {
        io::Error::new(io::ErrorKind::NotConnected, "no stream")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hiawan-uds-{}-{}", name, std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        let p = d.join("s.sock");
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn send_line_and_reconnect() {
        let p = tmp("ok");
        let l = UnixListener::bind(&p).unwrap();
        let mut c = UdsNdjsonClient::new(&p);
        c.connect().unwrap();
        assert!(c.is_connected());
        c.send_line("{\"ok\":1}").unwrap();
        let (mut s, _) = l.accept().unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"{\"ok\":1}\n");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn send_line_reconnect_after_server_drop() {
        let p = tmp("recon");
        let l = UnixListener::bind(&p).unwrap();
        let mut c = UdsNdjsonClient::new(&p);
        c.connect().unwrap();
        // accept and close to force broken pipe on next write eventually
        let (s, _) = l.accept().unwrap();
        drop(s);
        // first send may fail or succeed depending on buffering; ensure reconnect path works
        let _ = c.send_line("{\"a\":1}");
        // make new server accept possible by listening still active
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap_or(0);
            buf[..n].to_vec()
        });
        // client may need reconnect
        for _ in 0..5 {
            if c.send_line_reconnect("{\"b\":2}").is_ok() {
                break;
            }
        }
        let got = h.join().unwrap();
        assert!(got.windows(6).any(|w| w == b"{\"b\":2"));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn frame_too_large() {
        let p = tmp("big");
        let _l = UnixListener::bind(&p).unwrap();
        let mut c = UdsNdjsonClient::new(&p);
        let big = "x".repeat(MAX_FRAME + 1);
        let e = c.send_line(&big).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn accepts_owned_path() {
        let p = tmp("owned").to_string_lossy().into_owned();
        let c = UdsNdjsonClient::new(p.clone());
        assert_eq!(c.path(), Path::new(&p));
    }

    #[test]
    fn no_stream_error_is_not_connected() {
        let e = UdsNdjsonClient::no_stream_error();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);
        assert!(e.to_string().contains("no stream"));
    }

    #[test]
    fn ensure_connected_and_failures() {
        let p = tmp("ensure");
        let _l = UnixListener::bind(&p).unwrap();
        let mut c = UdsNdjsonClient::new(&p);
        assert!(!c.is_connected());
        assert_eq!(c.failures(), 0);
        c.ensure_connected().unwrap();
        assert!(c.is_connected());
        assert_eq!(c.path(), p.as_path());
        c.close();
        assert!(!c.is_connected());
        let _ = std::fs::remove_file(&p);
    }
}
