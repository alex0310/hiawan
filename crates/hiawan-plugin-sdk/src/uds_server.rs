//! Лёгкий AF_UNIX NDJSON сервер: bind/chmod 0660/accept/read/write.

use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MAX_FRAME: usize = 16 * 1024;

#[derive(Debug)]
pub struct UdsNdjsonServer {
    path: PathBuf,
    listener: UnixListener,
}

#[derive(Debug)]
pub struct UdsNdjsonConn {
    stream: UnixStream,
    buf: Vec<u8>,
}

impl UdsNdjsonServer {
    /// Биндит сокет, удаляя старый файл. chmod 0660.
    pub fn bind(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
        listener.set_nonblocking(false)?;
        Ok(UdsNdjsonServer { path, listener })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.listener.set_nonblocking(nonblocking)
    }

    /// Принять соединение. В неблокирующем режиме возвращает WouldBlock.
    pub fn accept(&self) -> io::Result<UdsNdjsonConn> {
        let (stream, _) = self.listener.accept()?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        Ok(UdsNdjsonConn {
            stream,
            buf: Vec::with_capacity(4096),
        })
    }

    /// Попытка принять соединение; None при WouldBlock.
    pub fn try_accept(&self) -> io::Result<Option<UdsNdjsonConn>> {
        match self.accept() {
            Ok(c) => Ok(Some(c)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl Drop for UdsNdjsonServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl UdsNdjsonConn {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(dur)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nonblocking)
    }

    /// Прочитать доступные данные и вернуть готовые NDJSON линии.
    /// Возвращает Ok(vec![]) при WouldBlock/TimedOut.
    pub fn read_lines(&mut self) -> io::Result<Vec<String>> {
        let mut tmp = [0u8; 4096];
        match self.stream.read(&mut tmp) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => {
                if self.buf.len() + n > MAX_FRAME * 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame too large",
                    ));
                }
                self.buf.extend_from_slice(&tmp[..n]);
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        }
        // drain any extra immediately available
        self.stream.set_nonblocking(true).ok();
        loop {
            match self.stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if self.buf.len() + n > MAX_FRAME * 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame too large",
                        ));
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                }
                Err(_) => break,
            }
        }
        self.stream.set_nonblocking(false).ok();
        let _ = self
            .stream
            .set_read_timeout(Some(Duration::from_millis(500)));
        self.drain_lines()
    }

    fn drain_lines(&mut self) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            if line.len() > MAX_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "frame too large",
                ));
            }
            let s = std::str::from_utf8(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad utf8"))?;
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        Ok(out)
    }

    pub fn send_line(&mut self, line: &str) -> io::Result<()> {
        if line.len() > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame too large",
            ));
        }
        self.stream.write_all(line.as_bytes())?;
        self.stream.write_all(b"\n")?;
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::Instant;

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("hiawan-uds-srv-{}-{}", name, std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        d.join("s.sock")
    }

    #[test]
    fn bind_accept_read_write() {
        let p = tmp("basic");
        let srv = UdsNdjsonServer::bind(&p).unwrap();
        assert_eq!(srv.path(), p.as_path());
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);

        let p2 = p.clone();
        let (written_tx, written_rx) = std::sync::mpsc::channel();
        let h = thread::spawn(move || {
            let mut c = UnixStream::connect(p2).unwrap();
            c.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"fptn.status\",\"params\":{}}\n",
            )
            .unwrap();
            c.flush().unwrap();
            written_tx.send(()).unwrap();
            // Читаем до '\n': send_line пишет пейлоад и перевод строки двумя
            // write_all, поэтому одиночный read() может вернуть только кадр без
            // '\n', клиент закроет сокет и сервер получит EPIPE на втором write.
            c.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut reader = std::io::BufReader::new(c);
            let mut line = String::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match reader.read_line(&mut line) {
                    Ok(n) => {
                        assert!(
                            n > 0 && line.ends_with('\n'),
                            "неполный NDJSON кадр: {line:?}"
                        );
                        return line;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut
                            || e.kind() == io::ErrorKind::Interrupted =>
                    {
                        assert!(Instant::now() < deadline, "ответ сервера не пришёл");
                    }
                    Err(e) => panic!("чтение ответа: {e}"),
                }
            }
        });

        written_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("клиент не записал запрос");
        let mut conn = srv.accept().unwrap();
        let lines = conn.read_lines().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("fptn.status"));
        conn.send_line("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"state\":\"down\"}}")
            .unwrap();
        let resp = h.join().unwrap();
        assert!(resp.contains("\"result\""));
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn removes_stale_socket() {
        use std::os::unix::fs::FileTypeExt;
        let p = tmp("stale");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"stale").unwrap();
        let _srv = UdsNdjsonServer::bind(&p).unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        assert!(meta.file_type().is_socket());
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn try_accept_nonblocking() {
        let p = tmp("nb");
        let srv = UdsNdjsonServer::bind(&p).unwrap();
        srv.set_nonblocking(true).unwrap();
        assert!(srv.try_accept().unwrap().is_none());
        let _c = UnixStream::connect(&p).unwrap();
        // give kernel a moment
        std::thread::sleep(Duration::from_millis(20));
        assert!(srv.try_accept().unwrap().is_some());
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn conn_options_and_bad_utf8() {
        let p = tmp("opts");
        let srv = UdsNdjsonServer::bind(&p).unwrap();
        let p2 = p.clone();
        let h = thread::spawn(move || {
            let _c = UnixStream::connect(p2).unwrap();
            thread::sleep(Duration::from_millis(200));
        });
        let mut conn = srv.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        conn.set_write_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        conn.set_nonblocking(true).unwrap();
        conn.set_nonblocking(false).unwrap();
        conn.buf.extend_from_slice(b"\xff\n");
        let e = conn.drain_lines().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("bad utf8"));
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn read_lines_and_send_line_cover_size_and_io_errors() {
        let p = tmp("errors");
        let srv = UdsNdjsonServer::bind(&p).unwrap();
        let p2 = p.clone();
        let h = thread::spawn(move || {
            let mut c = UnixStream::connect(p2).unwrap();
            c.write_all(b"hello\n").unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let mut conn = srv.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        conn.buf.extend_from_slice(&vec![b'x'; MAX_FRAME + 1]);
        conn.buf.push(b'\n');
        let e = conn.drain_lines().unwrap_err();
        assert!(e.to_string().contains("frame too large"));

        conn.buf.clear();
        conn.buf.extend_from_slice(b"  \n\n");
        assert!(conn.drain_lines().unwrap().is_empty());

        conn.buf.clear();
        conn.buf.extend_from_slice(&vec![b'y'; MAX_FRAME * 4 + 1]);
        let e = conn.read_lines().unwrap_err();
        assert!(e.to_string().contains("frame too large"));

        h.join().unwrap();
        let e = conn.send_line("ping").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn send_line_too_large() {
        let p = tmp("big");
        let srv = UdsNdjsonServer::bind(&p).unwrap();
        let p2 = p.clone();
        let _h = thread::spawn(move || {
            let _ = UnixStream::connect(p2);
        });
        let mut conn = srv.accept().unwrap();
        let big = "x".repeat(MAX_FRAME + 1);
        let e = conn.send_line(&big).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }
}
