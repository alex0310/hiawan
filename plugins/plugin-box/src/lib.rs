//! `plugin-box`: единый резидентный плагин прокси-движков (§10.1 ТЗ).
//! `direct`/`interface`/`block`/`group` остаются в ядре; здесь только
//! конфигурация outbound и поднятие TUN/прозрачного порта по JSON-RPC.

pub mod config;
pub mod engine;
pub mod external;
pub mod rpc;
pub mod sni;
pub mod split;

use hiawan_plugin_sdk::env::PluginEnv;
use hiawan_plugin_sdk::ready;
use hiawan_plugin_sdk::signal;
use hiawan_plugin_sdk::uds_server::UdsNdjsonServer;
use std::time::Duration;

pub fn run() -> i32 {
    match run_inner() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plugin-box: {e}");
            1
        }
    }
}

/// Тонкий слой accept/read/write: позволяет тестировать цикл без реального UDS.
pub(crate) trait PluginConn {
    fn read_lines(&mut self) -> std::io::Result<Vec<String>>;
    fn send_line(&mut self, line: &str) -> std::io::Result<()>;
}

pub(crate) trait PluginServer {
    type Conn: PluginConn;
    fn accept_one(&self) -> std::io::Result<Option<Self::Conn>>;
}

impl PluginConn for hiawan_plugin_sdk::uds_server::UdsNdjsonConn {
    fn read_lines(&mut self) -> std::io::Result<Vec<String>> {
        hiawan_plugin_sdk::uds_server::UdsNdjsonConn::read_lines(self)
    }

    fn send_line(&mut self, line: &str) -> std::io::Result<()> {
        hiawan_plugin_sdk::uds_server::UdsNdjsonConn::send_line(self, line)
    }
}

impl PluginServer for UdsNdjsonServer {
    type Conn = hiawan_plugin_sdk::uds_server::UdsNdjsonConn;

    fn accept_one(&self) -> std::io::Result<Option<Self::Conn>> {
        UdsNdjsonServer::try_accept(self)
    }
}

/// Цикл обработки кадров; `shutdown` инъецируется вместо глобального флага.
pub(crate) fn serve<S: PluginServer>(
    server: &S,
    runtime: &mut rpc::BoxRuntime,
    shutdown: &dyn Fn() -> bool,
) -> std::io::Result<()> {
    while !shutdown() {
        let Some(mut conn) = server.accept_one()? else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        // Клиент может отправить кадр чуть позже accept(): читаем дальше ту же
        // сессию, а не уходим в блокирующий accept и теряем соединение.
        loop {
            let lines = conn.read_lines()?;
            if lines.is_empty() {
                if shutdown() {
                    return Ok(());
                }
                continue;
            }
            for line in lines {
                let response = runtime.handle(&line);
                conn.send_line(&response)?;
            }
            break;
        }
    }
    Ok(())
}

fn run_inner() -> Result<(), Box<dyn std::error::Error>> {
    signal::install_default_handlers();
    let env = PluginEnv::from_env()?;
    let server = UdsNdjsonServer::bind(&env.plugin_sock)?;
    ready::mark_ready(&env.plugin_sock)?;
    let mut runtime = rpc::BoxRuntime::new(Box::new(engine::LightEngine::default()));
    eprintln!("plugin-box: listening on {}", env.plugin_sock);
    serve(&server, &mut runtime, &signal::shutdown_requested).map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Переменные окружения процессные: тесты не должны мешать друг другу.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn clear_env() {
        for key in [
            "HIAWAN_CTL_SOCK",
            "HIAWAN_DNS_SOCK",
            "HIAWAN_PLUGIN_SOCK",
            "HIAWAN_PLUGIN_NAME",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn run_fails_without_env() {
        let _lock = ENV_LOCK.lock().unwrap();
        clear_env();
        assert_eq!(run(), 1);
    }

    struct FakeConn {
        lines: Vec<String>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        fail_read: bool,
        fail_send: bool,
    }

    impl PluginConn for FakeConn {
        fn read_lines(&mut self) -> std::io::Result<Vec<String>> {
            if self.fail_read {
                return Err(std::io::Error::other("read"));
            }
            Ok(self.lines.clone())
        }

        fn send_line(&mut self, line: &str) -> std::io::Result<()> {
            if self.fail_send {
                return Err(std::io::Error::other("send"));
            }
            self.sent.borrow_mut().push(line.to_string());
            Ok(())
        }
    }

    struct FakeServer {
        conns: std::cell::RefCell<std::collections::VecDeque<FakeConn>>,
        fail_accept: bool,
    }

    impl PluginServer for FakeServer {
        type Conn = FakeConn;

        fn accept_one(&self) -> std::io::Result<Option<FakeConn>> {
            if self.fail_accept {
                return Err(std::io::Error::other("accept"));
            }
            Ok(self.conns.borrow_mut().pop_front())
        }
    }

    fn fake_runtime() -> rpc::BoxRuntime {
        rpc::BoxRuntime::new(Box::new(engine::LightEngine::default()))
    }

    #[test]
    fn serve_works_over_real_uds() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-box-serve-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("box.sock");
        let server = UdsNdjsonServer::bind(&path).unwrap();
        let client_path = path.clone();
        let client = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(client_path).unwrap();
            stream
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"box.status\"}\n")
                .unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).unwrap();
            line
        });
        let mut runtime = fake_runtime();
        // Клиент ждёт ответа, поэтому останавливаемся по числу итераций, а не
        // по флагу из клиентского потока (иначе возможна гонка с accept()).
        let polls = std::cell::Cell::new(0);
        serve(&server, &mut runtime, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 1
        })
        .unwrap();
        let reply = client.join().unwrap();
        assert!(reply.contains("\"result\""));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn serve_handles_frames_and_stops() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use std::rc::Rc;

        let sent = Rc::new(RefCell::new(Vec::new()));
        let server = FakeServer {
            conns: RefCell::new(VecDeque::from([FakeConn {
                lines: vec![r#"{"jsonrpc":"2.0","id":1,"method":"box.status"}"#.to_string()],
                sent: sent.clone(),
                fail_read: false,
                fail_send: false,
            }])),
            fail_accept: false,
        };
        let mut runtime = fake_runtime();
        let polls = std::cell::Cell::new(0);
        serve(&server, &mut runtime, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 1
        })
        .unwrap();
        assert_eq!(sent.borrow().len(), 1);
        assert!(sent.borrow()[0].contains("\"result\""));
    }

    #[test]
    fn serve_covers_accept_read_send_and_idle_paths() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use std::rc::Rc;

        let sent = Rc::new(RefCell::new(Vec::new()));
        let bad_accept = FakeServer {
            conns: RefCell::new(VecDeque::new()),
            fail_accept: true,
        };
        let mut runtime = fake_runtime();
        let polls = std::cell::Cell::new(0);
        assert!(serve(&bad_accept, &mut runtime, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 1
        })
        .is_err());

        for (fail_read, fail_send) in [(true, false), (false, true)] {
            let server = FakeServer {
                conns: RefCell::new(VecDeque::from([FakeConn {
                    lines: vec!["{}".to_string()],
                    sent: sent.clone(),
                    fail_read,
                    fail_send,
                }])),
                fail_accept: false,
            };
            let mut runtime = fake_runtime();
            assert!(serve(&server, &mut runtime, &|| false).is_err());
        }

        let idle = FakeServer {
            conns: RefCell::new(VecDeque::new()),
            fail_accept: false,
        };
        let mut runtime = fake_runtime();
        let polls = std::cell::Cell::new(0);
        serve(&idle, &mut runtime, &|| {
            polls.set(polls.get() + 1);
            polls.get() > 1
        })
        .unwrap();
    }

    #[test]
    fn run_fails_when_socket_cannot_be_bound() {
        let _lock = ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("HIAWAN_CTL_SOCK", "/tmp/hiawan-test-ctl.sock");
        std::env::set_var("HIAWAN_DNS_SOCK", "/tmp/hiawan-test-dns.sock");
        // /proc не позволяет создать родительский каталог — bind обязательно упадёт.
        std::env::set_var("HIAWAN_PLUGIN_SOCK", "/proc/hiawan-impossible/box.sock");
        std::env::set_var("HIAWAN_PLUGIN_NAME", "box");
        assert_eq!(run(), 1);
        clear_env();
    }
}
