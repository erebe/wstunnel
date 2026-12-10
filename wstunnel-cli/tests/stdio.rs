//! End-to-end tests of the stdio tunnel.

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const WSTUNNEL: &str = env!("CARGO_BIN_EXE_wstunnel");
/// Failure bound on each wait for wstunnel.
const BOUND: Duration = Duration::from_secs(15);

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[tokio::test]
async fn a_lone_0x03_byte_on_stdin_is_forwarded() {
    // ssh's encrypted stream can put any byte alone in a read, 0x03 included.
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut server = KillOnDrop(
        Command::new(WSTUNNEL)
            .args(["server", "--no-color", "--log-lvl", "INFO", "ws://127.0.0.1:0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut log = BufReader::new(server.0.stdout.take().unwrap()).lines();
    let port = log
        .by_ref()
        .find_map(|line| {
            Some(
                line.unwrap()
                    .split_once("listening on ")?
                    .1
                    .rsplit_once(':')?
                    .1
                    .to_owned(),
            )
        })
        .expect("wstunnel server did not start");
    thread::spawn(move || log.for_each(drop));

    let local = format!("stdio://{}", target.local_addr().unwrap());
    let mut client = tokio::process::Command::new(WSTUNNEL)
        .args(["client", "-L", &local, &format!("ws://127.0.0.1:{port}")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = client.stdin.take().unwrap();
    let mut stdout = client.stdout.take().unwrap();
    let (mut target, _) = timeout(BOUND, target.accept()).await.unwrap().unwrap();

    for sent in [&b"\x03"[..], b"after"] {
        stdin.write_all(sent).await.unwrap();
        let mut received = vec![0; sent.len()];
        timeout(BOUND, target.read_exact(&mut received)).await.unwrap().unwrap();
        assert_eq!(received, sent);
    }

    target.write_all(b"back").await.unwrap();
    let mut back = [0; 4];
    timeout(BOUND, stdout.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"back");

    // ssh exits and closes stdin, while the far end stays open: the client must exit.
    drop(stdin);
    assert!(timeout(BOUND, client.wait()).await.unwrap().unwrap().success());
}

/// Runs `cmd` in a pseudo console, types ctrl+c once wstunnel is connecting, and checks that `cmd` exits.
fn ctrl_c_stops(mut cmd: CommandBuilder) {
    // Ctrl+c reaches a program only if it doesn't inherit "ignore ctrl+c", which a runner may have set.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 0);
    }
    cmd.cwd(Path::new(WSTUNNEL).parent().unwrap());
    let pty = native_pty_system()
        .openpty(PtySize {
            rows: 24,
            cols: 500,
            ..PtySize::default()
        })
        .unwrap();
    let mut child = pty.slave.spawn_command(cmd).unwrap();
    drop(pty.slave);

    // A pseudo console makes progress only while its output is drained.
    let mut output = pty.master.try_clone_reader().unwrap();
    let (chunks, chunk) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = output.read(&mut buf) {
            let _ = chunks.send(buf[..n].to_vec());
        }
    });
    let mut keyboard = pty.master.take_writer().unwrap();
    let (mut seen, mut answered) = (Vec::new(), 0);
    // Logged at INFO once wstunnel runs. Ctrl+c may still arrive before wstunnel's handler is registered; the
    // default handler then ends it.
    while !String::from_utf8_lossy(&seen).contains("Opening TCP connection") {
        let bytes = chunk
            .recv_timeout(BOUND)
            .unwrap_or_else(|_| panic!("wstunnel did not start connecting:\n{}", String::from_utf8_lossy(&seen)));
        seen.extend(bytes);
        // Windows' pseudo console asks where the cursor is, and starts the program once it has the answer.
        let asked = seen.windows(4).filter(|w| w == b"\x1b[6n").count();
        for _ in answered..asked {
            keyboard.write_all(b"\x1b[1;1R").unwrap();
        }
        answered = asked;
    }

    let mut killer = child.clone_killer();
    let (exited, has_exited) = mpsc::channel();
    thread::spawn(move || exited.send(child.wait()));
    keyboard.write_all(b"\x03").unwrap();
    let outcome = has_exited.recv_timeout(BOUND);
    let _ = killer.kill();
    outcome.expect("ctrl+c did not stop wstunnel").unwrap();
}

/// Client arguments against a server that never answers, so the client keeps waiting.
fn client_args(server: &std::net::TcpListener) -> String {
    format!(
        "client --no-color --log-lvl INFO -L stdio://127.0.0.1:22 ws://{}",
        server.local_addr().unwrap()
    )
}

#[test]
fn ctrl_c_stops_wstunnel_reading_the_console() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cmd = CommandBuilder::new(WSTUNNEL);
    cmd.args(client_args(&server).split(' '));
    ctrl_c_stops(cmd);
}

#[tokio::test]
async fn ctrl_c_stops_wstunnel_whose_stdin_is_a_pipe() {
    // As under ssh: stdin is a pipe. Its writer is this test, which ctrl+c doesn't reach, so only wstunnel's own
    // handling of ctrl+c can end it. The relative name needs no shell quoting.
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let args = client_args(&server);
    let name = format!("wstunnel-stdio-test-{}", std::process::id());

    #[cfg(windows)]
    let (_writer, cmd) = {
        let path = format!(r"\\.\pipe\{name}");
        let writer = tokio::net::windows::named_pipe::ServerOptions::new()
            .create(&path)
            .unwrap();
        let mut cmd = CommandBuilder::new("cmd");
        cmd.args(["/c", &format!(r".\wstunnel.exe {args} < {path}")]);
        (writer, cmd)
    };
    #[cfg(unix)]
    let (_writer, cmd, fifo) = {
        let path = std::env::temp_dir().join(name);
        assert!(Command::new("mkfifo").arg(&path).status().unwrap().success());
        // Opened for reading too, so that opening doesn't wait for a reader.
        let writer = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let mut cmd = CommandBuilder::new("sh");
        cmd.args(["-c", &format!("exec ./wstunnel {args} < '{}'", path.display())]);
        (writer, cmd, path)
    };
    ctrl_c_stops(cmd);
    #[cfg(unix)]
    std::fs::remove_file(fifo).unwrap();
}
