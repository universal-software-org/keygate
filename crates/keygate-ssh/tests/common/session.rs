//! Real process trees that look like sessions: `t3 serve`, under it an agent or a terminal, and in that a shell that runs
//! what the test sends. The fake `t3` cuts off whatever really runs the tests, so an agent running them is not seen.
//! Every tree has a time limit of its own.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub enum Kind {
    /// A program of this name, which runs the shell.
    Agent(&'static str),
    /// A pseudo-terminal whose session leader is the shell.
    Terminal,
    /// Neither: as a job started by a timer.
    Bare,
}

pub struct Session {
    child: Child,
    commands: fs::File,
    dir: PathBuf,
    done: u32,
}

pub struct Ran {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

fn link(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    if fs::symlink_metadata(&path).is_err() {
        symlink("/usr/bin/bash", &path).unwrap();
    }
    path
}

impl Session {
    pub fn start(dir: &Path, kind: Kind, env: &[(&str, &str)]) -> Session {
        fs::create_dir_all(dir).unwrap();
        let fifo = dir.join("commands");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        fs::write(dir.join("shell"), "exec 3<commands\nwhile IFS= read -r line <&3; do eval \"$line\"; done\n").unwrap();
        let inner = match kind {
            Kind::Agent(name) => format!("{} shell", link(dir, name).display()),
            Kind::Terminal => "script -qfec 'exec bash --norc shell' /dev/null >/dev/null".into(),
            Kind::Bare => "bash shell".into(),
        };
        // The last line stops bash from replacing itself with what it runs.
        fs::write(dir.join("serve"), format!("timeout 60 {inner}\n:\n")).unwrap();
        let mut command = Command::new(link(dir, "t3"));
        command.arg("serve").current_dir(dir).env("SHELL", "/bin/sh").env_remove("T3CODE_THREAD_ID");
        command.envs(env.iter().copied()).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
        let child = command.spawn().unwrap();
        // Read and write, so that opening does not wait for the shell.
        let commands = fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
        Session { child, commands, dir: dir.to_owned(), done: 0 }
    }

    /// Runs a line in the session's shell, with nothing on stdin.
    pub fn run(&mut self, line: &str) -> Ran {
        let n = self.send(line);
        self.wait(n)
    }

    /// Starts a line without waiting for it.
    pub fn send(&mut self, line: &str) -> u32 {
        self.done += 1;
        let n = self.done;
        writeln!(self.commands, "{{ {line} ; }} >o{n} 2>e{n} </dev/null; echo $? >s.tmp; mv s.tmp s{n}").unwrap();
        n
    }

    pub fn wait(&mut self, n: u32) -> Ran {
        let status = self.dir.join(format!("s{n}"));
        let until = Instant::now() + Duration::from_secs(20);
        while !status.exists() {
            assert!(Instant::now() < until, "the session did not answer");
            std::thread::sleep(Duration::from_millis(2));
        }
        let read = |name: String| String::from_utf8_lossy(&fs::read(self.dir.join(name)).unwrap()).into_owned();
        Ran {
            stdout: read(format!("o{n}")),
            stderr: read(format!("e{n}")),
            status: read(format!("s{n}")).trim().parse().unwrap(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Ends the session's leader and waits for the tree.
    pub fn end(&mut self) {
        let _ = writeln!(self.commands, "exit");
        let until = Instant::now() + Duration::from_secs(5);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(2));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.end();
    }
}
