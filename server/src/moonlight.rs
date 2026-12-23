//! Native Wolf runner and privileged session supervisor.
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use nix::unistd::{Uid, User, chown, getgrouplist, setgroups};
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::CString;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use uflinux_rds_common::Config;
use uflinux_rds_server::auth::{Policy, login::Login};

const RUN: &str = "/run/uflinux-rds-moonlight";
const WOLF_RUN: &str = "/run/uflinux-rds-moonlight/wolf";
const STATE: &str = "/var/lib/uflinux-rds-moonlight";
const RUNNER: &str = "/run/uflinux-rds-moonlight/session.sock";
const WOLF_USER: &str = "uflinux-wolf";
static STOPPING: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU32 = AtomicU32::new(1);

extern "C" fn stop(_: libc::c_int) {
    STOPPING.store(true, Ordering::Relaxed);
}

fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        Some("--runner") => runner(),
        Some("--worker") if Uid::effective().is_root() => {
            handle_signals();
            // The supervisor passes its accepted Unix socket as descriptor 3.
            if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
                Err(io::Error::last_os_error())
            } else {
                serve(unsafe { UnixStream::from_raw_fd(3) })
            }
        }
        None => supervise(),
        _ => Err(io::Error::other("Invalid Moonlight session role")),
    };
    if let Err(error) = result {
        eprintln!("uflinux-moonlight-session: {error}");
        std::process::exit(1);
    }
}

fn config() -> io::Result<Config> {
    Config::load(&uflinux_rds_common::config_file_path()).map_err(io::Error::other)
}

fn user(name: &str) -> io::Result<User> {
    User::from_name(name)?.ok_or_else(|| io::Error::other(format!("Missing account {name}")))
}

fn runner() -> io::Result<()> {
    let mut socket = UnixStream::connect(RUNNER)?;
    let display = std::env::var("WAYLAND_DISPLAY").map_err(io::Error::other)?;
    let path = Path::new(WOLF_RUN).join(display);
    let greeter = UnixStream::connect(&path)?;
    let desktop = UnixStream::connect(&path)?;
    send(
        &mut socket,
        &json!({
            "version": 1,
            "session": std::env::var("WOLF_SESSION_ID").map_err(io::Error::other)?,
        }),
    )?;
    send_display(&socket, &greeter)?;
    send_display(&socket, &desktop)?;
    drop((greeter, desktop));
    io::copy(&mut socket, &mut io::sink())?;
    Ok(())
}

fn send_display(channel: &UnixStream, display: &UnixStream) -> io::Result<()> {
    sendmsg::<()>(
        channel.as_raw_fd(),
        &[IoSlice::new(&[1])],
        &[ControlMessage::ScmRights(&[display.as_raw_fd()])],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    Ok(())
}

fn receive_display(channel: &UnixStream, expected_uid: u32) -> io::Result<UnixStream> {
    let mut byte = [0];
    let mut payload = [IoSliceMut::new(&mut byte)];
    let mut control = nix::cmsg_space!([libc::c_int; 2]);
    let message = recvmsg::<()>(
        channel.as_raw_fd(),
        &mut payload,
        Some(&mut control),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut descriptors = Vec::new();
    for frame in message.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = frame {
            descriptors.extend(
                fds.into_iter()
                    .map(|fd| unsafe { UnixStream::from_raw_fd(fd) }),
            );
        }
    }
    if descriptors.len() != 1 || message.bytes != 1 {
        return Err(io::Error::other("Missing Wolf display descriptor"));
    }
    let display = descriptors.pop().unwrap();
    if peer_uid(&display)? != expected_uid {
        return Err(io::Error::other("Invalid display peer"));
    }
    Ok(display)
}

fn handle_signals() {
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
}

fn supervise() -> io::Result<()> {
    if !Uid::effective().is_root() || !config()?.moonlight.enabled {
        return Err(io::Error::other(
            "Moonlight must be enabled and started by OpenRC",
        ));
    }
    handle_signals();
    let wolf = user(WOLF_USER)?;
    let _ = fs::remove_file(RUNNER);
    let listener = UnixListener::bind(RUNNER)?;
    chown(RUNNER, None, Some(wolf.gid))?;
    fs::set_permissions(RUNNER, Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;

    let audio_graph = start_audio_service("/usr/bin/pipewire", Some("pipewire-0"), &[], &wolf)?;
    let audio_policy = start_audio_service("/usr/bin/wireplumber", None, &["-p", "policy"], &wolf)?;
    let pulse = start_audio_service("/usr/bin/pipewire-pulse", Some("pulse/native"), &[], &wolf)?;

    let settings = Path::new(STATE).join("config.toml");
    let mut wolf_command = account_command("/usr/libexec/uflinux-rds-wolf", &wolf)?;
    wolf_command
        .env("XDG_RUNTIME_DIR", WOLF_RUN)
        .env("HOST_APPS_STATE_FOLDER", STATE)
        .env("PULSE_SERVER", format!("unix:{WOLF_RUN}/pulse/native"))
        .env("WOLF_CFG_FILE", &settings)
        .env("WOLF_PRIVATE_KEY_FILE", format!("{STATE}/key.pem"))
        .env("WOLF_PRIVATE_CERT_FILE", format!("{STATE}/cert.pem"))
        .env("WOLF_SOCKET_PATH", format!("{WOLF_RUN}/control.sock"))
        .env("WOLF_USE_ZERO_COPY", "TRUE")
        .env("GST_VA_ALL_DRIVERS", "1")
        .env("GST_GL_PLATFORM", "egl")
        .env("GST_GL_WINDOW", "surfaceless");
    if !Path::new("/dev/dri/renderD128").exists() {
        wolf_command
            .env("WOLF_RENDER_NODE", "software")
            .env("WOLF_ENCODER_NODE", "software");
    }
    let wolf_process = Process(wolf_command.spawn()?);
    let mut workers: Vec<Process> = Vec::new();
    let mut failure = None;
    while !STOPPING.load(Ordering::Relaxed) {
        if wolf_process.exited()? {
            failure = Some(io::Error::other("Wolf exited"));
            break;
        }
        if audio_graph.exited()? || audio_policy.exited()? || pulse.exited()? {
            failure = Some(io::Error::other("Wolf's private PipeWire server exited"));
            break;
        }
        workers.retain(|worker| worker.exited().is_ok_and(|exited| !exited));
        match listener.accept() {
            Ok((socket, _)) if peer_uid(&socket)? == wolf.uid.as_raw() => {
                if workers.len() < config()?.max_sessions {
                    let mut command = Command::new("/usr/libexec/uflinux-moonlight-session");
                    command.arg("--worker").process_group(0);
                    workers.push(on_socket(command, &socket)?);
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => wait(),
            Err(error) => return Err(error),
        }
    }
    for worker in &workers {
        unsafe {
            libc::kill(worker.0.id() as i32, libc::SIGTERM);
        }
    }
    drop(wolf_process);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !workers.is_empty() && Instant::now() < deadline {
        workers.retain(|worker| worker.exited().is_ok_and(|exited| !exited));
        wait();
    }
    drop(workers);
    let _ = fs::remove_file(RUNNER);
    failure.map_or(Ok(()), Err)
}

fn start_audio_service(
    program: &str,
    endpoint: Option<&str>,
    args: &[&str],
    wolf: &User,
) -> io::Result<Process> {
    let mut command = account_command(program, wolf)?;
    command
        .args(args)
        .env("XDG_RUNTIME_DIR", WOLF_RUN)
        .env("XDG_STATE_HOME", WOLF_RUN)
        .env("PIPEWIRE_RUNTIME_DIR", WOLF_RUN)
        .env("PULSE_RUNTIME_PATH", format!("{WOLF_RUN}/pulse"));
    let process = Process(command.spawn()?);
    let Some(endpoint) = endpoint else {
        return Ok(process);
    };
    let path = Path::new(WOLF_RUN).join(endpoint);
    let deadline = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&path).is_err() {
        if process.exited()? || Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "{program} failed to listen on {}",
                path.display()
            )));
        }
        wait();
    }
    Ok(process)
}

fn peer_uid(socket: &UnixStream) -> io::Result<u32> {
    let mut value = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut value as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if result == 0 {
        Ok(value.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Deserialize)]
struct Runner {
    version: u8,
    session: String,
}

fn serve(mut socket: UnixStream) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let request: Runner = read(&mut socket)?;
    if request.version != 1 || request.session.parse::<u64>().is_err() {
        return Err(io::Error::other("Invalid Wolf session request"));
    }
    let config = config()?;
    let wolf_uid = user(WOLF_USER)?.uid.as_raw();
    if !config.moonlight.enabled || peer_uid(&socket)? != wolf_uid {
        return Err(io::Error::other("Invalid Moonlight runner"));
    }
    // A worker's session socket remains private when it spawns a user process.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let control = uflinux_rds_common::control_socket_path();
    let runtime_base = control
        .parent()
        .ok_or_else(|| io::Error::other("Missing broker runtime directory"))?;
    let Some(_reservation) = uflinux_rds_common::slots::reserve(runtime_base, config.max_sessions)?
    else {
        return Err(io::Error::other("The shared RDS session limit is reached"));
    };
    let greeter_display = receive_display(&socket, wolf_uid)?;
    let desktop_display = receive_display(&socket, wolf_uid)?;
    socket.set_nonblocking(true)?;
    let stage = Path::new(RUN).join(format!(
        "session-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    DirBuilder::new().mode(0o711).create(&stage)?;
    let _cleanup = Runtime(stage.clone());
    fs::write(stage.join("id"), &request.session)?;
    let greeter = user("greetd")?;
    let greeter_runtime = runtime(&stage, "greeter", &greeter)?;
    let login_path = greeter_runtime.join("login.sock");
    let listener = UnixListener::bind(&login_path)?;
    chown(&login_path, Some(greeter.uid), Some(greeter.gid))?;
    fs::set_permissions(&login_path, Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let mut command = account_command("/usr/bin/dbus-run-session", &greeter)?;
    command
        .args(["--", "/usr/bin/uflinux-lockscreen", "--moonlight"])
        .env("GREETD_SOCK", &login_path)
        .env("XDG_RUNTIME_DIR", &greeter_runtime)
        .env("XDG_CACHE_HOME", &greeter_runtime)
        .env("XDG_CONFIG_HOME", &greeter_runtime)
        .env("GDK_BACKEND", "wayland")
        .env("GSK_RENDERER", "cairo");
    let greeter_process = on_display(command, &greeter_display)?;
    drop(greeter_display);
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut greeter_socket = loop {
        if disconnected(&mut socket)? || greeter_process.exited()? || Instant::now() >= deadline {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) if peer_uid(&stream)? == greeter.uid.as_raw() => break stream,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => wait(),
            Err(error) => return Err(error),
        }
    };
    greeter_socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let Some(login) = authenticate(
        &mut greeter_socket,
        &mut socket,
        deadline,
        &Policy::from_config(&config),
    )?
    else {
        return Ok(());
    };
    drop(greeter_process);
    fs::write(stage.join("account"), &login.username)?;
    let owner = user(&login.username)?;
    let desktop = runtime(&stage, "desktop", &owner)?;
    let devices = Path::new("/dev/.uflinux-rds-moonlight").join(stage.file_name().unwrap());
    DirBuilder::new().mode(0o755).create(&devices)?;
    let _devices_cleanup = Runtime(devices.clone());
    let mut command =
        account_command_with_input("/usr/bin/uflinux-session", &owner, Some(&devices))?;
    if !Path::new("/dev/dri/renderD128").exists() {
        command
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .env("GSK_RENDERER", "cairo");
    }
    command
        .env("XDG_RUNTIME_DIR", &desktop)
        .env("UFLINUX_RDS_SESSION", "1")
        .env("UFLINUX_RDS_MODE", "1920x1080@60")
        .env("XDG_SESSION_TYPE", "wayland")
        .env("XDG_SESSION_CLASS", "user");
    if let Some(id) = &login.session_id {
        command.env("XDG_SESSION_ID", id);
    }
    let desktop_process = Process(command.spawn()?);
    let mut viewer = account_command("/usr/bin/uflinux-desktop", &owner)?;
    viewer
        .arg("--moonlight-display")
        .env("XDG_RUNTIME_DIR", &desktop)
        .env("GDK_BACKEND", "wayland")
        .env("GTK_A11Y", "none");
    let viewer_process = on_display(viewer, &desktop_display)?;
    drop(desktop_display);
    let audio_deadline = Instant::now() + Duration::from_secs(8);
    let mut audio = None;
    let mut last_input = Instant::now();
    let registry = Path::new(WOLF_RUN).join(format!("input-{}", request.session));
    let private_pulse = desktop.join("pulse/native");
    while !disconnected(&mut socket)? && !desktop_process.exited()? && !viewer_process.exited()? {
        if last_input.elapsed() >= Duration::from_millis(100) {
            if let Err(error) = sync_gamepads(&registry, &devices, &owner) {
                eprintln!("Moonlight gamepad: {error}");
            }
            last_input = Instant::now();
        }
        if audio.is_none() && Instant::now() < audio_deadline && private_pulse.exists() {
            match audio_bridge(&owner, &desktop, &request.session) {
                Ok(bridge) => audio = Some(bridge),
                Err(error) => eprintln!("Moonlight audio: {error}"),
            }
        }
        wait();
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum GreeterRequest {
    CreateSession { username: String },
    PostAuthMessageResponse { response: Option<String> },
    StartSession {},
    CancelSession {},
}

fn authenticate(
    greeter: &mut UnixStream,
    runner: &mut UnixStream,
    deadline: Instant,
    policy: &Policy,
) -> io::Result<Option<Login>> {
    let mut username = None;
    let mut login = None;
    let mut input = Vec::new();
    greeter.set_nonblocking(true)?;
    while !disconnected(runner)? && Instant::now() < deadline {
        let mut bytes = [0; 4096];
        match greeter.read(&mut bytes) {
            Ok(0) => return Ok(None),
            Ok(count) => input.extend_from_slice(&bytes[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait();
                continue;
            }
            Err(error) => return Err(error),
        }
        while input.len() >= 4 {
            let count = u32::from_ne_bytes(input[..4].try_into().unwrap()) as usize;
            if count > 32768 {
                return Err(io::Error::other("Oversized greeter message"));
            }
            if input.len() < count + 4 {
                break;
            }
            let request = serde_json::from_slice::<GreeterRequest>(&input[4..count + 4])
                .map_err(io::Error::other)?;
            input.drain(..count + 4);
            let failure = || json!({"type": "error", "error_type": "auth_error", "description": "Login failed"});
            let response = match request {
                GreeterRequest::CreateSession { username: name } => {
                    login = None;
                    username = Some(name);
                    json!({"type":"auth_message","auth_message_type":"secret","auth_message":"Password"})
                }
                GreeterRequest::PostAuthMessageResponse { response } => {
                    login = username.take().zip(response).and_then(|(name, password)| {
                        if !user(&name).is_ok_and(|user| user.uid.as_raw() >= 1000) {
                            return None;
                        }
                        Login::open("uflinux-rds", name, password, "moonlight", policy)
                            .ok()
                            .filter(|login| {
                                user(&login.username).is_ok_and(|user| user.uid.as_raw() >= 1000)
                            })
                    });
                    if login.is_some() {
                        json!({"type":"success"})
                    } else {
                        failure()
                    }
                }
                GreeterRequest::StartSession {} if login.is_some() => {
                    send(greeter, &json!({"type":"success"}))?;
                    return Ok(login);
                }
                GreeterRequest::StartSession {} => failure(),
                GreeterRequest::CancelSession {} => {
                    login = None;
                    username = None;
                    json!({"type":"success"})
                }
            };
            send(greeter, &response)?;
        }
    }
    Ok(None)
}

fn read<T: serde::de::DeserializeOwned>(socket: &mut UnixStream) -> io::Result<T> {
    let mut length = [0; 4];
    socket.read_exact(&mut length)?;
    let size = u32::from_ne_bytes(length) as usize;
    if size > 32768 {
        return Err(io::Error::other("Oversized session message"));
    }
    let mut bytes = vec![0; size];
    socket.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn send(socket: &mut UnixStream, value: &Value) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(io::Error::other)?;
    socket.write_all(&(data.len() as u32).to_ne_bytes())?;
    socket.write_all(&data)
}

fn disconnected(socket: &mut UnixStream) -> io::Result<bool> {
    if STOPPING.load(Ordering::Relaxed) {
        return Ok(true);
    }
    match socket.read(&mut [0; 1]) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(true),
        Err(error) => Err(error),
    }
}

fn runtime(parent: &Path, name: &str, user: &User) -> io::Result<PathBuf> {
    let path = parent.join(name);
    DirBuilder::new().mode(0o700).create(&path)?;
    chown(&path, Some(user.uid), Some(user.gid))?;
    Ok(path)
}

struct Runtime(PathBuf);
impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Process {
    /// Keep the group leader's PID reserved until cleanup signals its group.
    fn exited(&self) -> io::Result<bool> {
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.0.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            Ok(unsafe { info.si_pid() } != 0)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(pid) = i32::try_from(self.0.id()) {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = self.0.wait();
    }
}

fn account_command(program: &str, account: &User) -> io::Result<Command> {
    account_command_with_input(program, account, None)
}

fn account_command_with_input(
    program: &str,
    account: &User,
    input: Option<&Path>,
) -> io::Result<Command> {
    use std::os::unix::ffi::OsStrExt;
    let input = input
        .map(|path| CString::new(path.as_os_str().as_bytes()))
        .transpose()?;
    let groups = getgrouplist(&CString::new(account.name.as_str())?, account.gid)?;
    let uid = account.uid;
    let gid = account.gid;
    let parent = std::process::id();
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", &account.dir)
        .env("USER", &account.name)
        .env("LOGNAME", &account.name)
        .env("SHELL", &account.shell)
        .env("LANG", "C.UTF-8")
        .current_dir(if account.dir.is_dir() {
            &account.dir
        } else {
            Path::new("/")
        })
        .stdin(Stdio::null())
        .process_group(0);
    unsafe {
        command.pre_exec(move || {
            if let Some(input) = &input {
                if libc::unshare(libc::CLONE_NEWNS) != 0
                    || libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    || libc::mount(
                        input.as_ptr(),
                        c"/dev/input".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            setgroups(&groups)?;
            nix::unistd::setgid(gid)?;
            nix::unistd::setuid(uid)?;
            libc::umask(0o077);
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::other("Moonlight supervisor exited"));
            }
            Ok(())
        });
    }
    Ok(command)
}

fn on_display(mut command: Command, display: &UnixStream) -> io::Result<Process> {
    command.env("WAYLAND_SOCKET", "3");
    on_socket(command, display)
}

fn on_socket(mut command: Command, stream: &UnixStream) -> io::Result<Process> {
    let fd = stream.as_raw_fd();
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().map(Process)
}

fn sync_gamepads(registry: &Path, devices: &Path, owner: &User) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let mut registered = String::new();
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(registry)
    {
        Ok(file) if file.metadata()?.is_file() => {
            file.take(4096).read_to_string(&mut registered)?;
        }
        Ok(_) => return Err(io::Error::other("Invalid Wolf device registry")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut active = std::collections::BTreeSet::new();
    for entry in registered.lines().take(32) {
        let Some(node) = entry.strip_prefix("/dev/input/event") else {
            continue;
        };
        if node.is_empty() || !node.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let name = format!("event{node}");
        let Ok(label) = fs::read_to_string(
            Path::new("/sys/class/input")
                .join(&name)
                .join("device/name"),
        ) else {
            continue;
        };
        if !label.starts_with("Wolf ") || !label.contains("(virtual) pad") {
            continue;
        }
        let Ok(source) = fs::symlink_metadata(entry) else {
            continue;
        };
        if !source.file_type().is_char_device() || libc::major(source.rdev()) != 13 {
            continue;
        }
        let target = devices.join(&name);
        if !fs::symlink_metadata(&target).is_ok_and(|current| current.rdev() == source.rdev()) {
            let _ = fs::remove_file(&target);
            let path = CString::new(target.as_os_str().as_bytes())?;
            if unsafe { libc::mknod(path.as_ptr(), libc::S_IFCHR | 0o600, source.rdev()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            chown(&target, Some(owner.uid), Some(owner.gid))?;
        }
        active.insert(name);
    }
    for node in fs::read_dir(devices)? {
        let node = node?;
        if !active.contains(node.file_name().to_string_lossy().as_ref()) {
            fs::remove_file(node.path())?;
        }
    }
    Ok(())
}

fn audio_bridge(owner: &User, desktop: &Path, session: &str) -> io::Result<(Process, Process)> {
    let source = format!("unix:{}", desktop.join("pulse/native").display());
    let mut capture = account_command("/usr/bin/parec", owner)?;
    capture
        .env("XDG_RUNTIME_DIR", desktop)
        .env("PULSE_SERVER", source)
        .args([
            "--raw",
            "--device=@DEFAULT_MONITOR@",
            "--format=s16le",
            "--rate=48000",
            "--channels=2",
            "--latency-msec=20",
        ])
        .stdout(Stdio::piped());
    let mut capture = Process(capture.spawn()?);
    let pcm = capture
        .0
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("Missing capture pipe"))?;
    let wolf = user(WOLF_USER)?;
    let mut playback = account_command("/usr/bin/pacat", &wolf)?;
    playback
        .env("XDG_RUNTIME_DIR", WOLF_RUN)
        .env("PULSE_SERVER", format!("unix:{WOLF_RUN}/pulse/native"))
        .args([
            "--playback",
            "--raw",
            "--format=s16le",
            "--rate=48000",
            "--channels=2",
            "--latency-msec=20",
        ])
        .arg(format!("--device=virtual_sink_{session}"))
        .stdin(Stdio::from(pcm));
    Ok((capture, Process(playback.spawn()?)))
}

fn wait() {
    std::thread::sleep(Duration::from_millis(40));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_transfers_wayland_connections_with_close_on_exec() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (display, mut compositor) = UnixStream::pair().unwrap();
        send_display(&sender, &display).unwrap();
        let mut received = receive_display(&receiver, Uid::effective().as_raw()).unwrap();
        let flags = unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        compositor.write_all(b"frame").unwrap();
        let mut payload = [0; 5];
        received.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"frame");
    }

    #[test]
    fn runner_rejects_a_display_owned_by_another_account() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (display, _compositor) = UnixStream::pair().unwrap();
        send_display(&sender, &display).unwrap();
        assert!(receive_display(&receiver, Uid::effective().as_raw().wrapping_add(1)).is_err());
    }
}
