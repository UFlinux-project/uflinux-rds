//! The unprivileged login agent owns Mutter, PipeWire and GStreamer.
//! Receive tightly packed RGBA and send input over its private session socket.
use super::*;
use std::io::{ErrorKind, Read, Write};
use std::time::Instant;

pub(super) fn start(spec: &DesktopSpec, compositor: Compositor) -> Result<Started, BackendError> {
    let path = spec.runtime_dir.join("uflinux-rds-video");
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match UnixStream::connect(&path) {
            Ok(io) => break io,
            Err(e)
                if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused)
                    && Instant::now() < deadline
                    && compositor.is_alive() =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => {
                return Err(BackendError::Connect {
                    path,
                    reason: e.to_string(),
                });
            }
        }
    };
    let stream = ready(stream, spec.width, spec.height, Duration::from_secs(8))?;
    let shared = Shared::new(spec)?;
    let (tx, frames) = sync_channel(FRAME_CHANNEL_DEPTH);
    let (commands, rx) = channel();
    let state = shared.clone();
    let size = (spec.width, spec.height);
    let loop_thread = std::thread::Builder::new()
        .name("uflinux-rds-pipewire".into())
        .spawn(move || {
            let result = pump(stream, size, tx, rx, &state);
            *state.error.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(result.err().unwrap_or(BackendError::ShutDown));
        })?;
    Ok(Started {
        commands,
        frames,
        loop_thread,
        compositor,
        shared,
    })
}

fn ready(
    mut io: UnixStream,
    w: u32,
    h: u32,
    timeout: Duration,
) -> Result<UnixStream, BackendError> {
    io.set_write_timeout(Some(Duration::from_millis(250)))?;
    io.set_read_timeout(Some(timeout))?;
    let mut header = [0; 8];
    io.read_exact(&mut header)?;
    if header != [w.to_le_bytes(), h.to_le_bytes()].concat().as_slice() {
        return Err(BackendError::Capture(
            "Unexpected remote display size".into(),
        ));
    }
    io.set_read_timeout(None)?;
    Ok(io)
}

fn packet(io: &mut UnixStream, tag: u8, a: i32, b: i32) -> std::io::Result<()> {
    let mut bytes = [0; 9];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&a.to_le_bytes());
    bytes[5..].copy_from_slice(&b.to_le_bytes());
    io.write_all(&bytes)
}

fn pump(
    mut io: UnixStream,
    (mut width, mut height): (u32, u32),
    tx: SyncSender<Frame>,
    rx: Receiver<Command>,
    state: &Shared,
) -> Result<(), BackendError> {
    let mut previous = Bytes::new();
    let mut bytes = width as usize * height as usize * 4;
    let mut scratch = vec![0; bytes];
    let mut used = 0;
    let mut pending = None;
    loop {
        if let Some(frame) = pending.take() {
            match tx.try_send(frame) {
                Ok(()) => {}
                Err(TrySendError::Full(frame)) => pending = Some(frame),
                Err(TrySendError::Disconnected(_)) => return Ok(()),
            }
        }
        let mut fds = [
            libc::pollfd {
                fd: state.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: io.as_raw_fd(),
                events: if pending.is_none() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];
        // SAFETY: both descriptors and the complete two-element array live across poll.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, if pending.is_some() { 10 } else { -1 }) } < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if fds[0].revents != 0 {
            let _ = nix::unistd::read(&state.wake, &mut [0u8; 8]);
            while let Ok(command) = rx.try_recv() {
                match command {
                    Command::Shutdown => return Ok(()),
                    Command::Resize(w, h, reply) => {
                        if (w, h) == (width, height) {
                            let _ = reply.send(Ok(()));
                            continue;
                        }
                        if w == 0 || h == 0 || w > 8192 || h > 8192 || w * h > 33_554_432 {
                            let _ = reply.send(Err(BackendError::Input(
                                "Invalid virtual monitor size".into(),
                            )));
                            continue;
                        }
                        let addr = io.peer_addr()?;
                        let next = UnixStream::connect(addr.as_pathname().ok_or_else(|| {
                            BackendError::Capture("Missing session socket".into())
                        })?)?;
                        packet(&mut io, 6, w as i32, h as i32)?;
                        io = ready(next, w, h, Duration::from_millis(1800))?;
                        (width, height) = (w, h);
                        *state.size.lock().unwrap_or_else(|e| e.into_inner()) = (w, h);
                        previous = Bytes::new();
                        bytes = w as usize * h as usize * 4;
                        scratch.resize(bytes, 0);
                        pending = None;
                        used = 0;
                        fds[1].revents = 0;
                        let _ = reply.send(Ok(()));
                    }
                    Command::Keyboard(key) => {
                        if let Some(code) = key.keycode() {
                            packet(&mut io, 1, code as i32, key.state().as_u32() as i32)?;
                        }
                    }
                    Command::Pointer(event) => match event {
                        PointerEvent::Move { x, y } => packet(&mut io, 2, x.into(), y.into())?,
                        PointerEvent::MoveRelative { x, y } => packet(&mut io, 3, x, y)?,
                        PointerEvent::Button { button, pressed } => {
                            if let Some(code) = button::evdev(button) {
                                packet(&mut io, 4, code as i32, pressed as i32)?;
                            }
                        }
                        PointerEvent::Wheel { axis_x, axis_y } => {
                            if axis_y != 0 {
                                packet(&mut io, 5, 0, axis_y)?;
                            }
                            if axis_x != 0 {
                                packet(&mut io, 5, 1, axis_x)?;
                            }
                        }
                    },
                }
            }
        }
        if fds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(BackendError::Capture(
                "PipeWire producer disconnected".into(),
            ));
        }
        if fds[1].revents & libc::POLLIN == 0 {
            continue;
        }
        let n = io.read(&mut scratch[used..])?;
        if n == 0 {
            return Err(BackendError::Capture("PipeWire stream ended".into()));
        }
        used += n;
        if used != bytes {
            continue;
        }
        used = 0;
        let dirty = dirty_regions(&previous, &scratch, width, height);
        if dirty.is_empty() {
            continue;
        }
        let pixels = Bytes::from(std::mem::take(&mut scratch));
        pending = Some(Frame::new(width, height, pixels.clone(), dirty)?);
        commit_frame(&mut previous, &mut scratch, pixels, true);
        scratch.resize(bytes, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_video_and_pointer_input_share_one_connection() {
        let state = Shared::new(&DesktopSpec::new("uflinux-session", 2, 2, "/tmp/test")).unwrap();
        let (sender, receiver) = channel();
        let (tx, frames) = sync_channel(1);
        let (mut client, stream) = UnixStream::pair().unwrap();
        let worker = state.clone();
        let thread = std::thread::spawn(move || pump(stream, (2, 2), tx, receiver, &worker));
        let send = |cmd| {
            sender.send(cmd).unwrap();
            nix::unistd::write(&state.wake, &1u64.to_ne_bytes()).unwrap();
        };
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.write_all(&[1; 7]).unwrap();
        send(Command::Pointer(PointerEvent::Move { x: 124, y: 200 }));
        let mut control = [0; 9];
        client.read_exact(&mut control).unwrap();
        assert_eq!(control, [2, 124, 0, 0, 0, 200, 0, 0, 0]);
        client.write_all(&[1; 9]).unwrap();
        let frame = frames.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(frame.pixels.as_ref(), &[1; 16]);
        assert!(!frame.dirty.is_empty());
        client.write_all(&[1; 16]).unwrap();
        client.write_all(&[2; 16]).unwrap();
        let frame = frames.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(frame.pixels.as_ref(), &[2; 16]);
        send(Command::Shutdown);
        thread.join().unwrap().unwrap();
    }
}

#[test]
#[ignore = "requires a disposable UFlinux installation and UFLINUX_RDS_TRANSPORT=pipewire"]
fn headless_session() {
    use std::os::unix::fs::DirBuilderExt;
    assert_eq!(
        std::env::var("UFLINUX_RDS_TRANSPORT").as_deref(),
        Ok("pipewire")
    );
    let runtime = std::env::temp_dir().join(format!("uflinux-rds-test-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&runtime)
        .unwrap();
    let mut desktop =
        DesktopBackend::spawn(DesktopSpec::new("uflinux-session", 1280, 720, &runtime)).unwrap();
    let frame = desktop
        .next_frame(Duration::from_secs(8))
        .unwrap()
        .expect("initial PipeWire frame");
    assert_eq!(frame.pixels.len(), 1280 * 720 * 4);
    desktop
        .inject_pointer(PointerEvent::Move { x: 140, y: 190 })
        .unwrap();
    desktop.resize(1024, 768).unwrap();
    let mut resized = false;
    for _ in 0..4 {
        if let Some(frame) = desktop.next_frame(Duration::from_secs(2)).unwrap()
            && (frame.width, frame.height) == (1024, 768)
        {
            resized = true;
            break;
        }
    }
    assert!(resized);
    desktop.shutdown().unwrap();
    assert!(!runtime.exists());
}
