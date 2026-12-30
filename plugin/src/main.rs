//! Официальный плагин YaJarvis «YouTube»: процесс, который говорит с ядром по JSON-RPC через stdio.
use jarvis_plugin_sdk::process::rpc::{PROTOCOL, Peer, Result};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::OnceCell;

type Callback = Arc<
    dyn Fn(String, Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result> + Send>>
        + Send
        + Sync,
>;

struct Plugin(Arc<jarvis_youtube::Youtube>);

impl Plugin {
    fn start(id: &str, peer: Peer, params: &Value) -> std::result::Result<Self, String> {
        if id != "youtube" {
            return Err(format!("Этот исполняемый файл не содержит плагин {id}"));
        }
        let services: Callback = Arc::new(move |method, params| {
            let peer = peer.clone();
            Box::pin(async move {
                let timeout = if method == "voice.brain" { 45 } else { 20 };
                peer.call(&method, params, Duration::from_secs(timeout)).await
            })
        });
        let home = || -> std::result::Result<jarvis_home_common::Host, String> {
            let data = std::env::current_dir().map_err(|error| error.to_string())?;
            Ok(jarvis_home_common::Host::new(services.clone(), data))
        };
        let _ = &services;
        let entry = Arc::new(jarvis_youtube::Youtube::new(home()?));
        if let Some(settings) = params["settings"].as_object() {
            entry.configure(settings);
        } else if let Ok(data) = std::env::current_dir()
            && let Ok(Value::Object(map)) = jarvis_home_common::load(&data.join("sponsorblock.json"))
        {
            entry.configure(&map);
        }
        entry.watch();
        Ok(Self(entry))
    }

    async fn request(&self, peer: Peer, method: &str, params: Value) -> Result {
        let _ = &peer;
        let plugin = &self.0;
        #[allow(unreachable_patterns)]
        match method {
            "music" => plugin.music(params).await,
            "volume" => Ok(plugin.volume(&params)),
            "configure" => {
                if let Some(settings) = params.as_object() {
                    plugin.configure(settings);
                }
                Ok(Value::Null)
            }
            _ => Err(format!("Плагин не поддерживает метод {method}")),
        }
    }

    async fn stop(&self) {
        self.0.stop().await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    init_logger();
    // Обходной путь aarch64+musl+seccomp (pidfd_open -> SIGSYS); см. раздел
    // «SIGSYS-обработка» ниже. На других архитектурах handler не ставится.
    #[cfg(target_arch = "aarch64")]
    install_sigsys_handler();
    let plugin = Arc::new(OnceCell::<Plugin>::new());
    let endpoint = Peer::open(
        tokio::io::stdin(),
        tokio::io::stdout(),
        Box::new(move |peer, method, params| {
            let plugin = plugin.clone();
            Box::pin(async move {
                if method == "init" {
                    if params["api"] != PROTOCOL {
                        return Err("Несовместимый API ядра".into());
                    }
                    let id = params["id"].as_str().ok_or("Нет идентификатора плагина")?;
                    plugin.get_or_try_init(|| async { Plugin::start(id, peer, &params) }).await?;
                    return Ok(json!({"api":PROTOCOL}));
                }
                let plugin = plugin.get().ok_or("Плагин ещё не запущен")?;
                if method == "shutdown" {
                    plugin.stop().await;
                    return Ok(Value::Null);
                }
                plugin.request(peer, &method, params).await
            })
        }),
    );
    endpoint.closed().await;
}

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
            || (metadata.level() == log::Level::Info && metadata.target().starts_with("jarvis_youtube"))
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("{}", record.args());
        }
    }
    fn flush(&self) {}
}

fn init_logger() {
    static LOGGER: StderrLogger = StderrLogger;
    let _ = log::set_logger(&LOGGER).map(|()| log::set_max_level(log::LevelFilter::Info));
}

// --- SIGSYS-обработка ----------------------------------------------------------
// Зиготный seccomp-фильтр Android 9 трэпит pidfd_open (syscall 434) через
// SECCOMP_RET_TRAP: tokio Pidfd::open не получает ENOSYS и роняет процесс.
// Обработчик подменяет возврат pidfd_open на -ENOSYS (как если бы syscall'а не
// было) и дампит прочие трэпнутые syscall'ы перед _exit(159). Async-signal-safe:
// только libc::write в fd 2 и стековые буферы, без аллокаций и локов.
//
// Ограничение переносимости: offsets siginfo_t/ucontext_t (si_syscall @24,
// x0 @184, pc @440) и проверка инструкции `svc` (0xD4000001) валидны только
// для aarch64/musl. Плагин собирается только под arm64, поэтому весь обходной
// путь за cfg(target_arch = "aarch64") — на других архитектурах SIGSYS-обработки
// нет (default-поведение ядра).

#[cfg(target_arch = "aarch64")]
fn write_fd2(s: &[u8]) {
    unsafe {
        libc::write(2, s.as_ptr() as *const libc::c_void, s.len());
    }
}

#[cfg(target_arch = "aarch64")]
fn write_u64_fd2(mut n: u64) {
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    if n == 0 {
        write_fd2(b"0");
        return;
    }
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    write_fd2(&buf[pos..]);
}

#[cfg(target_arch = "aarch64")]
fn write_i64_fd2(n: i64) {
    if n < 0 {
        write_fd2(b"-");
        write_u64_fd2(n.unsigned_abs());
    } else {
        write_u64_fd2(n as u64);
    }
}

#[cfg(target_arch = "aarch64")]
fn hex_dump_fd2(ptr: *const u8, len: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 520];
    let mut pos = 0;
    for i in 0..len {
        let b = unsafe { *ptr.add(i) };
        buf[pos] = HEX[(b >> 4) as usize];
        buf[pos + 1] = HEX[(b & 0xf) as usize];
        pos += 2;
    }
    buf[pos] = b'\n';
    write_fd2(&buf[..pos + 1]);
}

#[cfg(target_arch = "aarch64")]
extern "C" fn sigsys_handler(_signum: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    // aarch64 siginfo: si_code @ offset 8 (i32); _sigsys._addr @ 16; _sigsys._syscall @ 24 (i32).
    let si_syscall: libc::c_long = if info.is_null() {
        -1
    } else {
        unsafe { *((info as *const u8).add(24) as *const libc::c_int) as libc::c_long }
    };

    // pidfd_open (434): фальшивый возврат -ENOSYS + сдвиг pc за `svc`.
    // musl __syscall_ret превратит -ENOSYS в -1/errno=ENOSYS, tokio выставит
    // NO_PIDFD_SUPPORT и build_child уйдёт на SignalReaper (signalfd работает).
    //
    // Layout musl aarch64 ucontext_t: uc_mcontext @176 (после uc_flags/uc_link/
    // uc_stack/uc_sigmask + padding под 16-выравнивание); внутри mcontext_t
    // regs[0] (x0) @8 => ctx+184 (подтверждено дампом), pc @264 => ctx+440.
    if si_syscall == 434 && ctx as usize >= 0x1000 {
        let ctx_bytes = ctx as *mut u8;
        unsafe {
            *(ctx_bytes.add(184) as *mut libc::c_ulong) = (libc::ENOSYS as libc::c_ulong).wrapping_neg(); // x0 = -ENOSYS
            // Сдвиг pc за `svc`, только если pc на нём (ядро обычно уже сдвинуло).
            let pc = ctx_bytes.add(440) as *mut libc::c_ulong;
            let pc_val = *pc;
            if pc_val > 0x1000 && (pc_val as *const u32).read_unaligned() == 0xD400_0001 {
                *pc = pc_val.wrapping_add(4);
            }
        }
        return;
    }

    // Прочие трэпнутые syscall'ы: дамп и выход (старое поведение).
    write_fd2(b"DIAG-SIGSYS\n");
    if !info.is_null() {
        let info_bytes = info as *const u8;
        hex_dump_fd2(info_bytes, 48);
        let si_code = unsafe { *(info_bytes.add(8) as *const libc::c_int) };
        write_fd2(b"  si_code=");
        write_i64_fd2(si_code as i64);
        write_fd2(b" si_syscall=");
        write_i64_fd2(si_syscall as i64);
        write_fd2(b"\n");
    }
    if ctx as usize >= 0x1000 {
        write_fd2(b"DIAG-SIGSYS ctx (ucontext/pt_regs):\n");
        hex_dump_fd2(ctx as *const u8, 256);
    }
    unsafe { libc::_exit(159) };
}

#[cfg(target_arch = "aarch64")]
fn install_sigsys_handler() {
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = sigsys_handler as *const () as libc::sighandler_t;
        act.sa_flags = libc::SA_SIGINFO;
        if libc::sigaction(libc::SIGSYS, &act, std::ptr::null_mut()) == 0 {
            write_fd2(b"DIAG: sigsys handler installed\n");
        }
    }
}
