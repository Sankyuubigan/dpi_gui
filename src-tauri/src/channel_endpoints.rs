// Защита доменов самих прокси-узлов от scoped/global winws.
// Это транспортное исключение, а НЕ выборка сайтов в канал: VPN/прокси-узлы
// должны получать неповреждённые ClientHello, чтобы работал сам канал.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Дефолтный таймаут чтения ответа демона (мс): быстрые CRUD-вызовы.
const DEFAULT_READ_TIMEOUT_MS: u64 = 4000;
/// Живой тест одного канала: пробы ютуб/гео/скорость идут десятками секунд.
const TEST_ONE_TIMEOUT_MS: u64 = 300_000;
/// Тест всех каналов: демон идёт по реестру последовательно.
const TEST_ALL_TIMEOUT_MS: u64 = 1_800_000;
/// «Починить систему»: снос чужих mihomo + сброс fakeip/DNS.
const FIX_SYSTEM_TIMEOUT_MS: u64 = 120_000;
/// Разовая проба группы стран (`/group/{name}/delay`).
const PROBE_TIMEOUT_MS: u64 = 60_000;

/// Извлекает домены прокси-нод из текста yaml-конфига (ключи server/sni/
/// server-name/servername). IP-адреса и плейсхолдеры пропускаются: hostlist
/// winws — доменный. Строчный проход вместо полного парсинга yaml: платные
/// подписки бывают любыми, и ломать их парсером недопустимо.
pub fn node_domains_from_yaml(text: &str) -> Vec<String> {
    const KEYS: [&str; 4] = ["server", "sni", "server-name", "servername"];
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let Some(colon) = t.find(':') else { continue };
        let key = t[..colon].trim().to_lowercase();
        if !KEYS.contains(&key.as_str()) {
            continue;
        }
        let val = t[colon + 1..].trim().trim_matches(['"', '\'']).to_lowercase();
        if val.is_empty() || val.starts_with("__") || val.contains('$') {
            continue;
        }
        // host:port → срезаем порт
        let host = val.rsplit_once(':').map_or(val.as_str(), |(h, _)| h);
        if host.is_empty() || IpAddr::from_str(host).is_ok() {
            continue;
        }
        if !out.iter().any(|d| d == host) {
            out.push(host.to_string());
        }
    }
    out
}


/// Домены нод из ответа демона `GET /api/endpoints` (JSON).
/// IP и плейсхолдеры пропускаются: `channel-exclude.txt` — доменный список.
pub fn node_domains_from_endpoints_json(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(arr) = v.get("endpoints").and_then(|e| e.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        let Some(host) = item.get("host").and_then(|h| h.as_str()) else {
            continue;
        };
        let host = host.trim().trim_matches(['"', '\'']).to_lowercase();
        if host.is_empty()
            || host.starts_with("__")
            || host.contains('$')
            || host.contains('{')
            || host == "127.0.0.1"
            || host == "localhost"
            || host == "::1"
            || IpAddr::from_str(&host).is_ok()
        {
            continue;
        }
        if !out.iter().any(|d| d == &host) {
            out.push(host);
        }
    }
    out
}

/// Папка данных демона `proxy-channels-daemon.exe` — SSOT каналов.
/// `%LOCALAPPDATA%\proxy-channels`; `PROXY_CHANNELS_DATA_DIR` — оверрайд для
/// тестов и дев-стендов.
pub fn daemon_data_dir() -> Result<PathBuf, String> {
    if let Ok(custom) = std::env::var("PROXY_CHANNELS_DATA_DIR") {
        if !custom.is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    dirs::data_local_dir()
        .map(|base| base.join("proxy-channels"))
        .ok_or_else(|| "не удалось определить LOCALAPPDATA".to_string())
}

/// Устаревшая папка данных ProxyHydra (`%LOCALAPPDATA%\DPI_GUI\proxy`) —
/// источник однократной миграции в папку демона.
pub fn legacy_proxy_dir() -> Result<PathBuf, String> {
    dirs::data_local_dir()
        .map(|base| base.join("DPI_GUI").join("proxy"))
        .ok_or_else(|| "не удалось определить LOCALAPPDATA".to_string())
}
 
// ===================== ensure_daemon: сам поднимаем демон =====================
// Инцидент 28.12: ProxyHydra стал тонким клиентом `proxy-channels-daemon.exe`,
// но никто его не запускал — после перезагрузки/сборки ни один канал не
// включался («connection timed out» в логе). Демон поднимаем сами: при старте
// приложения и лениво перед первой командой канала. Де-элевация через
// explorer.exe — как в plugin-proxy-channels (демон обязан жить в medium IL,
// иначе он наследует admin-токен elevated-хоста).
 
/// Порт демона по умолчанию (SSOT с crates/daemon/src/main.rs).
const DAEMON_DEFAULT_PORT: u16 = 20141;
/// Имя бинаря демона.
#[cfg(windows)]
const DAEMON_EXE_NAME: &str = "proxy-channels-daemon.exe";
#[cfg(not(windows))]
const DAEMON_EXE_NAME: &str = "proxy-channels-daemon";
/// Минимальный интервал между попытками поднять демон (защита от шторма).
const ENSURE_THROTTLE: std::time::Duration = std::time::Duration::from_secs(5);
/// Сколько ждём готовности демона после запуска.
const ENSURE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Шаг опроса готовности.
const ENSURE_POLL: std::time::Duration = std::time::Duration::from_millis(200);
 
/// Живой демон? `server.json` читается, `/api/health` отвечает ok.
pub fn daemon_alive() -> bool {
    DaemonClient::open()
        .and_then(|c| c.health())
        .map(|h| h.get("ok").and_then(|v| v.as_bool()).unwrap_or(false))
        .unwrap_or(false)
}
 
/// Порт для запуска демона: из живого `server.json` (переживаем рестарт на
/// том же порту), иначе дефолт.
fn daemon_start_port() -> u16 {
    fs::read_to_string(daemon_data_dir().unwrap_or_default().join("server.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("port").and_then(|p| p.as_u64()))
        .filter(|p| *p > 0 && *p <= u16::MAX as u64)
        .map(|p| p as u16)
        .unwrap_or(DAEMON_DEFAULT_PORT)
}
 
/// Поиск бинаря демона: (a) рядом с текущим exe (+bin/, +родитель),
/// (b) `%LOCALAPPDATA%\proxy-channels\bin`, (c) PATH.
fn find_daemon_exe() -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(DAEMON_EXE_NAME));
            candidates.push(dir.join("bin").join(DAEMON_EXE_NAME));
            candidates.push(dir.join("..").join(DAEMON_EXE_NAME));
        }
    }
    if let Ok(dir) = daemon_data_dir() {
        candidates.push(dir.join("bin").join(DAEMON_EXE_NAME));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    // PATH — последний резерв.
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let c = dir.join(DAEMON_EXE_NAME);
            if c.is_file() {
                return Ok(c);
            }
        }
    }
    Err("демон каналов не запущен: proxy-channels-daemon.exe не найден (искал рядом с ProxyHydra, в %LOCALAPPDATA%\\proxy-channels\\bin, в PATH)".to_string())
}
 
/// Elevated ли наш процесс (для де-элевации запуска демона).
#[cfg(windows)]
fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok: HANDLE = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut elev as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(tok);
        ok != 0 && elev.TokenIsElevated != 0
    }
}
#[cfg(not(windows))]
fn is_elevated() -> bool {
    false
}
 
/// Запуск бинаря демона. Elevated-хост → через `explorer.exe` (medium IL,
/// аргументы через env — explorer не передаёт argv). Иначе напрямую,
/// CREATE_NO_WINDOW.
fn spawn_daemon_process(exe: &Path, data_dir: &Path, port: u16) -> Result<(), String> {
    let _ = fs::create_dir_all(data_dir);
    log::info!(
        "[Канал] поднимаю демон каналов {} (port={}, elevated_host={})",
        exe.display(),
        port,
        is_elevated()
    );
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        // Тестовый шов: explorer.exe НЕ пробрасывает env-переменные (демон
        // стартует с дефолтными data_dir/портом), поэтому изолированный
        // живой тест (temp data_dir + порт 20941) форсирует прямой запуск.
        // В проде переменная не задаётся — де-элевация работает как в
        // plugin-proxy-channels.
        let force_direct = std::env::var_os("PROXY_CHANNELS_DAEMON_NO_DELEVATE").is_some();
        if is_elevated() && !force_direct {
            let mut cmd = std::process::Command::new("explorer.exe");
            cmd.arg(exe);
            cmd.env("HYDRA_CHANNELS_DATA_DIR", data_dir);
            cmd.env("HYDRA_CHANNELS_PORT", port.to_string());
            return cmd
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("explorer.exe де-элевация демона: {e}"));
        }
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--data-dir").arg(data_dir);
        cmd.arg("--port").arg(port.to_string());
        cmd.creation_flags(CREATE_NO_WINDOW);
        return cmd
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("запуск {}: {e}", exe.display()));
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--data-dir").arg(data_dir);
        cmd.arg("--port").arg(port.to_string());
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("запуск {}: {e}", exe.display()))
    }
}
 
/// Кэш последней неудачной попытки (Instant + ошибка): живой демон проверяется
/// всегда, троттлится только повторный spawn.
static ENSURE_LAST: std::sync::Mutex<Option<(std::time::Instant, String)>> =
    std::sync::Mutex::new(None);
 
/// Гарантирует живой демон: проверяет здоровье, при необходимости находит
/// бинарь, запускает и ждёт готовности (до 10 с, шаг 200 мс). Повторные
/// попытки поднятия — не чаще раза в 5 с (живой демон — всегда Ok без
/// троттлинга, чтобы не ломал тесты с мок-демоном).
pub fn ensure_daemon() -> Result<(), String> {
    if daemon_alive() {
        return Ok(());
    }
    {
        let mut last = ENSURE_LAST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((ts, err)) = last.as_ref() {
            if ts.elapsed() < ENSURE_THROTTLE {
                return Err(err.clone());
            }
        }
    }
    let data_dir = daemon_data_dir()?;
    let exe = match find_daemon_exe() {
        Ok(p) => p,
        Err(e) => {
            *ENSURE_LAST
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), e.clone()));
            return Err(e);
        }
    };
    let port = daemon_start_port();
    if let Err(e) = spawn_daemon_process(&exe, &data_dir, port) {
        *ENSURE_LAST
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), e.clone()));
        return Err(e);
    }
    let deadline = std::time::Instant::now() + ENSURE_WAIT;
    loop {
        if daemon_alive() {
            log::info!(
                "[Канал] демон каналов поднят: {} (port={})",
                exe.display(),
                port
            );
            *ENSURE_LAST
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let e = format!(
                "демон каналов не поднялся за {} мс после запуска {} (port={}; проверь логи демона)",
                ENSURE_WAIT.as_millis(),
                exe.display(),
                port
            );
            *ENSURE_LAST
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((std::time::Instant::now(), e.clone()));
            return Err(e);
        }
        std::thread::sleep(ENSURE_POLL);
    }
}
 
/// ensure_daemon для старта приложения: результат — в лог (владелец видит
/// причину в proxyhydra.log, а не «connection timed out» постфактум).
pub fn ensure_daemon_logged() {
    match ensure_daemon() {
        Ok(()) => log::info!("[Канал] демон каналов доступен при старте"),
        Err(e) => log::warn!("[Канал] демон каналов не поднят при старте: {e}"),
    }
}
 

/// Клиент локального демона: `Authorization: Bearer <control.token>` + строгий
/// Host/Origin (демон отвечает 401/403 на чужой Host или без токена).
#[derive(Debug, Clone)]
pub struct DaemonClient {
    port: u16,
    token: String,
}

impl DaemonClient {
    /// Читает `server.json` (port) и `control.token` из папки данных демона.
    pub fn from_data_dir(dir: &Path) -> Result<Self, String> {
        let server = fs::read_to_string(dir.join("server.json"))
            .map_err(|e| format!("server.json не прочитан ({}): {e}", dir.display()))?;
        let rec: serde_json::Value =
            serde_json::from_str(&server).map_err(|e| format!("server.json: {e}"))?;
        let port = rec
            .get("port")
            .and_then(|p| p.as_u64())
            .filter(|p| *p > 0 && *p <= u16::MAX as u64)
            .ok_or_else(|| "server.json: нет корректного port".to_string())? as u16;
        let token = fs::read_to_string(dir.join("control.token"))
            .map_err(|e| format!("control.token не прочитан: {e}"))?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err("control.token пуст".into());
        }
        Ok(Self { port, token })
    }

    /// Клиент по штатной папке данных демона.
    pub fn open() -> Result<Self, String> {
        Self::from_data_dir(&daemon_data_dir()?)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Один запрос к демону. Возвращает разобранный JSON (пустое тело → Null).
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        self.request_t(method, path, body, DEFAULT_READ_TIMEOUT_MS)
    }

    /// То же, но с явным таймаутом чтения: живой тест каналов и пробы идут
    /// десятками секунд/минутами, дефолтные 4 с их бы обрывали.
    pub fn request_t(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        timeout_ms: u64,
    ) -> Result<serde_json::Value, String> {
        let text = self.raw_request_t(method, path, body, timeout_ms)?;
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| format!("{method} {path}: ответ демона не JSON: {e}"))
    }

    fn raw_request_t(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        timeout_ms: u64,
    ) -> Result<String, String> {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let payload = match body {
            Some(v) => serde_json::to_string(v)
                .map_err(|e| format!("{method} {path}: тело не сериализуется: {e}"))?,
            None => String::new(),
        };
        let mut stream = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(700),
        )
        .map_err(|e| format!("демон 127.0.0.1:{} недоступен: {e}", self.port))?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(5000)));

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{p}\r\nAuthorization: Bearer {t}\r\nAccept: application/json\r\nConnection: close\r\n",
            p = self.port,
            t = self.token
        );
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("{method} {path}: запрос не отправлен: {e}"))?;

        let mut raw: Vec<u8> = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("{method} {path}: ответ не прочитан: {e}"))?;
        let (status, body_bytes) = parse_http_response(&raw)?;
        let text = String::from_utf8_lossy(&body_bytes).to_string();
        if !(200..300).contains(&status) {
            return Err(format!(
                "{method} {path}: демон ответил {status}: {}",
                error_message_from_body(&text)
            ));
        }
        Ok(text)
    }

    // ── Типизированные вызовы по роутам демона ────────────────────────────

    pub fn health(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/health", None)
    }

    /// Полное публичное состояние: реестр каналов + живой статус.
    pub fn state(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/state", None)
    }

    /// Живые каналы с портами (для PAC и перехвата).
    pub fn channels(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/channels", None)
    }

    pub fn create_channel(&self, spec: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/channels/create", Some(spec))
    }

    pub fn set_port(&self, id: &str, port: u16) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/port", path_segment(id)),
            Some(&serde_json::json!({ "port": port })),
        )
    }

    pub fn start_channel(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/channels/{}/start", path_segment(id)),
            None,
        )
    }

    pub fn stop_channel(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/channels/{}/stop", path_segment(id)),
            None,
        )
    }

    pub fn set_members(&self, id: &str, members: &[String]) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/members", path_segment(id)),
            Some(&serde_json::json!({ "members": members })),
        )
    }

    /// `POST /api/channels/reload` — перечитать `channels.json` с диска в живой
    /// реестр демона (нужно после внешней правки файла).
    pub fn reload_registry(&self) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/channels/reload", None)
    }

    pub fn rename_channel(&self, id: &str, name: &str) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/rename", path_segment(id)),
            Some(&serde_json::json!({ "name": name })),
        )
    }

    pub fn delete_channel(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "DELETE",
            &format!("/api/channels/{}", path_segment(id)),
            None,
        )
    }

    pub fn bind_config(
        &self,
        id: &str,
        key: &str,
        value: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/bind_config", path_segment(id)),
            Some(&serde_json::json!({ "key": key, "value": value })),
        )
    }

    pub fn set_intercept(&self, id: &str, on: bool) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/intercept", path_segment(id)),
            Some(&serde_json::json!({ "on": on })),
        )
    }

    pub fn set_pac_on(&self, id: &str, on: bool) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/channels/{}/pac", path_segment(id)),
            Some(&serde_json::json!({ "on": on })),
        )
    }

    /// `PUT /api/channels/pac` с телом `{"id": "..."}`: пустой id — выключить PAC.
    pub fn set_pac_id(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            "/api/channels/pac",
            Some(&serde_json::json!({ "id": id })),
        )
    }

    pub fn test_channel(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request_t(
            "POST",
            &format!("/api/channels/{}/test", path_segment(id)),
            None,
            TEST_ONE_TIMEOUT_MS,
        )
    }

    pub fn test_all(&self) -> Result<serde_json::Value, String> {
        self.request_t("POST", "/api/channels/test_all", None, TEST_ALL_TIMEOUT_MS)
    }

    pub fn fix_system(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request_t(
            "POST",
            &format!("/api/channels/{}/fix_system", path_segment(id)),
            None,
            FIX_SYSTEM_TIMEOUT_MS,
        )
    }

    pub fn paid_create(
        &self,
        id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/paid/{}/create", path_segment(id)),
            Some(body),
        )
    }

    pub fn paid_replace(
        &self,
        id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/paid/{}/replace", path_segment(id)),
            Some(body),
        )
    }

    pub fn paid_refresh(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/paid/{}/refresh", path_segment(id)),
            None,
        )
    }

    /// Домены нод активных каналов (SSOT для `channel-exclude.txt`).
    pub fn endpoints(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/endpoints", None)
    }

    pub fn drain_status(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/drain", None)
    }

    pub fn drain_start(&self, reason: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            "/api/drain",
            Some(&serde_json::json!({ "reason": reason })),
        )
    }

    pub fn drain_cancel(&self) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/drain/cancel", None)
    }

    pub fn settings(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/settings", None)
    }

    pub fn put_settings(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.request("PUT", "/api/settings", Some(body))
    }

    pub fn stability(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/stability", None)
    }

    pub fn stability_one(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "GET",
            &format!("/api/stability/{}", path_segment(id)),
            None,
        )
    }

    pub fn stability_reset(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "DELETE",
            &format!("/api/stability/{}", path_segment(id)),
            None,
        )
    }

    pub fn stability_probe(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/stability/{}/probe", path_segment(id)),
            None,
        )
    }

    pub fn stability_udp_probe(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/stability/{}/udp_probe", path_segment(id)),
            None,
        )
    }

    pub fn node_stability(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/node_stability", None)
    }

    pub fn node_stability_one(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "GET",
            &format!("/api/node_stability/{}", path_segment(id)),
            None,
        )
    }

    pub fn node_stability_reset(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "DELETE",
            &format!("/api/node_stability/{}", path_segment(id)),
            None,
        )
    }

    pub fn node_stability_refresh(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/node_stability/{}/refresh", path_segment(id)),
            None,
        )
    }

    pub fn paid_countries(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "GET",
            &format!("/api/paid/{}/countries", path_segment(id)),
            None,
        )
    }

    pub fn paid_countries_select(
        &self,
        id: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.request(
            "PUT",
            &format!("/api/paid/{}/countries", path_segment(id)),
            Some(body),
        )
    }

    pub fn paid_countries_probe(&self, id: &str, name: &str) -> Result<serde_json::Value, String> {
        self.request_t(
            "POST",
            &format!("/api/paid/{}/countries/probe", path_segment(id)),
            Some(&serde_json::json!({ "name": name })),
            PROBE_TIMEOUT_MS,
        )
    }

    pub fn guards(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/guards", None)
    }

    pub fn guard_check_all(&self) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/guards/check", None)
    }

    pub fn guard_check(&self, id: &str) -> Result<serde_json::Value, String> {
        self.request(
            "POST",
            &format!("/api/guards/{}/check", path_segment(id)),
            None,
        )
    }

    pub fn awg_status(&self) -> Result<serde_json::Value, String> {
        self.request("GET", "/api/awg/status", None)
    }

    pub fn awg_register(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/awg/register", Some(body))
    }

    pub fn awg_scan(&self, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/awg/scan", Some(body))
    }

    pub fn shutdown(&self) -> Result<serde_json::Value, String> {
        self.request("POST", "/api/shutdown", None)
    }
}

/// Сегмент пути: id канала может прийти из пользовательского имени, поэтому
/// всё, кроме unreserved-символов RFC 3986, кодируется процентами.
fn path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Разбор HTTP-ответа: статус + тело (Content-Length либо chunked).
fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "ответ демона без заголовков".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = &raw[split + 4..];
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("ответ демона без статуса: {}", status_line.trim()))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key == "content-length" {
            content_length = value.parse().ok();
        }
        if key == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let body = if chunked {
        decode_chunked(body).ok_or_else(|| "ответ демона: битый chunked".to_string())?
    } else if let Some(len) = content_length {
        body[..len.min(body.len())].to_vec()
    } else {
        body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let pos = body.windows(2).position(|w| w == b"\r\n")?;
        let size_line = String::from_utf8_lossy(&body[..pos]).to_string();
        let size_hex = size_line.split(';').next()?.trim().to_string();
        let size = usize::from_str_radix(&size_hex, 16).ok()?;
        body = &body[pos + 2..];
        if size == 0 {
            return Some(out);
        }
        if body.len() < size {
            return None;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
}

fn error_message_from_body(text: &str) -> String {
    let short: String = text.trim().chars().take(200).collect();
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(v) => v
            .get("error")
            .and_then(|e| e.as_str())
            .map(|s| s.to_string())
            .unwrap_or(short),
        Err(_) => short,
    }
}

/// Домены нод активных каналов — СТРОГО из `GET /api/endpoints` демона.
/// Локальный фолбэк по `instance.yaml` убран: владелец каналов один — демон.
pub fn daemon_node_domains() -> Result<Vec<String>, String> {
    let client = DaemonClient::open()?;
    let body = client.endpoints()?.to_string();
    Ok(node_domains_from_endpoints_json(&body))
}

pub fn write_channel_exclude(domains: &[String]) -> Result<usize, String> {
    let path = crate::config::get_app_dir()
        .join("lists")
        .join("defaults")
        .join("channel-exclude.txt");
    write_channel_exclude_to(&path, domains)
}

fn write_channel_exclude_to(path: &Path, domains: &[String]) -> Result<usize, String> {
    let mut body = String::from(
        "# Генерируется channel_endpoints.rs из активных конфигов — НЕ РЕДАКТИРОВАТЬ.\n",
    );
    for domain in domains {
        body.push_str(domain);
        body.push('\n');
    }
    fs::write(path, body).map_err(|e| format!("channel-exclude.txt не пишется: {e}"))?;
    Ok(domains.len())
}

// ─────────────────────── Миграция личных данных ───────────────────────
//
// Зеркало контракта `proxy-channels-core::state::migrate_from_legacy`:
// тот же marker `.migrated-from-dpi-gui` со строкой `schema=2`, тот же
// бэкап-каталог `migration-backup-from-dpi-gui`, те же списки файлов.
// Кто из двух процессов (демон или ProxyHydra) придёт первым — тот и перенесёт,
// второй видит marker и ничего не делает. Оригиналы НЕ удаляются и НЕ меняются,
// существующие файлы в приёмнике НЕ перезаписываются.

/// Версия схемы миграции в marker-файле (общая с демоном).
const MIGRATION_SCHEMA: &str = "schema=2";
const MIGRATION_MARKER: &str = ".migrated-from-dpi-gui";
const MIGRATION_BACKUP_DIR: &str = "migration-backup-from-dpi-gui";

/// Файлы, которые переносим (личные данные пользователя).
const MIGRATED_FILES: [&str; 13] = [
    "channels.json",
    "paid_profiles.json",
    "paid_profiles.yaml",
    "paid_source.yaml",
    "proxy.yaml",
    "reserve_template.yaml",
    "wg_creds.json",
    "app_routes.json",
    "warp_profile.yaml",
    "awg_profile.yaml",
    "pawg_profile.yaml",
    "psiphon_profile.yaml",
    "reserve_profile.yaml",
];

/// Каталоги с личными конфигами (переносятся целиком, если есть).
const MIGRATED_DIRS: [&str; 5] = ["paid", "paid_profiles", "paid_channels", "warp", "wg"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub migrated: bool,
    pub copied_files: Vec<String>,
    pub copied_dirs: Vec<String>,
    pub backup_dir: Option<String>,
    pub skipped_reason: Option<String>,
}

impl MigrationReport {
    fn noop(reason: &str) -> Self {
        Self {
            migrated: false,
            skipped_reason: Some(reason.to_string()),
            ..Self::default()
        }
    }
}

/// Однократная миграция личных данных из `%LOCALAPPDATA%\DPI_GUI\proxy`
/// в папку демона `%LOCALAPPDATA%\proxy-channels`. Идемпотентна.
pub fn migrate_legacy_data() -> Result<MigrationReport, String> {
    let legacy = legacy_proxy_dir()?;
    let dest = daemon_data_dir()?;
    migrate_from_legacy(&legacy, &dest)
}

/// Идемпотентная миграция: копирует только недостающее, оригиналы не трогает.
pub fn migrate_from_legacy(legacy: &Path, dest: &Path) -> Result<MigrationReport, String> {
    if !legacy.is_dir() {
        return Ok(MigrationReport::noop("legacy dir не найден"));
    }
    fs::create_dir_all(dest).map_err(|e| format!("создание {}: {e}", dest.display()))?;
    let marker = dest.join(MIGRATION_MARKER);
    if let Ok(m) = fs::read_to_string(&marker) {
        if m.lines().any(|l| l.trim() == MIGRATION_SCHEMA) {
            return Ok(MigrationReport::noop("миграция уже выполнена"));
        }
    }

    let mut to_copy_files: Vec<String> = Vec::new();
    for name in MIGRATED_FILES {
        if legacy.join(name).is_file() && !dest.join(name).exists() {
            to_copy_files.push(name.to_string());
        }
    }
    let mut to_copy_dirs: Vec<String> = Vec::new();
    for name in MIGRATED_DIRS {
        if legacy.join(name).is_dir() && !dest.join(name).exists() {
            to_copy_dirs.push(name.to_string());
        }
    }
    if to_copy_files.is_empty() && to_copy_dirs.is_empty() {
        fs::write(&marker, format!("{MIGRATION_SCHEMA}\nnothing to migrate\n"))
            .map_err(|e| format!("marker {}: {e}", marker.display()))?;
        return Ok(MigrationReport::noop("нечего переносить"));
    }

    let backup_root = dest.join(MIGRATION_BACKUP_DIR);
    let mut copied_files = Vec::new();
    let mut copied_dirs = Vec::new();
    for name in &to_copy_files {
        copy_with_backup(
            &legacy.join(name),
            &dest.join(name),
            &backup_root.join(name),
        )?;
        copied_files.push(name.clone());
    }
    for name in &to_copy_dirs {
        copy_tree_with_backup(
            &legacy.join(name),
            &dest.join(name),
            &backup_root.join(name),
        )?;
        copied_dirs.push(name.clone());
    }

    // Marker пишем последним: обрыв миграции безопасно повторится с дозаполнением.
    let stamp = format!(
        "{MIGRATION_SCHEMA}\ncopied_files={}\ncopied_dirs={}\n",
        copied_files.len(),
        copied_dirs.len()
    );
    fs::write(&marker, stamp).map_err(|e| format!("marker {}: {e}", marker.display()))?;

    Ok(MigrationReport {
        migrated: true,
        copied_files,
        copied_dirs,
        backup_dir: Some(backup_root.to_string_lossy().to_string()),
        skipped_reason: None,
    })
}

fn copy_with_backup(src: &Path, dst: &Path, backup: &Path) -> Result<(), String> {
    for dir in [dst.parent(), backup.parent()].into_iter().flatten() {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    fs::copy(src, backup).map_err(|e| format!("backup {}: {e}", src.display()))?;
    fs::copy(src, dst)
        .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    Ok(())
}

fn copy_tree_with_backup(src: &Path, dst: &Path, backup: &Path) -> Result<(), String> {
    fs::create_dir_all(backup).map_err(|e| format!("mkdir {}: {e}", backup.display()))?;
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        let from = entry.path();
        let name = entry.file_name();
        let to = dst.join(&name);
        let bak = backup.join(&name);
        if from.is_dir() {
            copy_tree_with_backup(&from, &to, &bak)?;
        } else if !to.exists() {
            copy_with_backup(&from, &to, &bak)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_domains_skip_ips_and_placeholders() {
        let yaml = "proxies:\n  - name: a\n    server: node.example.com\n  - name: b\n    server: 1.2.3.4\n  - name: c\n    server: \"__PRIVATE__\"\n    sni: cdn.example.org\n    server-name: reality.name.net\n    servername: 'Quoted.Host'\n    server: host:8443\n";
        assert_eq!(
            node_domains_from_yaml(yaml),
            ["node.example.com", "cdn.example.org", "reality.name.net", "quoted.host", "host"]
        );
    }

    #[test]
    fn exclude_contains_only_supplied_node_domains() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/channel-endpoint-tests");
        fs::create_dir_all(&dir).expect("каталог тестов создаётся");
        let path = dir.join("channel-exclude.txt");
        let domains = vec![String::from("node.example.com")];
        assert_eq!(write_channel_exclude_to(&path, &domains), Ok(1));
        let text = fs::read_to_string(&path).expect("тестовый exclude читается");
        assert_eq!(
            text,
            "# Генерируется channel_endpoints.rs из активных конфигов — НЕ РЕДАКТИРОВАТЬ.\nnode.example.com\n"
        );
    }

    #[test]
    fn endpoints_json_keeps_only_public_domains() {
        let body = r#"{"endpoints":[
            {"host":"Node.Example.com","port":443},
            {"host":"203.0.113.10","port":443},
            {"host":"__PRIVATE__","port":443},
            {"host":"127.0.0.1","port":7904},
            {"host":"node.example.com","port":8443}
        ]}"#;
        assert_eq!(
            node_domains_from_endpoints_json(body),
            vec!["node.example.com".to_string()]
        );
        assert!(node_domains_from_endpoints_json("not json").is_empty());
    }

    #[test]
    fn http_response_parses_content_length_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 9\r\n\r\n{\"ok\":1}";
        let (status, body) = parse_http_response(raw).expect("ответ разбирается");
        assert_eq!(status, 200);
        assert_eq!(body, b"{\"ok\":1}");

        let raw = b"HTTP/1.1 403 Forbidden\r\ntransfer-encoding: chunked\r\n\r\n5\r\n{\"err\r\n8\r\n\":\"nope\"\r\n1\r\n}\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(raw).expect("chunked разбирается");
        assert_eq!(status, 403);
        assert_eq!(String::from_utf8_lossy(&body), "{\"err\":\"nope\"}");
    }

    #[test]
    fn error_body_prefers_json_error_field() {
        assert_eq!(
            error_message_from_body("{\"error\":\"unauthorized\"}"),
            "unauthorized"
        );
        assert_eq!(error_message_from_body("plain text"), "plain text");
    }

    #[test]
    fn path_segment_escapes_user_names() {
        assert_eq!(path_segment("paid"), "paid");
        assert_eq!(path_segment("cell 1/2"), "cell%201%2F2");
    }

    /// Живой прогон (гейт ТЗ, инцидент 28.12) — ИЗОЛИРОВАННЫЙ: боевой демон
    /// (порт 20141) и боевой `%LOCALAPPDATA%\proxy-channels` НЕ трогаются.
    /// Запуск: `cargo test --bins live_ensure_daemon -- --ignored --nocapture`
    /// (proxy-channels-daemon.exe должен быть в PATH, напр.
    /// D:\Programs\cargo-target\release).
    /// Тест создаёт `temp/live/data`, кладёт туда `server.json` с портом 20941,
    /// ставит `PROXY_CHANNELS_DATA_DIR` на эту папку, поднимает демон через
    /// `ensure_daemon()`, проверяет `/api/health` => ok:true и гасит ТОЛЬКО
    /// свой процесс по pid из `temp/live/data/server.json` (не по имени образа).
    #[test]
    #[ignore = "живой прогон: поднимает изолированный демон на temp-порту 20941"]
    fn live_ensure_daemon_spawns_real_daemon() {
        struct L;
        impl log::Log for L {
            fn enabled(&self, m: &log::Metadata) -> bool {
                m.level() <= log::Level::Info
            }
            fn log(&self, r: &log::Record) {
                if self.enabled(r.metadata()) {
                    eprintln!("[{}] {}", r.level(), r.args());
                }
            }
            fn flush(&self) {}
        }
        static LOGGER: L = L;
        let _ = log::set_logger(&LOGGER);
        log::set_max_level(log::LevelFilter::Info);

        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("temp")
            .join("live");
        let data_dir = root.join("data");
        let _ = fs::remove_dir_all(&data_dir);
        fs::create_dir_all(&data_dir).expect("temp/live/data создаётся");
        // Изолированный порт 20941 (не боевой 20141) — daemon_start_port()
        // возьмёт его из server.json копии.
        fs::write(
            data_dir.join("server.json"),
            r#"{"pid":0,"port":20941}"#,
        )
        .expect("server.json копии");
        std::env::set_var("PROXY_CHANNELS_DATA_DIR", &data_dir);
        // explorer.exe не пробрасывает env — для изолированного порта/папки
        // форсируем прямой запуск (тестовый шов, в проде не задаётся).
        std::env::set_var("PROXY_CHANNELS_DAEMON_NO_DELEVATE", "1");
        // Важно: изолированный демон НЕ должен поднимать enabled-каналы
        // (mihomo занял бы боевые порты 6546/7897, которые держит демон владельца).
        // Демон читает PROXY_CHANNELS_NO_RESTORE (см. crates/daemon/src/main.rs).
        std::env::set_var("PROXY_CHANNELS_NO_RESTORE", "1");

        assert!(
            find_daemon_exe().is_ok(),
            "proxy-channels-daemon.exe должен быть в PATH (напр. D:\\Programs\\cargo-target\\release)"
        );
        assert!(
            !daemon_alive(),
            "изолированный порт 20941 должен быть свободен до старта"
        );

        ensure_daemon().expect("ensure_daemon должен поднять изолированный демон");
        assert!(daemon_alive(), "демон должен быть жив после ensure_daemon");
        let client = DaemonClient::open().expect("клиент к поднятому демону");
        let health = client.health().expect("GET /api/health");
        assert_eq!(
            health.get("ok").and_then(|v| v.as_bool()),
            Some(true),
            "health должен отвечать ok:true, получено: {health}"
        );

        // pid своего демона — из server.json копии; гасим ТОЛЬКО его.
        let srv: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(data_dir.join("server.json")).expect("server.json демона"),
        )
        .expect("server.json — json");
        let pid = srv
            .get("pid")
            .and_then(|v| v.as_u64())
            .expect("pid в server.json");
        let port = srv
            .get("port")
            .and_then(|v| v.as_u64())
            .expect("port в server.json");
        assert_eq!(port, 20941, "демон должен слушать изолированный порт");
        eprintln!("LIVE OK: изолированный демон pid={pid} port={port}, /api/health => {health}");

        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output();
        for _ in 0..25 {
            if !daemon_alive() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert!(!daemon_alive(), "изолированный демон должен быть погашен");
    }

    /// Инцидент 28.12: если бинарь демона не нашёлся — ошибка обязана быть
    /// человеческой (где искали), а не «connection timed out».
    #[test]
    fn find_daemon_exe_reports_human_error_when_missing() {
        match find_daemon_exe() {
            Ok(path) => {
                // На машине владельца демон может лежать в PATH — тогда
                // проверяем только имя найденного бинаря.
                assert_eq!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some(DAEMON_EXE_NAME),
                    "найден не тот бинарь: {}",
                    path.display()
                );
            }
            Err(e) => {
                assert!(e.contains("не найден"), "нет причины: {e}");
                assert!(e.contains("%LOCALAPPDATA%"), "нет мест поиска: {e}");
                assert!(e.contains("PATH"), "нет мест поиска: {e}");
            }
        }
    }

    #[test]
    fn migration_is_idempotent_and_keeps_originals() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/migration-tests/legacy-keep");
        let _ = fs::remove_dir_all(&root);
        let legacy = root.join("DPI_GUI/proxy");
        let dest = root.join("proxy-channels");
        fs::create_dir_all(legacy.join("paid")).expect("legacy создаётся");
        fs::write(legacy.join("channels.json"), b"{\"instances\":[]}").expect("channels");
        fs::write(legacy.join("paid/node.yaml"), b"proxies: []").expect("node.yaml");

        let first = migrate_from_legacy(&legacy, &dest).expect("миграция 1");
        assert!(first.migrated);
        assert_eq!(first.copied_files, vec!["channels.json".to_string()]);
        assert_eq!(first.copied_dirs, vec!["paid".to_string()]);
        assert!(dest.join("channels.json").is_file());
        assert!(dest.join("paid/node.yaml").is_file());
        // бэкап создан, оригиналы на месте
        assert!(dest
            .join("migration-backup-from-dpi-gui/channels.json")
            .is_file());
        assert!(legacy.join("channels.json").is_file());

        let second = migrate_from_legacy(&legacy, &dest).expect("миграция 2");
        assert!(!second.migrated, "повторный запуск — no-op");
        assert_eq!(second.skipped_reason.as_deref(), Some("миграция уже выполнена"));

        // правка в приёмнике не затирается повторным запуском
        fs::write(dest.join("channels.json"), b"{\"instances\":[1]}").expect("правка");
        let _ = fs::remove_file(dest.join(MIGRATION_MARKER));
        let third = migrate_from_legacy(&legacy, &dest).expect("миграция 3");
        assert!(!third.migrated, "существующие файлы не перезаписываются");
        assert_eq!(
            fs::read_to_string(dest.join("channels.json")).expect("чтение"),
            "{\"instances\":[1]}"
        );
    }

    #[test]
    fn migration_noop_when_legacy_missing() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/migration-tests/no-legacy");
        let _ = fs::remove_dir_all(&root);
        let report = migrate_from_legacy(&root.join("absent"), &root.join("dest"))
            .expect("отсутствие legacy — не ошибка");
        assert!(!report.migrated);
        assert!(!root.join("dest").exists());
    }
}
