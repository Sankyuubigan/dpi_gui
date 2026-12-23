use std::process::{Command, Stdio};
use std::os::windows::process::CommandExt;
use std::env;
use std::path::{Path, PathBuf};
use std::io::{BufRead, BufReader};
use std::thread;
use sysinfo::System;
use tauri::{AppHandle, Emitter};
use crate::config;
use crate::winws_engine::WinwsEngine;

/// Имя exe движка zapret1 (корень бандла bin/ и runtime/). Zapret2 живёт в
/// изолированной папке zapret2/ — см. winws_engine.rs (ССОТ движков).
const WINWS_EXE: &str = "winws.exe";
// Флаг для скрытия окна консоли в Windows
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Потолок подъёма от папки exe вверх при поиске bin/: dev-раскладка
/// target/debug/deps → корень проекта — 4 уровня, запас до 5.
const BIN_SEARCH_MAX_UP: usize = 5;

/// Поиск папки bin/ (обязательно с winws.exe внутри) от start_dir вверх
/// по дереву. Релиз: bin рядом с exe (0 уровней). Dev/тесты: exe лежит в
/// target/debug/deps, bin — в корне проекта. Кандидат без winws.exe не
/// принимается: неполный bin/ — битая установка, а не рабочий бандл.
/// Не нашли — Err с точной причиной: CWD-зависимый относительный фоллбек
/// «bin» запрещён (мина «фейк не прочитан: os error 2», PRP 07.11.26).
fn find_bin_dir_from(start_dir: &Path, max_up: usize) -> Result<PathBuf, String> {
    let mut cur = start_dir.to_path_buf();
    for _ in 0..=max_up {
        let candidate = cur.join("bin");
        if candidate.join(WINWS_EXE).is_file() {
            return Ok(candidate);
        }
        if !cur.pop() {
            break;
        }
    }
    Err(format!(
        "Папка bin/ (с {}) не найдена от {} вверх по дереву — установка сломана",
        WINWS_EXE,
        start_dir.display()
    ))
}

/// Папка bin/ с winws.exe, WinDivert и фейк-блобами. Путь всегда абсолютный:
/// от него строятся фейк-аргументы winws, hostlist-подстановки и CWD процесса.
pub fn get_bin_dir() -> Result<PathBuf, String> {
    let exe = env::current_exe()
        .map_err(|e| format!("не определён путь к exe приложения: {}", e))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| format!("у exe нет родительской папки: {}", exe.display()))?;
    find_bin_dir_from(exe_dir, BIN_SEARCH_MAX_UP)
}

/// Исполняемые копии sidecar'ов: AppData/runtime. Живые процессы (winws,
/// mihomo, aether) НЕ должны исполнять файлы из бандла/папки сборки — любой
/// запущенный канал/обход лочит exe, и обновление/пересборка падают os error
/// 32 (инцидент 22.11.26, три случая: замер тест-стенда из release/bin во
/// время сборки юзера, dpi_gui от автозапуска тулкита, сироты
/// psiphon-tunnel-core). Бандл — только источник копий, не место работы.
pub fn runtime_dir() -> PathBuf {
    config::get_app_dir().join("runtime")
}

/// Путь исполняемого файла из runtime-копии бандла (копируется при отличии
/// размера или даты источника — приехала новая версия). fs::copy (CopyFileEx)
/// переносит mtime источника, поэтому сравнение дат работает и после копии.
pub fn runtime_file(rel: &str) -> Result<PathBuf, String> {
    let src = get_bin_dir()?.join(rel);
    if !src.exists() {
        return Err(format!(
            "{} не найден в {} — бандл неполный",
            rel,
            src.display()
        ));
    }
    let dst = runtime_dir().join(rel);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!("не создать runtime-папку {}: {}", parent.display(), e)
        })?;
    }
    let stale = match (std::fs::metadata(&src), std::fs::metadata(&dst)) {
        (Ok(s), Ok(d)) => {
            s.len() != d.len()
                || match (s.modified(), d.modified()) {
                    (Ok(a), Ok(b)) => a > b,
                    _ => true,
                }
        }
        _ => true,
    };
    if stale {
        std::fs::copy(&src, &dst).map_err(|e| {
            format!(
                "не обновить runtime-копию {} → {}: {} (старый процесс ещё держит файл — выключи канал/обход и повтори)",
                src.display(),
                dst.display(),
                e
            )
        })?;
    }
    Ok(dst)
}

/// Runtime-копия winws (zapret1) одним набором: DLL грузит драйвер из своей
/// папки — winws.exe, WinDivert64.sys и WinDivert.dll обязаны лежать рядом.
/// Для zapret2 — `WinwsEngine::Zapret2.ensure_runtime()` (изолированный
/// runtime/zapret2/ с lua/ и bin/).
pub fn runtime_winws() -> Result<PathBuf, String> {
    // cygwin1.dll — winws.exe собран под cygwin (PE-импорт cygwin1.dll,
    // 80 функций: cygwin_detach_dll, cygwin_internal…). Без неё winws падает
    // с 0xC0000135 (STATUS_DLL_NOT_FOUND) на свежей машине, где Psiphon/AWG
    // ни разу не запускались (cygwin1.dll клал только runtime_aether).
    // Инцидент 24.11.26 (машина zongo): «система не обнаружила cygwin1.dll».
    WinwsEngine::Zapret1.ensure_runtime()
}

/// Режим резолва аргументов winws. `Hostlist` — обычный обход по доменным
/// спискам; `AllTraffic` — старый global DPI без доменов; `AppPorts` — только
/// исходящие порты прямого per-app релея с сохранением `--wf-filter-lan`;
/// `TestStand` — параллельный стенд голосовых проб (только тест-пул 38400+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveMode {
    Hostlist,
    AllTraffic,
    AppPorts,
    TestStand,
}

/// Режим последнего успешно запущенного нами winws. Capability DPI не
/// выводится из имени winws.exe: чужой/manual процесс не принадлежит каналу.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WinwsScope {
    Off,
    Hostlist,
    AllTraffic,
    BoundedDirectPorts,
}

/// Роль владельца winws-слота приложения (ответ спеца 22.12.26, Этап 2).
/// Классификация — по реальному cmdline-фильтру пулов портов (ССОТ —
/// dpi_direct), никаких посторонних CLI-флагов winws не добавляется.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WinwsRole {
    /// Scoped winws DPI-канала (пул 38100..=38355).
    DpiChannel,
    /// Параллельный тест-стенд голосовых проб (пул 38400..=38415). НИКОГДА
    /// не занимает primary-слот (инвариант WinwsOwnershipState).
    TestStand,
    /// Winws диагностики (Hostlist-спавн из диагностики).
    Diagnostics,
    /// Legacy-обход списка / всего трафика (Hostlist/AllTraffic).
    LegacyHostlist,
    /// Временный winws (TempWinws в warp_ops).
    TempProbe,
}

/// Одна запись владения winws-процессом.
#[derive(Debug, Clone)]
pub struct OwnedWinws {
    pub role: WinwsRole,
    pub pid: u32,
    /// FILETIME создания процесса (09): гасим только по совпадению
    /// (pid, creation_time) — защита от переиспользования PID. 0 = не установлен.
    pub ct: u64,
    pub engine: WinwsEngine,
    pub profile: String,
    pub scope: WinwsScope,
}

/// ЕДИНЫЙ владелец winws-слотов приложения (SSOT). Инварианты (спец, Этап 2):
/// - `primary` никогда не содержит TestStand;
/// - `test_stand` никогда не содержит DpiChannel;
/// - усыновление/спавн идут только под этим локом, поэтому свой тест-стенд
///   физически невозможно принять за транспорт DPI-канала (баг 22.12.26).
#[derive(Default)]
struct WinwsOwnershipState {
    primary: Option<OwnedWinws>,
    test_stand: Option<OwnedWinws>,
}

static WINWS_OWNERSHIP: std::sync::Mutex<WinwsOwnershipState> =
    std::sync::Mutex::new(WinwsOwnershipState {
        primary: None,
        test_stand: None,
    });

/// Лок без отравления: состояние обязано читаться даже после паники в мьютексе.
fn ownership_lock() -> std::sync::MutexGuard<'static, WinwsOwnershipState> {
    WINWS_OWNERSHIP
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Текущий владелец primary-слота как (pid, creation_time); pid=0 — владельца нет.
pub fn owned_winws() -> (u32, u64) {
    ownership_lock()
        .primary
        .as_ref()
        .map(|o| (o.pid, o.ct))
        .unwrap_or((0, 0))
}

pub fn owned_winws_engine() -> WinwsEngine {
    ownership_lock()
        .primary
        .as_ref()
        .map(|o| o.engine)
        .unwrap_or(WinwsEngine::Zapret1)
}

pub fn owned_winws_profile() -> String {
    ownership_lock()
        .primary
        .as_ref()
        .map(|o| o.profile.clone())
        .unwrap_or_default()
}

fn set_primary(entry: OwnedWinws) {
    ownership_lock().primary = Some(entry);
}

fn clear_primary() {
    ownership_lock().primary = None;
}

/// Serde-имя scope для live_state.json (совпадает с rename_all у enum выше:
/// Hostlist→"hostlist", AllTraffic→"all_traffic",
/// BoundedDirectPorts→"bounded_direct_ports").
pub fn winws_scope_name(scope: WinwsScope) -> &'static str {
    match scope {
        WinwsScope::Off => "off",
        WinwsScope::Hostlist => "hostlist",
        WinwsScope::AllTraffic => "all_traffic",
        WinwsScope::BoundedDirectPorts => "bounded_direct_ports",
    }
}

pub fn winws_scope_from_name(name: &str) -> Option<WinwsScope> {
    match name {
        "off" => Some(WinwsScope::Off),
        "hostlist" => Some(WinwsScope::Hostlist),
        "all_traffic" => Some(WinwsScope::AllTraffic),
        "bounded_direct_ports" => Some(WinwsScope::BoundedDirectPorts),
        _ => None,
    }
}

pub fn winws_scope() -> WinwsScope {
    ownership_lock()
        .primary
        .as_ref()
        .map(|o| o.scope)
        .unwrap_or(WinwsScope::Off)
}

/// Тестовые хуки состояния владельца (этап 3.2): юнит-тест предгейта D1
/// выставляет живого scoped-владельца и обязан вернуть прежний primary —
/// иначе соседние тесты увидят «чужой» scoped winws.
#[cfg(test)]
pub fn winws_child_pid_for_test() -> u32 {
    owned_winws().0
}

/// Тест-хук (спец 22.12.26): «живой» scoped-владелец с явным pid/ct. Блокер
/// honest-liveness — одного флага scope мало, preflight-тесты обязаны ставить
/// настоящего живого владельца (например, pid самого тест-процесса).
/// Возвращает прежний primary для восстановления через restore ниже.
pub fn set_live_scoped_owner_for_test(pid: u32, ct: u64) -> Option<OwnedWinws> {
    ownership_lock().primary.replace(OwnedWinws {
        role: WinwsRole::DpiChannel,
        pid,
        ct,
        engine: WinwsEngine::Zapret1,
        profile: String::new(),
        scope: WinwsScope::BoundedDirectPorts,
    })
}

/// Тест-хук: вернуть сохранённый primary после set_live_scoped_owner_for_test
/// (None = слот был пуст — обязана остаться пустым).
pub fn restore_winws_owner_for_test(previous: Option<OwnedWinws>) {
    ownership_lock().primary = previous;
}

/// Почему глобальный winws сейчас не может принадлежать тесту профилей /
/// диагностике (22-ответ D1). Код в сообщении — чтобы фронт надёжно узнал
/// отказ по префиксу, а не по формулировке.
pub const DPI_CHANNEL_ACTIVE: &str = "DPI_CHANNEL_ACTIVE";
pub const APP_CAPTURE_ACTIVE: &str = "APP_CAPTURE_ACTIVE";
/// Слот winws занят другой ролью приложения (тест-стенд и т.п.).
pub const WINWS_BUSY: &str = "WINWS_BUSY";
/// Жив посторонний/неопознанный winws — приложение не будет его останавливать.
pub const FOREIGN_WINWS: &str = "FOREIGN_WINWS";

/// Единый ССОТ-предикат «глобальный winws занят»: тест/диагностика обязаны
/// отказаться ДО запуска, иначе `spawn_winws` ронял бы каждый профиль, а
/// финальный `stop_winws()` снёс бы живой DPI-канал юзера (мины проблемы D).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalWinwsBlocker {
    /// Scoped winws принадлежит DPI-каналу (или канал включён/владеет транспортом).
    DpiChannelActive,
    /// Живой перехват программ: остановка выгрузит WinDivert под релеем.
    AppCaptureActive,
}

pub fn global_winws_blocker() -> Option<GlobalWinwsBlocker> {
    // Scoped winws реально ЖИВ и принадлежит DPI-каналу. Проверка «scope
    // выставлен» без живости лгала блоком после сбойной остановки.
    if winws_scope() == WinwsScope::BoundedDirectPorts && owned_winws_is_running() {
        return Some(GlobalWinwsBlocker::DpiChannelActive);
    }
    // Канал реально владеет транспортом (фаза Running + живой server/winws).
    // Фазы Error/StopFailed владением НЕ считаются (спец 22.12.26): сломанный
    // старт оставлял вечный DPI_CHANNEL_ACTIVE — тесты/диагностика не могли
    // запуститься, пока юзер не «выключит» канал, который и так мёртв.
    if crate::dpi_channel::owns_transport() {
        return Some(GlobalWinwsBlocker::DpiChannelActive);
    }
    // Включённый в реестре канал блокирует только если у него реально
    // остались ресурсы (Starting/Stopping/StopFailed, server, pending-cleanup):
    // «enabled=true после провалившегося старта» само по себе — не блок.
    if crate::channels::enabled(crate::channels::DPI)
        && crate::dpi_channel::has_pending_resources()
    {
        return Some(GlobalWinwsBlocker::DpiChannelActive);
    }
    if crate::app_capture::active_states()
        .iter()
        .any(|(_, st)| st.running.load(std::sync::atomic::Ordering::SeqCst))
    {
        return Some(GlobalWinwsBlocker::AppCaptureActive);
    }
    None
}

pub fn global_winws_blocker_message(blocker: GlobalWinwsBlocker) -> String {
    match blocker {
        GlobalWinwsBlocker::DpiChannelActive => format!(
            "{}: DPI-канал владеет scoped winws. Выключите его на время теста.",
            DPI_CHANNEL_ACTIVE
        ),
        GlobalWinwsBlocker::AppCaptureActive => format!(
            "{}: перехват программ активен — тест выгрузит WinDivert и остановит релей. Выключите перехват на время теста.",
            APP_CAPTURE_ACTIVE
        ),
    }
}


/// Контекст резолва аргументов: пути бандла/списков/lua, движок и режим.
/// Чистое ядро без AppHandle — юнит-тесты корпуса профилей гоняют его напрямую.
struct ResolveCtx<'a> {
    lists_dir: &'a str,
    bin_dir: &'a str,
    /// Абсолютный путь к runtime/zapret2/lua (пусто для zapret1).
    lua_dir: &'a str,
    dpi_bypass: bool,
    engine: WinwsEngine,
    mode: ResolveMode,
}

/// Чистое ядро resolve_args без AppHandle: плейсхолдеры → пути, ipset-аргументы
/// вырезаются, после каждого пользовательского hostlist-аргумента дописывается
/// дефолтный список. Возвращает итоговые аргументы и список вырезанных
/// аргументов (вызывающая сторона логирует их при !quiet). Чистота нужна
/// для юнит-теста корпуса профилей (PRP §5.4): AppHandle в тест не пробросить.
fn resolve_args_core(
    raw_args_template: &str,
    game_filter: bool,
    lists_dir: &str,
    bin_dir: &str,
    dpi_bypass: bool,
) -> Result<(Vec<String>, Vec<String>), String> {
    resolve_args_core_mode(raw_args_template, game_filter, lists_dir, bin_dir, dpi_bypass, ResolveMode::Hostlist)
}

/// Тонкая обёртка для zapret1 (существующие тесты/контракт не меняются).
fn resolve_args_core_mode(
    raw_args_template: &str,
    game_filter: bool,
    lists_dir: &str,
    bin_dir: &str,
    dpi_bypass: bool,
    mode: ResolveMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    resolve_args_core_mode_for_engine(
        raw_args_template, game_filter, lists_dir, bin_dir, "", dpi_bypass, WinwsEngine::Zapret1, mode,
    )
}

/// Резолвер, знающий диалект движка. Различия:
/// - `{LUA_DIR}` подставляется только для zapret2 (абсолютный runtime/zapret2/lua);
/// - в AppPorts zapret1 добавляет `--wf-raw=<filter>` + `--wf-l3=ipv4` и режет
///   все `--hostlist*`/`--ipset*`; zapret2 добавляет `--wf-raw-part=<filter>`
///   (без wf-l3) и режет ТОЛЬКО packet-фильтры `--wf-*`, а хостлисты/ipset
///   оставляет: в zapret2 они — часть стратегии (секции, `--import=h`,
///   `--template=i`); вырезание ломало даже discord (живой прогон 21.12.26).
fn resolve_args_core_mode_for_engine(
    raw_args_template: &str,
    game_filter: bool,
    lists_dir: &str,
    bin_dir: &str,
    lua_dir: &str,
    dpi_bypass: bool,
    engine: WinwsEngine,
    mode: ResolveMode,
) -> Result<(Vec<String>, Vec<String>), String> {
    resolve_args_engine(
        raw_args_template,
        game_filter,
        &ResolveCtx { lists_dir, bin_dir, lua_dir, dpi_bypass, engine, mode },
    )
}

fn resolve_args_engine(
    raw_args_template: &str,
    game_filter: bool,
    ctx: &ResolveCtx<'_>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let lists_dir = ctx.lists_dir;
    let bin_dir = ctx.bin_dir;
    let dpi_bypass = ctx.dpi_bypass;
    let mode = ctx.mode;
    let game_ports = if game_filter { "1024-65535" } else { "12" };

    let mut raw_args = raw_args_template
        .replace("{LISTS_DIR}", lists_dir)
        .replace("{BIN_DIR}", bin_dir)
        .replace("{EXCLUDE_DIR}", lists_dir)
        .replace("{GAME_FILTER}", game_ports);
    if raw_args.contains("{LUA_DIR}") {
        if ctx.lua_dir.is_empty() {
            return Err("плейсхолдер {LUA_DIR} допустим только для движка zapret2".to_string());
        }
        raw_args = raw_args.replace("{LUA_DIR}", ctx.lua_dir);
    }

    let parsed_args = match shlex::split(&raw_args) {
        Some(a) => a,
        None => return Err("Ошибка парсинга аргументов. Проверьте правильность кавычек в профиле.".to_string()),
    };

    let mut final_args = Vec::new();
    let mut skipped_args = Vec::new();
    // Дефолтные списки живут в единой папке lists/defaults/ (config.rs
    // перезаписывает их при каждом запуске).
    let default_exclude_arg = format!("--hostlist-exclude={}/defaults/default-exclude.txt", lists_dir);
    let default_bypass_general_arg = format!("--hostlist={}/defaults/list-general.txt", lists_dir);
    let default_bypass_google_arg = format!("--hostlist={}/defaults/list-google.txt", lists_dir);
    // Артефакт маршрутизации (Этап A, 19.11.26): домены, которые winws НЕ
    // должен дизсинкить — channel-домены групп + домены активных нод канала
    // (фейк ClientHello ломает прокси-туннель изнутри). Файл существует
    // всегда (config.rs создаёт пустым), содержимое обновляет
    // proxy_core::apply_channel_exclude при переключении канала/режимов.
    let channel_exclude_arg = format!("--hostlist-exclude={}/defaults/channel-exclude.txt", lists_dir);

    let scoped_like = matches!(mode, ResolveMode::AppPorts | ResolveMode::TestStand);
    if scoped_like {
        // Тест-стенд слушает ТОЛЬКО свой пул: взаимоисключающий фильтр с
        // живым scoped winws (38100..=38355), иначе WinDivert-хендлы мешают.
        let raw_filter = match mode {
            ResolveMode::TestStand => crate::dpi_direct::test_pool_filter(),
            _ => crate::dpi_direct::windivert_raw_filter(),
        };
        match ctx.engine {
            WinwsEngine::Zapret1 => {
                final_args.push(format!("--wf-raw={}", raw_filter));
                final_args.push("--wf-l3=ipv4".into());
            }
            WinwsEngine::Zapret2 => {
                // У winws2 нет --wf-l3; сужение sniff-области — --wf-raw-part.
                final_args.push(format!("--wf-raw-part={}", raw_filter));
            }
        }
    }
    for arg in parsed_args {
        let is_scoped_wf = scoped_like
            && (arg.starts_with("--wf-tcp=")
                || arg.starts_with("--wf-udp=")
                || arg.starts_with("--wf-raw=")
                || arg.starts_with("--wf-filter-lan")
                || (ctx.engine == WinwsEngine::Zapret2
                    && (arg.starts_with("--wf-tcp-out=")
                        || arg.starts_with("--wf-udp-out=")
                        || arg.starts_with("--wf-tcp-in=")
                        || arg.starts_with("--wf-udp-in=")
                        || arg.starts_with("--wf-raw-part="))));
        let is_hostlist_stripped = match mode {
            ResolveMode::Hostlist => false,
            ResolveMode::AllTraffic => arg.starts_with("--hostlist"),
            ResolveMode::AppPorts | ResolveMode::TestStand => match ctx.engine {
                WinwsEngine::Zapret1 => arg.starts_with("--hostlist"),
                // zapret2: файловые хостлисты НЕ режем (21.12.26, живой прогон):
                // в zapret2 хостлисты — часть стратегии (секции + --import=h).
                // Без них multisplit применялся ко всему TLS:443 и «2.0.0 - General»
                // ломал даже discord (эталон Flowseal на том же стенде даёт 200).
                WinwsEngine::Zapret2 => false,
            },
        };
        // Полный raw-filter сам исключает локальные адреса. Аргументы
        // --filter-tcp/--filter-udp — DESTINATION внутри профильных секций,
        // их нельзя терять при сужении SNIFF-области до direct source ports.
        if is_hostlist_stripped || is_scoped_wf {
            skipped_args.push(arg);
            continue;
        }

        // zapret1: IPSet-логику жёстко вырезаем, чтобы не зависеть от лишних
        // файлов. zapret2: ipset — часть стратегий 2.0.0 (--template=i,
        // --ipset-exclude, секции IP Quic/IP TLS), без них профиль ведёт себя
        // иначе (21.12.26, живой прогон). Файлы гарантирует config.rs.
        if ctx.engine == WinwsEngine::Zapret1
            && (arg.starts_with("--ipset=") || arg.starts_with("--ipset-exclude="))
        {
            skipped_args.push(arg);
            continue;
        }
        // Этап A (группы маршрутизации): dpi-группа НЕ на winws → её hostlist-
        // аргументы (юзерские list-general/list-google) пропускаем: обход не
        // должен дизсинкить домены, ушедшие в канал или оставленные без обхода.
        // Дефолтные аппенды к ним уходят вместе с ними (внутри этой же ветки).
        if !dpi_bypass
            && arg.starts_with("--hostlist=")
            && (arg.contains("list-general.txt") || arg.contains("list-google.txt"))
        {
            skipped_args.push(arg);
            continue;
        }
        final_args.push(arg.clone());
        if mode == ResolveMode::Hostlist {
            // После каждого --hostlist-exclude пользователя добавляем дефолтный список
            // исключений и артефакт маршрутизации (winws всегда исключает channel-домены).
            if arg.starts_with("--hostlist-exclude=") && arg.contains("list-exclude.txt") {
                final_args.push(default_exclude_arg.clone());
                final_args.push(channel_exclude_arg.clone());
            }
            // После каждого --hostlist пользователя добавляем дефолтные списки обхода
            if arg.starts_with("--hostlist=") {
                if arg.contains("list-general.txt") {
                    final_args.push(default_bypass_general_arg.clone());
                } else if arg.contains("list-google.txt") {
                    final_args.push(default_bypass_google_arg.clone());
                }
            }
        }
    }

    Ok((final_args, skipped_args))
}

/// Абсолютный путь к runtime-папке lua движка (для zapret2 — runtime/zapret2/lua;
/// для zapret1 пусто: плейсхолдер {LUA_DIR} ему запрещён).
fn lua_dir_for(engine: WinwsEngine) -> String {
    match engine {
        WinwsEngine::Zapret1 => String::new(),
        WinwsEngine::Zapret2 => engine
            .runtime_dir()
            .join("lua")
            .to_string_lossy()
            .replace("\\", "/"),
    }
}

/// Строит итоговый список аргументов winws из шаблона (с плейсхолдерами).
/// Вынесено отдельно, чтобы переиспользоваться и для запуска по имени профиля,
/// и для запуска произвольного шаблона (диагностика).
///
/// В тихом режиме (`quiet`) не сыпем служебные строки «ПРОПУСК АРГУМЕНТА» и
/// «Итоговые аргументы», чтобы логи тестов/диагностики оставались чистыми.
fn resolve_args(
    app: &AppHandle,
    raw_args_template: &str,
    game_filter: bool,
    quiet: bool,
    engine: WinwsEngine,
) -> Result<Vec<String>, String> {
    resolve_args_with_mode(app, raw_args_template, game_filter, quiet, ResolveMode::Hostlist, engine)
}

fn resolve_args_with_mode(
    app: &AppHandle,
    raw_args_template: &str,
    game_filter: bool,
    quiet: bool,
    mode: ResolveMode,
    engine: WinwsEngine,
) -> Result<Vec<String>, String> {
    let app_dir = config::get_app_dir();
    let lists_dir = app_dir.join("lists").to_string_lossy().replace("\\", "/");
    let bin_dir = get_bin_dir()?.to_string_lossy().replace("\\", "/");
    let lua_dir = lua_dir_for(engine);

    // Настройки hostlist/placeholders принадлежат выбранному DPI-профилю.
    // channel-exclude по-прежнему добавляется в resolve_args_core_mode только
    // для защиты адресов самих прокси-узлов, не для выборки сайтов в канал.
    let (final_args, skipped_args) = resolve_args_core_mode_for_engine(
        raw_args_template, game_filter, &lists_dir, &bin_dir, &lua_dir, true, engine, mode,
    )?;

    if !quiet {
        for arg in &skipped_args {
            let _ = app.emit("log", format!("[ПРОПУСК АРГУМЕНТА] {}", arg));
        }
        let _ = app.emit("log", format!("Итоговые аргументы запуска ({} шт.)", final_args.len()));
    }

    Ok(final_args)
}

/// Собственно запуск winws с готовым списком аргументов.
static WINWS_LIFECYCLE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spawn_winws(
    app: &AppHandle,
    final_args: Vec<String>,
    quiet: bool,
    scope: WinwsScope,
    engine: WinwsEngine,
    profile_name: &str,
    role: WinwsRole,
) -> Result<String, String> {
    let _guard = WINWS_LIFECYCLE.lock()
        .map_err(|_| "состояние процессов winws повреждено".to_string())?;
    let scoped_ports = scope == WinwsScope::BoundedDirectPorts;
    if scoped_ports {
        // Пул нужен до остановки прежнего владельца: ошибка после spawn
        // оставила бы неучтённый процесс и открытый WinDivert.
        crate::dpi_direct::ensure_source_port_pool()?;
        // Переиспользуем живой scoped winws ТОЛЬКО при совпадении движка и
        // профиля (иначе смена профиля на живом DPI-канале молча оставляла бы
        // старый процесс). Self-heal-усыновление убрано (спец 22.12.26): оно
        // брало в primary ЛЮБОЙ runtime-winws, включая тест-стенд.
        if winws_scope() == WinwsScope::BoundedDirectPorts
            && owned_winws_is_running()
            && owned_winws_engine() == engine
            && owned_winws_profile() == profile_name
        {
            let (owner_pid, _) = owned_winws();
            log::info!(
                "[winws] scoped spawn: жив {} PID {} (профиль «{}») — переиспользую, не пересоздаю",
                engine.exe_name(), owner_pid, profile_name
            );
            return Ok(format!("Переиспользован существующий scoped winws. PID: {}", owner_pid));
        }
        // Наш прежний scoped-процесс с ДРУГИМ профилем/движком — гасим и
        // спавним новый (смену профиля юзер просил явно). Чужие не трогаем.
        if winws_scope() == WinwsScope::BoundedDirectPorts {
            stop_winws_for_apps_locked()?;
        }
        let stand_alive = test_stand_running();
        if stand_alive && !parallel_stand_confirmed() {
            return Err(format!(
                "{}: идёт голосовой тест (тест-стенд PID {}) — дождитесь его окончания",
                WINWS_BUSY, test_stand_owned().0
            ));
        }
        // Живой winws, не являющийся нашим primary/стендом, — посторонний:
        // останавливать его нельзя (баг 17.12: user-mode обходы юзера).
        if is_winws_running() && !stand_alive {
            return Err(format!(
                "{}: обнаружен другой {}; DPI не будет его останавливать",
                FOREIGN_WINWS, engine.exe_name()
            ));
        }
    } else {
        // Проверка под process-lock, не только в UI: legacy запуск не может
        // пересечь DPI enable и снести его scoped процесс глобальным kill.
        if winws_scope() == WinwsScope::BoundedDirectPorts {
            return Err("DPI владеет scoped winws; сначала отключите его канал".into());
        }
        // Тест-стенд — тоже winws: глобальный taskkill legacy-останова убил бы
        // его молча, оставив «залипший» тест-пул и ложный FAIL всех проб.
        if test_stand_running() {
            return Err(format!(
                "{}: идёт голосовой тест (тест-стенд PID {}) — остановите его перед запуском обхода",
                WINWS_BUSY, test_stand_owned().0
            ));
        }
        stop_winws_locked()?;
    }
    let _ = app.emit("log", "Старые процессы остановлены. Запускаем новый...".to_string());

    // Исполняется из runtime-копии (AppData/runtime для zapret1,
    // AppData/runtime/zapret2 для zapret2), а не из бандла: живой обход не
    // лочит winws.exe/winws2.exe/WinDivert* — сборка/обновление не падают
    // os error 32 (инцидент 22.11.26). Для zapret2 весь комплект (exe, DLL,
    // lua/, bin/ с 27 блобами) синхронизируется ensure_runtime; current_dir =
    // runtime/zapret2, чтобы blobs.lua нашёл блобы через "bin/" и "$EXEDIR/bin/".
    let winws_path = engine.ensure_runtime()?;

    // Изолированный спавн (23.12.26): CreateProcessW + STARTUPINFOEXW +
    // PROC_THREAD_ATTRIBUTE_HANDLE_LIST — ребёнок наследует ТОЛЬКО свои
    // stdio-пайпы, а не inheritable-хэндлы релея/сокетов GUI. Без этого
    // переживший GUI winws2 держал relay-сокет 0.0.0.0:58001 (bind 10048).
    let winws_args: Vec<std::ffi::OsString> =
        final_args.iter().map(std::ffi::OsString::from).collect();
    let runtime_dir = engine.runtime_dir();
    let mut child = crate::win_spawn::spawn_isolated(
        &winws_path,
        &winws_args,
        Some(runtime_dir.as_path()),
        CREATE_NO_WINDOW,
        crate::win_spawn::StdioPolicy::Piped {
            capture_stdout: true,
            capture_stderr: true,
        },
    )
    .map_err(|e| format!("Ошибка запуска: {}", e))?;

    // Проверка живучести (core §2.2 — честность): winws мог мгновенно умереть
    // (0xC0000135 STATUS_DLL_NOT_FOUND, блок антивируса, кривой профиль).
    // Раньше рапортовали «PID X» на мёртвом процессе — юзер видел зелёный
    // статус на дохлом обходе. Ждём 200мс и проверяем try_wait.
    std::thread::sleep(std::time::Duration::from_millis(200));
    if let Ok(Some(status)) = child.try_wait() {
        return Err(format!(
            "{} запустился из {} но мгновенно упал (код {:?}). \
Возможные причины: cygwin1.dll не найдена (антивирус?), кривой профиль, или WinDivert заблокирован.",
            engine.exe_name(),
            winws_path.display(),
            status.code()
        ));
    }

    let pid = child.id();
    let ct = crate::proc_own::proc_creation_time(pid).unwrap_or(0);
    set_primary(OwnedWinws {
        role,
        pid,
        ct,
        engine,
        profile: profile_name.to_string(),
        scope,
    });
    // Реестр усыновления (09 Блок 1.3): следующая GUI найдёт этот winws по
    // точному runtime-пути и (pid, creation_time), даже если мы умрём по
    // внешнему kill. Профиль и движок пишутся в live_state — по ним
    // dpi_channel решает, переиспользовать ли процесс.
    crate::proc_own::record_winws(winws_scope_name(scope), profile_name, engine, pid, ct);
    let _ = app.emit("log", format!("Процесс запущен успешно. PID: {}", pid));
    // Аудит 07 (Q-аудит process.rs): фактическая командная строка winws в логе —
    // видно --wf-raw scoped-фильтр/профиль и отсутствие потерянных --filter-*.
    log::info!(
        "[winws] engine={} exe={} scope={:?} profile=\"{}\" args={}",
        engine.as_str(),
        engine.exe_name(),
        if scoped_ports { "BoundedDirectPorts" } else { "Legacy" },
        profile_name,
        final_args.join(" ")
    );

    // Автомонитор блокировок (PRP «21.10.26»): фоновый sniff-детектор.
    // Запускается только для обычного (не-тихого) запуска — тихий режим
    // используется тестами профилей и диагностикой, чтобы не плодить ложные детекции.
    // Для zapret2 отключён честно: фильтр фейков (fake_payloads.rs) понимает
    // только аргументы zapret1, без него монитор давал бы фантомные блокировки.
    // Ошибка Err уже несёт свой префикс «[Автомонитор]» — не дублируем его в логе.
    if !quiet && !scoped_ports {
        match engine {
            WinwsEngine::Zapret1 => {
                if let Err(e) = crate::domain_monitor::start_domain_monitor(app.clone(), &final_args) {
                    let _ = app.emit("log", e);
                }
            }
            WinwsEngine::Zapret2 => {
                let notice = "[Автомонитор] Для движка zapret2 отключён (фильтр фейков пока поддерживает только zapret1)";
                let _ = app.emit("log", notice.to_string());
                log::info!("{}", notice);
            }
        }
    }

    // Перехват stdout. В тихом режиме кухню процесса в лог не льём —
    // winws выводит десятки служебных строк, бесполезных пользователю.
    let stdout = child.take_stdout();
    let stderr = child.take_stderr();

    let app_clone = app.clone();
    if let Some(out) = stdout {
        thread::spawn(move || {
            let reader = BufReader::new(out);
            for line in reader.lines().flatten() {
                if !quiet {
                    let _ = app_clone.emit("log", format!("[winws] {}", line));
                }
            }
        });
    }

    // Перехват stderr
    let app_clone_err = app.clone();
    if let Some(err) = stderr {
        thread::spawn(move || {
            let reader = BufReader::new(err);
            for line in reader.lines().flatten() {
                let _ = app_clone_err.emit("log", format!("[winws ERROR] {}", line));
            }
        });
    }

    Ok(format!("Запущено успешно. PID: {}", pid))
}

pub fn start_winws(app: AppHandle, profile_name: &str, game_filter: bool) -> Result<String, String> {
    start_winws_inner(app, profile_name, game_filter, false)
}

/// Тихий запуск: без служебной кухни winws в логах (тесты профилей, диагностика).
pub fn start_winws_quiet(app: AppHandle, profile_name: &str, game_filter: bool) -> Result<String, String> {
    start_winws_inner(app, profile_name, game_filter, true)
}

fn start_winws_inner(app: AppHandle, profile_name: &str, game_filter: bool, quiet: bool) -> Result<String, String> {
    let profiles = config::read_profiles().map_err(|e| e.to_string())?;

    let profile = profiles.iter().find(|p| p["name"] == profile_name)
        .ok_or("Профиль не найден")?;
    let engine = WinwsEngine::from_profile(profile)
        .map_err(|e| format!("Профиль «{}»: {}", profile_name, e))?;

    let args_template = profile["args"].as_str().unwrap_or("");
    let final_args = resolve_args(&app, args_template, game_filter, quiet, engine)?;
    spawn_winws(&app, final_args, quiet, WinwsScope::Hostlist, engine, profile_name, WinwsRole::LegacyHostlist)
}

/// DPI-канал «всё подряд без доменов»: выбранный профиль применяется ко всему
/// трафику. Hostlist-аргументы вырезаются `ResolveMode::AllTraffic`.
pub fn start_winws_all_traffic(app: &AppHandle, profile_name: &str) -> Result<String, String> {
    let profiles = config::read_profiles().map_err(|e| e.to_string())?;
    let profile = profiles.iter().find(|p| p["name"] == profile_name)
        .ok_or("Профиль DPI не найден")?;
    let engine = WinwsEngine::from_profile(profile)
        .map_err(|e| format!("Профиль «{}»: {}", profile_name, e))?;
    let args_template = profile["args"].as_str().unwrap_or("");
    let lists_dir = config::get_app_dir().join("lists").to_string_lossy().replace("\\", "/");
    let bin_dir = get_bin_dir()?.to_string_lossy().replace("\\", "/");
    let lua_dir = lua_dir_for(engine);
    // dpi_bypass=true: не аппендим списки; режим AllTraffic сам вырежет hostlist.
    let (final_args, _) = resolve_args_core_mode_for_engine(
        args_template, true, &lists_dir, &bin_dir, &lua_dir, true, engine, ResolveMode::AllTraffic,
    )?;
    spawn_winws(app, final_args, false, WinwsScope::AllTraffic, engine, profile_name, WinwsRole::LegacyHostlist)
}

/// Per-app DPI: обычные портовые и hostlist-фильтры профиля не участвуют.
/// wf-raw / wf-raw-part ограничивает только прямые исходящие сокеты нашего relay.
pub fn start_winws_for_apps(app: &AppHandle, profile_name: &str) -> Result<String, String> {
    // До остановки старого winws/прокси-релеев: занятый пул = чистый отказ
    // без каких-либо изменений работающего DPI/перехватов пользователя.
    crate::dpi_direct::ensure_source_port_pool()?;
    let profiles = config::read_profiles().map_err(|e| e.to_string())?;
    let profile = profiles.iter().find(|p| p["name"] == profile_name)
        .ok_or("Профиль DPI не найден")?;
    let engine = WinwsEngine::from_profile(profile)
        .map_err(|e| format!("Профиль «{}»: {}", profile_name, e))?;
    let final_args = resolve_dpi_profile_args(profile)
        .map_err(|e| format!("Профиль «{}»: {}", profile_name, e))?;
    spawn_winws(app, final_args, false, WinwsScope::BoundedDirectPorts, engine, profile_name, WinwsRole::DpiChannel)
}

/// Итоговые аргументы выбранного DPI-профиля для scoped-запуска (AppPorts).
/// Один источник истины для старта winws и проверки покрытия hostlist.
pub(crate) fn resolve_dpi_profile_args(profile: &serde_json::Value) -> Result<Vec<String>, String> {
    let engine = WinwsEngine::from_profile(profile)?;
    let lists_dir = config::get_app_dir().join("lists").to_string_lossy().replace("\\", "/");
    let bin_dir = get_bin_dir()?.to_string_lossy().replace("\\", "/");
    let lua_dir = lua_dir_for(engine);
    // Game filter — пользовательская опция (дефолт OFF), а не форс scoped-режима:
    // при true {GAME_FILTER} = 1024-65535 и голосовые порты 50101-65535 попадали
    // в грубую секцию GameFilter UDP (10-12 фейков autottl=2/any-protocol) вместо
    // чистой Discord Voice (02-ответ спеца, P0).
    let game_filter = config::read_config().ok()
        .and_then(|c| c.get("game_filter").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    let (final_args, _) = resolve_args_core_mode_for_engine(
        profile["args"].as_str().unwrap_or(""), game_filter, &lists_dir, &bin_dir, &lua_dir, true, engine, ResolveMode::AppPorts,
    )?;
    Ok(final_args)
}

/// Тихий запуск произвольного шаблона аргументов (используется диагностикой;
/// легаси-техники диагностики — всегда zapret1).
pub fn start_winws_custom_quiet(app: AppHandle, raw_args_template: &str, game_filter: bool) -> Result<String, String> {
    start_winws_custom_quiet_for_engine(app, raw_args_template, game_filter, WinwsEngine::Zapret1)
}

/// Тихий запуск произвольного шаблона на выбранном движке (проверка клона
/// 2.0.0-профиля в диагностике обязана идти под winws2, а не winws1).
pub fn start_winws_custom_quiet_for_engine(
    app: AppHandle,
    raw_args_template: &str,
    game_filter: bool,
    engine: WinwsEngine,
) -> Result<String, String> {
    let final_args = resolve_args(&app, raw_args_template, game_filter, true, engine)?;
    spawn_winws(&app, final_args, true, WinwsScope::Hostlist, engine, "", WinwsRole::Diagnostics)
}

// ================= Параллельный тест-стенд голосовых проб (Этап 3) =================
//
// Стенд — ВТОРОЙ winws, живущий одновременно с рабочим DPI-каналом. Живёт
// только на тест-пуле `38400..=38415` (см. dpi_direct::TEST_POOL_*), поэтому
// его `--wf-raw(-part)` не пересекается с живым scoped-фильтром
// (38100..=38355). Стенд НИКОГДА не пишет в глобальные WINWS_* и не зовёт
// `stop_winws*`: живой обход юзера не трогаем (правило владельца).
//
// Параллельный запуск на WinDivert 2.2 требует живого smoke-подтверждения
// (02-ответ спеца §3.1). До него — безопасный отказ, а не «попробуем»:
// юзер явно включает `test_stand_parallel: true` в config.json только после
// успешного smoke.

static TEST_STAND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn parallel_stand_confirmed() -> bool {
    crate::config::read_config()
        .ok()
        .and_then(|c| c.get("test_stand_parallel").and_then(|v| v.as_bool()))
        .unwrap_or(false)
}

/// Записать владельца тест-стенда в единый реестр владения.
fn set_test_stand(entry: OwnedWinws) {
    ownership_lock().test_stand = Some(entry);
}

/// Забрать запись тест-стенда из реестра (stop-путь).
fn take_test_stand() -> Option<OwnedWinws> {
    ownership_lock().test_stand.take()
}

/// Копия записи тест-стенда без изъятия.
fn peek_test_stand() -> Option<OwnedWinws> {
    ownership_lock().test_stand.clone()
}

/// Жив ли наш тест-стенд (по (pid, creation_time), без опоры на имя exe).
pub fn test_stand_running() -> bool {
    match peek_test_stand() {
        Some(entry) => entry.pid != 0 && crate::proc_own::proc_alive(entry.pid, entry.ct),
        None => false,
    }
}

/// Владелец стенда как (pid, creation_time).
pub fn test_stand_owned() -> (u32, u64) {
    peek_test_stand().map(|e| (e.pid, e.ct)).unwrap_or((0, 0))
}

/// Погасить ТОЛЬКО тест-стенд и вернуть тест-пул. Живой канал не трогается.
///
/// Пул возвращается ТОЛЬКО после подтверждённой смерти процесса (спец
/// 22.12.26): прежний слепой sleep(150мс) + безусловный release давал
/// «залипший» WinDivert-хендл 38400 и ложный ADDR_IN_USE следующему стенду.
pub fn stop_test_stand() -> Result<String, String> {
    let _guard = TEST_STAND_LOCK
        .lock()
        .map_err(|_| "состояние тест-стенда повреждено".to_string())?;
    let Some(entry) = take_test_stand() else {
        // Стенда нет — пул мог «залипнуть» от прошлой сессии: вернуть честно.
        crate::dpi_direct::release_test_pool();
        return Ok("тест-стенд не был запущен".to_string());
    };
    let pid = entry.pid;
    crate::proc_own::terminate_by_pid(pid, entry.ct);
    // Ограниченное ожидание смерти (50мс × до 3с) вместо слепого сна.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while crate::proc_own::proc_alive(pid, entry.ct)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if crate::proc_own::proc_alive(pid, entry.ct) {
        // Не дождались: запись владельца СОХРАНЯЕМ, пул НЕ возвращаем —
        // следующий stop_test_stand попробует снова.
        set_test_stand(entry);
        return Err(format!(
            "тест-стенд PID {} не завершился за 3с — тест-пул не освобождён, повторите остановку",
            pid
        ));
    }
    crate::dpi_direct::release_test_pool();
    Ok(format!("тест-стенд остановлен (PID {})", pid))
}

/// Запустить тест-стенд для профиля. Возвращает PID.
/// Гейты (в порядке честности):
/// 1. прочие тестовые/диагностические winws (Hostlist-владелец) — отказ;
/// 2. живой DPI-канал + `test_stand_parallel != true` — отказ с инструкцией;
/// 3. тест-пул 38400..=38415 занят — честная ошибка из ensure_test_pool.
pub fn start_test_stand(
    app: &AppHandle,
    profile_name: &str,
    game_filter: bool,
) -> Result<String, String> {
    start_test_stand_inner(Some(app), profile_name, game_filter, parallel_stand_confirmed())
}

/// Headless-точка входа без `AppHandle` — для живого smoke-теста двух winws
/// на WinDivert 2.2 (02-ответ, §3.1). Ин-process scope/owned в чужом процессе
/// не видны, поэтому живой обход определяется системно (`is_winws_running`);
/// `allow_parallel=true` ставит ТОЛЬКО сам smoke после явного разрешения
/// владельца. Никакая Tauri-команда сюда не ведёт (ACL не меняется).
pub fn start_test_stand_headless(
    profile_name: &str,
    game_filter: bool,
    allow_parallel: bool,
) -> Result<String, String> {
    start_test_stand_inner(None, profile_name, game_filter, allow_parallel)
}

fn start_test_stand_inner(
    app: Option<&AppHandle>,
    profile_name: &str,
    game_filter: bool,
    allow_parallel: bool,
) -> Result<String, String> {
    let _guard = TEST_STAND_LOCK
        .lock()
        .map_err(|_| "состояние тест-стенда повреждено".to_string())?;
    if test_stand_running() {
        return Err(format!(
            "{}: тест-стенд уже запущен (PID {})",
            WINWS_BUSY,
            test_stand_owned().0
        ));
    }
    // Прежний стенд умер сам — вернуть пул, чтобы не «залип» на 38400.
    crate::dpi_direct::release_test_pool();

    if app.is_some() {
        // GUI-путь: прежние in-process гейты, поведение не меняется.
        if winws_scope() == WinwsScope::Hostlist && owned_winws_is_running() {
            return Err(format!(
                "{}: уже работает другой winws приложения (обход списка/диагностика) — \
                дождитесь его остановки перед тест-стендом",
                WINWS_BUSY
            ));
        }
        if crate::app_capture::active_states()
            .iter()
            .any(|(_, st)| st.running.load(std::sync::atomic::Ordering::SeqCst))
        {
            return Err(format!(
                "{}: перехват программ активен — выключите его на время тест-стенда",
                APP_CAPTURE_ACTIVE
            ));
        }
        let dpi_live = winws_scope() == WinwsScope::BoundedDirectPorts && owned_winws_is_running();
        if dpi_live && !allow_parallel {
            return Err(format!(
                "{}: параллельный тест-стенд рядом с живым DPI-каналом не подтверждён живым smoke-тестом \
(02-ответ, §3.1). Пока безопасный путь один: выключите DPI-канал или, после успешной проверки, \
включите test_stand_parallel: true в config.json",
                DPI_CHANNEL_ACTIVE
            ));
        }
    } else if is_winws_running() && !allow_parallel {
        // Headless: живой winws виден только системно — безопасный отказ.
        return Err(
            "рядом работает живой winws (живой DPI-канал/диагностика) — параллельный запуск \
требует явного разрешения (живой smoke, 02-ответ §3.1)"
                .to_string(),
        );
    }

    let profiles = crate::config::read_profiles().map_err(|e| e.to_string())?;
    let profile = profiles
        .iter()
        .find(|p| p["name"] == profile_name)
        .ok_or_else(|| format!("профиль «{}» не найден", profile_name))?;
    let engine = WinwsEngine::from_profile(profile)
        .map_err(|e| format!("профиль «{}»: {}", profile_name, e))?;
    let args_template = profile["args"].as_str().unwrap_or("");
    let lists_dir = crate::config::get_app_dir()
        .join("lists")
        .to_string_lossy()
        .replace("\\", "/");
    let bin_dir = get_bin_dir()?.to_string_lossy().replace("\\", "/");
    let lua_dir = lua_dir_for(engine);
    // dpi_bypass=true: стенд изолирует профиль сам, файловые списки обхода
    // ему не нужны (как в scoped DPI-канале).
    let (final_args, _) = resolve_args_core_mode_for_engine(
        args_template,
        game_filter,
        &lists_dir,
        &bin_dir,
        &lua_dir,
        true,
        engine,
        ResolveMode::TestStand,
    )?;

    // Пул бронируется ДО спавна: без него пробам некуда идти.
    crate::dpi_direct::ensure_test_pool()?;
    let result = spawn_test_stand_process(app, &final_args, engine, profile_name);
    if result.is_err() {
        crate::dpi_direct::release_test_pool();
    }
    result
}

fn spawn_test_stand_process(
    app: Option<&AppHandle>,
    final_args: &[String],
    engine: WinwsEngine,
    profile_name: &str,
) -> Result<String, String> {
    let winws_path = engine.ensure_runtime()?;
    // Stdio::null: прошлые piped-хендлы НИКТО не читал — переполненный пайп
    // подвешивал стенд на выводе, а нечитаемый Child держал зомби-хендл
    // (спец 22.12.26). 0xC0000142 (STATUS_DLL_INIT_FAILED) — транзиент:
    // одна повторная попытка после 500мс.
    const STATUS_DLL_INIT_FAILED: i32 = -1073741502;
    let mut attempt = 0u8;
    let mut child = loop {
        let child = std::process::Command::new(&winws_path)
            .args(final_args)
            .current_dir(engine.runtime_dir())
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Ошибка запуска тест-стенда: {}", e))?;
        let mut child = child;
        std::thread::sleep(std::time::Duration::from_millis(200));
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code();
                drop(child);
                if code == Some(STATUS_DLL_INIT_FAILED) && attempt == 0 {
                    attempt += 1;
                    let notice = format!(
                        "[winws] тест-стенд {} упал 0x{:08X} (STATUS_DLL_INIT_FAILED) — повторная попытка 1/1",
                        engine.exe_name(),
                        STATUS_DLL_INIT_FAILED as u32
                    );
                    log::warn!("{}", notice);
                    if let Some(app) = app {
                        let _ = app.emit("log", notice);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
                return Err(format!(
                    "тест-стенд {} из {} мгновенно упал (код 0x{:08X})",
                    engine.exe_name(),
                    winws_path.display(),
                    code.unwrap_or(0) as u32
                ));
            }
            Ok(None) => break child,
            Err(e) => return Err(format!("тест-стенд {}: статус процесса недоступен: {}", engine.exe_name(), e)),
        }
    };
    let pid = child.id();
    let ct = crate::proc_own::proc_creation_time(pid).unwrap_or(0);
    // Reap: забираем статус вышедшего стенда отдельным потоком, не оставляя
    // зомби и не удерживая Child в статике.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    set_test_stand(OwnedWinws {
        role: WinwsRole::TestStand,
        pid,
        ct,
        engine,
        profile: profile_name.to_string(),
        // Поле scope описывает фильтр процесса: стенд ограничен тест-пулом
        // 38400..=38415, роль TestStand не даёт ему занять primary-слот.
        scope: WinwsScope::BoundedDirectPorts,
    });
    log::info!(
        "[winws] тест-стенд engine={} exe={} profile=\"{}\" pid={} args={}",
        engine.as_str(),
        engine.exe_name(),
        profile_name,
        pid,
        final_args.join(" ")
    );
    if let Some(app) = app {
        let _ = app.emit(
            "log",
            format!(
                "Тест-стенд профиля «{}»: {} PID {}. Живой канал не затронут.",
                profile_name,
                engine.exe_name(),
                pid
            ),
        );
    }
    Ok(pid.to_string())
}

pub fn stop_winws() -> Result<String, String> {
    let _guard = WINWS_LIFECYCLE.lock()
        .map_err(|_| "состояние процессов winws повреждено".to_string())?;
    stop_winws_locked()
}

/// Остановить ТОЛЬКО winws, запущенный тестом/диагностикой, по (pid, ct).
/// Не трогает app_capture, чужие процессы и службу WinDivert: тест не имеет
/// права сносить живой DPI-канал юзера (22-ответ, этап 3.2).
pub fn stop_winws_owned(pid: u32, ct: u64) -> Result<String, String> {
    let _guard = WINWS_LIFECYCLE.lock()
        .map_err(|_| "состояние процессов winws повреждено".to_string())?;
    stop_winws_owned_locked(pid, ct)
}

/// Зарегистрировать владение winws, запущенным ВНЕ `spawn_winws` (TempWinws
/// в warp_ops). Без регистрации `stop_winws_owned` отклонит остановку, и
/// временный процесс останется сиротой, лоча .sys/cygwin1.dll.
pub fn register_temp_winws(pid: u32, ct: u64) {
    set_primary(OwnedWinws {
        role: WinwsRole::TempProbe,
        pid,
        ct,
        engine: WinwsEngine::Zapret1,
        profile: "__temp_warp__".to_string(),
        scope: WinwsScope::Hostlist,
    });
}

fn stop_winws_owned_locked(pid: u32, ct: u64) -> Result<String, String> {
    // (0,0) = временный winws не запускался: останавливать нечего, и это НЕ
    // ошибка (P1, 02-ответ спеца). Иначе Drop TempWinws логировал бы ложный
    // отказ «владелец сменился» на каждом пути без спавна.
    if pid == 0 && ct == 0 {
        return Ok("Временный winws не запускался".to_string());
    }
    let (current_pid, current_ct) = owned_winws();
    if current_pid != pid || current_ct != ct {
        return Err(format!(
            "остановка отклонена: владелец winws уже сменился (pid={}, ct={}; ожидался pid={}, ct={})",
            current_pid, current_ct, pid, ct
        ));
    }
    clear_primary();
    crate::proc_own::remove_winws();
    // Сниффер принадлежит этому же запуску — гасим вместе с ним.
    crate::domain_monitor::stop_domain_monitor();
    if ct != 0 {
        crate::proc_own::terminate_by_pid(pid, ct);
    } else {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    if crate::proc_own::proc_alive(pid, ct) {
        return Err(format!("winws (pid={}) не завершился за 2с", pid));
    }
    Ok("Процесс теста остановлен".to_string())
}

fn stop_winws_locked() -> Result<String, String> {
    clear_primary();
    crate::proc_own::remove_winws();
    // Сниффер-детектор глушим ПЕРВЫМ шагом: его поток должен успеть увидеть
    // shutdown и выйти до смерти обхода/службы (PRP ШАГ 3). Ошибка не роняет
    // штатную остановку обхода.
    crate::domain_monitor::stop_domain_monitor();
    // Вкладка «Программы» держит свой NETWORK-хендл. Закрываем его ДО
    // `sc stop WinDivert`, иначе служба зависнет в STOP_PENDING (замечание
    // спеца 29.11.26) и новые хендлы не откроются.
    crate::app_capture::stop();

    // Останавливаем скрыто, без моргания окон консоли. Гасим exe ОБОИХ
    // движков (winws.exe / winws2.exe): остановка обхода — общий жест.
    for engine in WinwsEngine::ALL {
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", engine.exe_name()])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "WinDivert.exe"]) // На всякий случай
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // `sc stop WinDivert` — только когда все хендлы приложения закрыты.
    // При живом хендле (реаниматор/карантин) служба уйдёт в STOP_PENDING и
    // новые хендлы перестанут открываться (замечание спеца 29.11.26).
    let handles_open = crate::app_capture::WINDIVERT_HANDLES.load(
        std::sync::atomic::Ordering::SeqCst,
    );
    if handles_open == 0 {
        stop_windivert_services();
    } else {
        log::warn!(
            "[AppRouting] sc stop WinDivert пропущен: открыто хендлов — {} (иначе STOP_PENDING)",
            handles_open
        );
    }

    // Даём ядру время выгрузить драйвер и освободить .sys
    thread::sleep(std::time::Duration::from_millis(800));

    // Честность (core §2.2): результат остановки проверяем, а не предполагаем.
    // Служба может не выгрузиться (медленное ядро, чужой открытый хендл) —
    // молчать об этом нельзя: файл .sys останется заблокированным.
    if is_windivert_service_running() {
        return Ok("Процессы остановлены; ВНИМАНИЕ: служба WinDivert ещё не выгрузилась (файл WinDivert64.sys может быть занят)".to_string());
    }

    Ok("Процессы остановлены".to_string())
}

/// DPI останавливает только собственный scoped PID и только DPI capture.
/// Ни marker/PID, ни состояние канала не очищаются, пока PID ещё существует.
pub fn stop_winws_for_apps() -> Result<String, String> {
    let _guard = WINWS_LIFECYCLE.lock()
        .map_err(|_| "состояние процессов winws повреждено".to_string())?;
    stop_winws_for_apps_locked()
}

fn stop_winws_for_apps_locked() -> Result<String, String> {
    if winws_scope() != WinwsScope::BoundedDirectPorts {
        return Err("scoped stop отклонён: текущий winws не принадлежит DPI".into());
    }
    // Дубль capture-stop УБРАН (12-ответ Q5): единственный оркестратор
    // остановки перехвата DPI — dpi_channel::stop_local_resources. Здесь
    // только terminate scoped winws + marker + stop_windivert_when_unused.
    let (pid, ct) = owned_winws();
    // Усыновлённый (09): гасим ТОЛЬКО по (pid, creation_time) прямым
    // TerminateProcess с перепро­веркой ct (proc_own::terminate_by_pid),
    // taskkill по PID без сверки мог бы убить чужой процесс на
    // переиспользованном PID. Spawned без ct (ct=0) — прежний taskkill.
    let command_error = if owned_winws_is_running() {
        if ct != 0 {
            crate::proc_own::terminate_by_pid(pid, ct);
            if owned_winws_is_running() {
                Some(format!(
                    "terminate по (pid={}, ct) не завершил {}",
                    pid,
                    owned_winws_engine().exe_name()
                ))
            } else {
                None
            }
        } else {
            match Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(output) if output.status.success() => None,
                Ok(output) => Some(format!("taskkill PID={} завершился с {:?}", pid, output.status.code())),
                Err(error) => Some(format!("taskkill PID={}: {}", pid, error)),
            }
        }
    } else { None };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while owned_winws_is_running() && std::time::Instant::now() < deadline {
        thread::sleep(std::time::Duration::from_millis(50));
    }
    if let Err(error) = finish_scoped_stop_marker(owned_winws_is_running()) {
        return Err(command_error.map_or(error.clone(), |cause| format!("{}; {}", error, cause)));
    }
    if let Some(error) = command_error {
        log::warn!("[DPI] PID={} уже отсутствует после ошибки команды остановки: {}", pid, error);
    }
    stop_windivert_when_unused();
    Ok("scoped winws остановлен".into())
}

fn finish_scoped_stop_marker(still_running: bool) -> Result<(), String> {
    if still_running {
        return Err("scoped winws ещё жив: owner PID/scope сохранены для повторной остановки".into());
    }
    clear_primary();
    crate::proc_own::remove_winws();
    Ok(())
}

fn stop_windivert_when_unused() {
    let handles = crate::app_capture::WINDIVERT_HANDLES.load(std::sync::atomic::Ordering::SeqCst);
    if handles != 0 { return; }
    if is_winws_running() {
        // Другой winws/winws2 может пользоваться общей службой: scoped stop её не трогает.
        log::warn!("[DPI] WinDivert оставлен: в системе есть другой winws.exe/winws2.exe");
        return;
    }
    stop_windivert_services();
    thread::sleep(std::time::Duration::from_millis(800));
}

#[cfg(test)]
mod scoped_stop_tests {
    #[test]
    fn failed_stop_preserves_owned_pid_and_scope() {
        let saved = super::ownership_lock().primary.clone();
        super::set_primary(super::OwnedWinws {
            role: super::WinwsRole::DpiChannel,
            pid: 4242,
            ct: 0,
            engine: super::WinwsEngine::Zapret1,
            profile: String::new(),
            scope: super::WinwsScope::BoundedDirectPorts,
        });
        let alive_error = super::finish_scoped_stop_marker(true).expect_err("живой owner");
        let still_owned = super::winws_scope() == super::WinwsScope::BoundedDirectPorts
            && super::owned_winws().0 == 4242;
        let stopped = super::finish_scoped_stop_marker(false);
        let cleared = super::winws_scope() == super::WinwsScope::Off
            && super::owned_winws().0 == 0;
        match saved {
            Some(entry) => super::set_primary(entry),
            None => super::clear_primary(),
        }
        assert!(alive_error.contains("owner PID/scope сохранены"));
        assert!(still_owned);
        assert_eq!(stopped, Ok(()));
        assert!(cleared);
    }
}

/// Жёсткое убийство winws.exe не выгружает драйвер-службу WinDivert из ядра,
/// и файл WinDivert64.sys остаётся заблокированным. Останавливаем службу явно,
/// иначе установщик/обновление не смогут перезаписать .sys.
/// Имя службы зависит от версии winws — гасим все известные варианты.
fn stop_windivert_services() {
    for svc in ["WinDivert", "WinDivert1.4", "windivert"] {
        let _ = Command::new("sc")
            .args(["stop", svc])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

/// Усыновление живого runtime-winws при старте GUI (09-ответ Блок 1.3;
/// классификация ролей — ответ спеца 22.12.26, Этап 2).
///
/// Роль определяется ТОЛЬКО по реальному cmdline-фильтру и live_state:
/// - пул тест-стенда 38400..=38415 (`cmdline_has_test_pool`) — НИКОГДА не
///   усыновляется в primary (баг 17.12: стенд становился DPI-транспортом);
///   осиротевший стенд гасит `cleanup_stale_test_stand` в init_app;
/// - пул DPI-канала 38100..=38355 (`cmdline_has_dpi_pool`) → DpiChannel;
/// - иначе только при совпадении (pid, creation_time) с live_state →
///   LegacyHostlist (scope из live_state);
/// - неопознанный runtime-winws → НЕ усыновляется (честная ошибка
///   FOREIGN_WINWS при включении DPI).
/// Чужой winws (из других папок) не усыновляется — как и раньше.
///
/// Возвращает усыновлённый pid если найден; вызывающий (init_app) сам
/// решает, поднимать ли поверх него DPI (restore_on_startup).
/// Чистая классификация runtime-winws при усыновлении (спец 22.12.26 Этап 6):
/// тест-пул в primary не попадает НИКОГДА; DPI-пул → DpiChannel; совпадение
/// (pid, ct) с live_state → LegacyHostlist; иначе — не угадываем.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdoptClass {
    TestStandSkip,
    DpiChannel,
    LegacyHostlist,
    Unknown,
}

fn classify_adopt_winws(args: &[String], live_pid_ct_matches: bool) -> AdoptClass {
    if crate::proc_own::cmdline_has_test_pool(args) {
        AdoptClass::TestStandSkip
    } else if crate::proc_own::cmdline_has_dpi_pool(args) {
        AdoptClass::DpiChannel
    } else if live_pid_ct_matches {
        AdoptClass::LegacyHostlist
    } else {
        AdoptClass::Unknown
    }
}

pub fn adopt_live_winws(app: &AppHandle) -> Option<u32> {
    if is_winws_for_apps_running() || owned_winws().0 != 0 {
        return None;
    }
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
    let mut found: Option<(WinwsEngine, u32, Vec<String>)> = None;
    for process in sys.processes().values() {
        let name = process.name().to_string_lossy();
        let Some(engine) = WinwsEngine::engine_of_process_name(&name) else {
            continue;
        };
        let expected_exe = engine.runtime_exe();
        if !crate::proc_own::exe_path_matches(process.exe(), &expected_exe) {
            log::info!(
                "[adopt] {} PID {} пропущен: путь {} не совпадает с runtime {}",
                engine.exe_name(),
                process.pid().as_u32(),
                process
                    .exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<недоступен>".to_string()),
                expected_exe.display()
            );
            continue;
        }
        let pid = process.pid().as_u32();
        // Уже учтённые роли не переусыновляем (стенд живёт своей записью).
        if pid == owned_winws().0 || pid == test_stand_owned().0 {
            continue;
        }
        let args: Vec<String> = process
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        found = Some((engine, pid, args));
        break;
    }
    let (engine, pid, args) = found?;
    let ct = crate::proc_own::proc_creation_time(pid).unwrap_or(0);

    // Тест-стенд не усыновляется в primary НИКОГДА (инвариант реестра).
    if classify_adopt_winws(&args, false) == AdoptClass::TestStandSkip {
        log::warn!(
            "[adopt] {} PID {} пропущен: фильтр тест-пула 38400..=38415 (тест-стенд не усыновляется в primary; осиротевший гасит cleanup_stale_test_stand)",
            engine.exe_name(),
            pid
        );
        return None;
    }

    let live = crate::proc_own::load_live_state();
    // Профиль из live_state принимаем только если он от того же движка
    // (старый live_state без engine = zapret1): чужой профиль хуже пустого.
    let live_engine_matches = live
        .winws
        .as_ref()
        .map(|w| match w.engine.as_deref() {
            None | Some("") => engine == WinwsEngine::Zapret1,
            Some(name) => WinwsEngine::from_name(name).ok() == Some(engine),
        })
        .unwrap_or(false);
    let live_pid_ct_matches = live
        .winws
        .as_ref()
        .is_some_and(|w| w.pid == pid && w.creation_time == ct);

    let (role, scope, live_profile) = match classify_adopt_winws(&args, live_pid_ct_matches) {
        AdoptClass::DpiChannel => {
            let profile = if live_engine_matches {
                live.winws.as_ref().map(|w| w.profile.clone()).unwrap_or_default()
            } else {
                String::new()
            };
            (WinwsRole::DpiChannel, WinwsScope::BoundedDirectPorts, profile)
        }
        AdoptClass::LegacyHostlist => {
            let scope = live
                .winws
                .as_ref()
                .and_then(|w| winws_scope_from_name(&w.scope))
                .unwrap_or(WinwsScope::Hostlist);
            let profile = if live_engine_matches {
                live.winws.as_ref().map(|w| w.profile.clone()).unwrap_or_default()
            } else {
                String::new()
            };
            (WinwsRole::LegacyHostlist, scope, profile)
        }
        AdoptClass::TestStandSkip | AdoptClass::Unknown => {
            // Не DPI-пул и не наша запись live_state → не угадываем роль.
            log::warn!(
                "[adopt] {} PID {} пропущен: неопознанный runtime-winws (не DPI-пул, live_state не совпадает; pid/ct ожидались {:?}) — при включении DPI даст честную ошибку {}",
                engine.exe_name(),
                pid,
                live.winws.as_ref().map(|w| (w.pid, w.creation_time)),
                FOREIGN_WINWS
            );
            return None;
        }
    };

    set_primary(OwnedWinws {
        role,
        pid,
        ct,
        engine,
        profile: live_profile.clone(),
        scope,
    });
    crate::proc_own::record_winws(winws_scope_name(scope), &live_profile, engine, pid, ct);
    let _ = app.emit(
        "log",
        format!(
            "[adopt] {} усыновлён (runtime PID {}, роль {:?}, scope {}) — процесс НЕ перезапускался",
            engine.exe_name(),
            pid,
            role,
            winws_scope_name(scope)
        ),
    );
    log::info!(
        "[adopt] {} усыновлён: pid={} ct={} engine={} role={:?} scope={} profile=\"{}\" args={}",
        engine.exe_name(),
        pid,
        ct,
        engine.as_str(),
        role,
        winws_scope_name(scope),
        live_profile,
        args.join(" ")
    );
    Some(pid)
}

/// Гасит осиротевший тест-стенд прошлой сессии (упавший/убитый GUI оставил
/// winws2 с фильтром тест-пула 38400..=38415). Такой процесс лочит
/// WinDivert-хендл тест-пула: следующий голосовой тест мгновенно падал бы
/// ADDR_IN_USE, а adoption раньше принимал его за DPI-транспорт (логи
/// jura- 22.12.26). Вызывается из init_app ДО adopt_live_winws.
pub fn cleanup_stale_test_stand(app: &AppHandle) {
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
    let mut orphan: Option<(WinwsEngine, u32)> = None;
    for process in sys.processes().values() {
        let name = process.name().to_string_lossy();
        let Some(engine) = WinwsEngine::engine_of_process_name(&name) else {
            continue;
        };
        if !crate::proc_own::exe_path_matches(process.exe(), &engine.runtime_exe()) {
            continue;
        }
        let pid = process.pid().as_u32();
        if pid == owned_winws().0 || pid == test_stand_owned().0 {
            continue;
        }
        let args: Vec<String> = process
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        if crate::proc_own::cmdline_has_test_pool(&args) {
            orphan = Some((engine, pid));
            break;
        }
    }
    let Some((engine, pid)) = orphan else {
        return;
    };
    let ct = crate::proc_own::proc_creation_time(pid).unwrap_or(0);
    let notice = format!(
        "Обнаружен осиротевший тест-стенд прошлой сессии ({} PID {}) — останавливаю и возвращаю тест-пул...",
        engine.exe_name(),
        pid
    );
    log::warn!("[init] осиротевший тест-стенд: engine={} pid={} ct={} — гашу", engine.as_str(), pid, ct);
    let _ = app.emit("log", notice);
    crate::proc_own::terminate_by_pid(pid, ct);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while crate::proc_own::proc_alive(pid, ct) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if crate::proc_own::proc_alive(pid, ct) {
        log::warn!("[init] осиротевший тест-стенд PID {} не завершился за 3с — тест-пул не возвращён", pid);
    } else {
        crate::dpi_direct::release_test_pool();
    }
}

/// Чистка грязного состояния после прошлого сеанса: winws-процессов нет, а
/// драйвер-служба WinDivert осталась загруженной (приложение упало/убили,
/// служба не успела выгрузиться при закрытии). Загруженный драйвер ничего
/// не обходит — это мусор, блокирующий .sys, выгружаем его при старте.
pub fn cleanup_stale_windivert(app: &AppHandle) {
    if is_winws_running() || !is_windivert_service_running() {
        return;
    }
    let _ = app.emit("log", "Обнаружен остаточный драйвер WinDivert (обход не активен) — выгружаю службу...".to_string());
    stop_windivert_services();
    thread::sleep(std::time::Duration::from_millis(800));
    if is_windivert_service_running() {
        let _ = app.emit("log", "ВНИМАНИЕ: остаточная служба WinDivert не выгрузилась (возможно, её использует другой процесс).".to_string());
    }
}

/// Ждёт полной остановки обхода: процесс winws мёртв И служба WinDivert
/// выгружена (или не дождались — вышел потолок). Нужен вместо слепого сна
/// перед сетевыми пробами анализа: WinDivert перехватывает трафик, пока
/// жив, и незавершённая выгрузка давала пробам ложные обрывы «без обхода»
/// (кейс eu.aptabase.com: домен ложно Classified «сломан сам» → вредный
/// совет «добавьте в обход»). Возвращает true, если выгрузка подтвердилась.
pub fn wait_bypass_fully_stopped(timeout: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        if !is_winws_running() && !is_windivert_service_running() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Загружена ли драйвер-служба WinDivert (может жить даже после смерти winws.exe).
fn is_windivert_service_running() -> bool {
    for svc in ["WinDivert", "WinDivert1.4", "windivert"] {
        if let Ok(out) = Command::new("sc")
            .args(["query", svc])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("RUNNING") {
                return true;
            }
        }
    }
    false
}

/// Активен ли обход. Честность (core §2.2): обход — это живой процесс
/// winws.exe или winws2.exe (движки zapret1/zapret2), и НИЧЕГО больше.
/// Драйвер-служба WinDivert может пережить смерть процесса (упавшее
/// приложение, не успевшая выгрузиться служба), но загруженный драйвер сам
/// ничего не обходит — считать его активностью значит лгать в UI («ПРОЦЕСС
/// АКТИВЕН» на мёртвом обходе). Имя сравниваем точно: substring-поиск ловил
/// бы чужие процессы с «winws» внутри имени.
pub fn is_winws_running() -> bool {
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
    sys.processes().values().any(|process| {
        WinwsEngine::matches_process_name(&process.name().to_string_lossy())
    })
}

/// Жив именно наш запущенный child: имя без PID может принадлежать любому
/// другому экземпляру winws, а загруженный драйвер доказательством не является.
/// Для усыновлённого владельца дополнительно сверяем creation_time (09:
/// PID мог переиспользоваться, пока прошлая GUI была закрыта).
pub fn owned_winws_is_running() -> bool {
    let (pid, ct) = owned_winws();
    if pid == 0 {
        return false;
    }
    if ct != 0 {
        return crate::proc_own::proc_alive(pid, ct);
    }
    let expected = owned_winws_engine().exe_name();
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
    sys.processes().get(&sysinfo::Pid::from_u32(pid)).is_some_and(|process| {
        process.name().to_string_lossy().eq_ignore_ascii_case(expected)
    })
}

/// Быстрый per-flow readiness без перечисления процессов Windows.
/// Scope/owner PID устанавливаются spawn и снимаются стопом; строгая проверка
/// живости остаётся в is_winws_for_apps_running() для статуса и lifecycle.
pub fn winws_for_apps_scope_active() -> bool {
    winws_scope() == WinwsScope::BoundedDirectPorts && owned_winws().0 != 0
}

pub fn is_winws_for_apps_running() -> bool {
    winws_scope() == WinwsScope::BoundedDirectPorts && owned_winws_is_running()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winws_scope_is_explicit_and_stable_in_status() {
        let variants = [
            (WinwsScope::Off, "off"),
            (WinwsScope::Hostlist, "hostlist"),
            (WinwsScope::AllTraffic, "all_traffic"),
            (WinwsScope::BoundedDirectPorts, "bounded_direct_ports"),
        ];
        for (index, (scope, name)) in variants.into_iter().enumerate() {
            assert_eq!(scope as u8 as usize, index);
            assert_eq!(serde_json::to_value(scope).unwrap(), name);
        }
    }

    /// Спец 22.12.26 Этап 6: классификация adopt — тест-стенд (test pool) не
    /// усыновляется в primary даже при совпавшем live_state; DPI-пул →
    /// DpiChannel; legacy → только при (pid, ct)-совпадении; иначе Unknown.
    #[test]
    fn adopt_classification_keeps_test_stand_out_of_primary() {
        use crate::dpi_direct::{SRC_PORT_END, SRC_PORT_START, TEST_POOL_END, TEST_POOL_START};
        let dpi: Vec<String> =
            vec![format!("--wf-raw=(tcp and srcport {}-{})", SRC_PORT_START, SRC_PORT_END)];
        let test: Vec<String> =
            vec![format!("--wf-raw=(tcp and srcport {}-{})", TEST_POOL_START, TEST_POOL_END)];
        let legacy: Vec<String> = vec!["--hostlist=auto".to_string()];

        assert_eq!(classify_adopt_winws(&test, true), AdoptClass::TestStandSkip);
        assert_eq!(classify_adopt_winws(&test, false), AdoptClass::TestStandSkip);
        assert_eq!(classify_adopt_winws(&dpi, false), AdoptClass::DpiChannel);
        assert_eq!(classify_adopt_winws(&dpi, true), AdoptClass::DpiChannel);
        assert_eq!(classify_adopt_winws(&legacy, true), AdoptClass::LegacyHostlist);
        assert_eq!(classify_adopt_winws(&legacy, false), AdoptClass::Unknown);
    }

    fn default_profiles() -> Vec<serde_json::Value> {
        serde_json::from_str(include_str!("../profiles_default.json")).expect("дефолтный JSON профилей")
    }

    fn resolve(name: &str, game_filter: bool) -> (Vec<String>, Vec<String>) {
        let profiles = default_profiles();
        let p = profiles
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("профиль «{}» не найден в profiles_default.json", name));
        let args = p["args"].as_str().expect("args — строка");
        resolve_args_core(args, game_filter, "C:/fake/lists", "C:/fake/bin", true)
            .expect("resolve без ошибок")
    }

    /// resolve по ДВИЖКУ профиля: движок берётся из поля "engine" (ССОТ),
    /// zapret2 получает абсолютный lua-каталог (как lua_dir_for в проде).
    fn resolve_engine(
        p: &serde_json::Value,
        game_filter: bool,
        dpi_bypass: bool,
        mode: ResolveMode,
    ) -> (Vec<String>, Vec<String>) {
        let name = p["name"].as_str().unwrap_or("?");
        let args = p["args"].as_str().expect("args — строка");
        let engine = WinwsEngine::from_profile(p)
            .unwrap_or_else(|e| panic!("{}: некорректное поле engine: {}", name, e));
        let lua_dir = match engine {
            WinwsEngine::Zapret1 => "",
            WinwsEngine::Zapret2 => "C:/fake/runtime/zapret2/lua",
        };
        resolve_args_core_mode_for_engine(
            args, game_filter, "C:/fake/lists", "C:/fake/bin", lua_dir, dpi_bypass, engine, mode,
        )
        .unwrap_or_else(|e| panic!("{}: resolve упал: {}", name, e))
    }

    /// Общий инвариант корпуса (PRP §5.4): после resolve_args_core у профиля
    /// ipset-аргументы вырезаны, плейсхолдеров не осталось, каждый юзерский
    /// hostlist получил ровно один дефолт-аппенд, game_filter подставлен.
    fn assert_corpus_invariants(final_args: &[String], skipped: &[String], game_filter: bool) {
        let joined = final_args.join("\u{1}");
        // ipset вырезан, а skipped — только ipset.
        assert!(!joined.contains("--ipset"), "ipset-аргументы обязаны быть вырезаны");
        assert!(!skipped.is_empty(), "в корпусных профилях есть ipset-аргументы");
        assert!(
            skipped.iter().all(|a| a.starts_with("--ipset=") || a.starts_with("--ipset-exclude=")),
            "skipped содержит только ipset-аргументы: {:?}",
            skipped
        );
        // Все плейсхолдеры заменены.
        assert!(!joined.contains('{') && !joined.contains('}'), "остались плейсхолдеры: {}", joined);
        // User-списки апстрима не протекли.
        assert!(!joined.contains("-user.txt"), "upstream user-списки выбрасываются (§3.4)");

        // Ровно один дефолт-аппенд на каждый юзерский hostlist/exclude.
        // Юзерский аргумент отличаем по отсутствию сегмента /defaults/
        // (иначе дефолт …/defaults/list-general.txt сам оканчивается на
        // /list-general.txt и попал бы в счётчик юзерских).
        let count = |prefix: &str, path: &str, is_default: bool| -> usize {
            final_args
                .iter()
                .filter(|a| {
                    a.starts_with(prefix) && a.ends_with(path) && a.contains("/defaults/") == is_default
                })
                .count()
        };
        for (user_path, default_path) in [
            ("/list-general.txt", "/defaults/list-general.txt"),
            ("/list-google.txt", "/defaults/list-google.txt"),
            ("/list-exclude.txt", "/defaults/default-exclude.txt"),
        ] {
            let users = count("--hostlist=", user_path, false) + count("--hostlist-exclude=", user_path, false);
            let defaults = count("--hostlist=", default_path, true) + count("--hostlist-exclude=", default_path, true);
            assert!(users > 0, "в профиле нет юзерского {} — шаблон битый", user_path);
            assert_eq!(users, defaults, "дефолт-аппендов {} != юзерских {}", default_path, user_path);
        }

        // {GAME_FILTER} → порты: включён 1024-65535, выключен 12.
        let ports = if game_filter { "1024-65535" } else { "12" };
        assert!(
            final_args.iter().any(|a| a.contains(ports)),
            "game_ports {} не подставлены",
            ports
        );
    }

    #[test]
    fn alt12_resolves_with_game_filter_on() {
        let (final_args, skipped) = resolve("1.10.4 - General (ALT12)", true);
        assert_corpus_invariants(&final_args, &skipped, true);
        assert!(final_args.iter().any(|a| a.contains("--filter-tcp=1024-65535")), "tcp game-секция");
        assert!(final_args.iter().any(|a| a.contains("--filter-udp=1024-65535")), "udp game-секция");
    }

    #[test]
    fn alt12_resolves_with_game_filter_off() {
        let (final_args, skipped) = resolve("1.10.4 - General (ALT12)", false);
        assert_corpus_invariants(&final_args, &skipped, false);
        assert!(final_args.iter().any(|a| a.contains("--filter-tcp=12")), "порты по умолчанию");
        assert!(
            !final_args.iter().any(|a| a.contains("1024-65535")),
            "выключенный game filter не оставляет 1024-65535"
        );
    }

    #[test]
    fn exp_resolves_and_keeps_fake_files() {
        let (final_args, skipped) = resolve("1.10.4 - General (EXP)", true);
        assert_corpus_invariants(&final_args, &skipped, true);
        assert!(
            final_args.iter().any(|a| a.contains("--filter-l7=quic")),
            "EXP несёт --filter-l7=quic"
        );
    }

    /// Этап 2 (02-ответ спеца): голос Discord идёт по UDP 50000-65535, а не
    /// только 50000-50100. Инвариант корпуса: каждая секция с
    /// `--filter-l7=discord,stun` фильтрует полный медиа-диапазон, а
    /// `--dpi-desync-any-protocol` в ней запрещён (он десинкает весь UDP
    /// подряд и рвёт голос). Окно `--wf-udp`/`--wf-udp-out` обязано включать
    /// те же порты, иначе winws их просто не увидит.
    #[test]
    fn discord_voice_sections_cover_full_media_range_without_any_protocol() {
        let profiles = default_profiles();
        let mut checked = 0usize;
        for p in &profiles {
            let name = p["name"].as_str().unwrap_or("?");
            let args = p["args"].as_str().expect("args — строка");
            for section in args.split("--new") {
                if !section.contains("--filter-l7=discord,stun") {
                    continue;
                }
                checked += 1;
                assert!(
                    section.contains("--filter-udp=19294-19344,50000-65535"),
                    "{}: Discord-секция обязана фильтровать UDP 19294-19344,50000-65535: {}",
                    name,
                    section.trim()
                );
                assert!(
                    !section.contains("--dpi-desync-any-protocol"),
                    "{}: any-protocol в Discord-секции ломает голос: {}",
                    name,
                    section.trim()
                );
            }
            for arg in args.split_whitespace() {
                if arg.starts_with("--wf-udp=") || arg.starts_with("--wf-udp-out=") {
                    assert!(
                        arg.contains("50000-65535"),
                        "{}: {} обязан включать медиа-диапазон 50000-65535",
                        name,
                        arg
                    );
                }
            }
        }
        assert!(checked >= 40, "Discord-секций найдено слишком мало: {}", checked);
    }

    /// Контрактный аудит Discord-покрытия профилей (этап 4.1 ответа спеца 05):
    /// фиксируем ФАКТ текущего корпуса, не меняя 48+ профилей вслепую.
    /// 1) `Discord Media` с `--hostlist-domains=discord.media` намеренно НЕ
    ///    включает порт 443 (wss://*.discord.media:443 обслуживают Domain/IP TLS);
    /// 2) только профиль `2.0.0 - General (EXP)` (минимум) несёт в `Discord Voice`
    ///    расширенный l7-фильтр `discord,stun,unknown` + `--payload=unknown`.
    /// Изменение этих фактов требует живого замера на стенде и обновления теста.
    #[test]
    fn discord_profile_contract_audit_voice_l7_and_media_443() {
        let profiles = default_profiles();
        let mut voice_unknown_l7: Vec<String> = Vec::new();
        let mut media_sections = 0usize;
        for p in &profiles {
            if WinwsEngine::from_profile(p).ok() != Some(WinwsEngine::Zapret2) {
                continue;
            }
            let name = p["name"].as_str().unwrap_or("?");
            let args = p["args"].as_str().unwrap_or("");
            for section in args.split("--new") {
                if section.contains("--hostlist-domains=discord.media") {
                    media_sections += 1;
                    let filter_tcp = section
                        .split_whitespace()
                        .find(|a| a.starts_with("--filter-tcp="))
                        .unwrap_or("");
                    let has_443 = filter_tcp
                        .strip_prefix("--filter-tcp=")
                        .is_some_and(|ports| {
                            ports.split(',').any(|p| {
                                p == "443"
                                    || p.strip_prefix("443-").is_some()
                                    || p.strip_suffix("-443").is_some()
                            })
                        });
                    assert!(
                        !has_443,
                        "{}: Discord Media неожиданно включает 443 в {}: {}",
                        name,
                        filter_tcp,
                        section.trim()
                    );
                }
                if section.contains("Discord Voice") {
                    if section.contains("--filter-l7=discord,stun,unknown")
                        && section.contains("--payload=unknown")
                    {
                        voice_unknown_l7.push(name.to_string());
                    }
                }
            }
        }
        assert!(media_sections >= 20, "Discord Media секций слишком мало: {}", media_sections);
        assert!(
            voice_unknown_l7.iter().any(|n| n == "2.0.0 - General (EXP)"),
            "2.0.0 - General (EXP) обязан нести --filter-l7=discord,stun,unknown + --payload=unknown в Discord Voice; найдено: {:?}",
            voice_unknown_l7
        );
    }

    #[test]
    fn dpi_off_channel_skips_general_and_google_appends_channel_exclude() {
        // Этап A (группы маршрутизации, 19.11.26): dpi-группа НЕ на winws →
        // юзерские hostlist-аргументы list-general/list-google вырезаются
        // вместе со своими дефолт-аппендами, артефакт маршрутизации
        // (channel-exclude) приписывается после каждого юзерского exclude.
        let (final_args, skipped) = resolve_args_core(
            "--hostlist={LISTS_DIR}/list-general.txt --hostlist={LISTS_DIR}/list-google.txt --hostlist-exclude={EXCLUDE_DIR}/list-exclude.txt --dpi-desync=fake,disorder2",
            false,
            "C:/fake/lists",
            "C:/fake/bin",
            false,
        )
        .expect("resolve без ошибок");
        let joined = final_args.join("\u{1}");
        assert!(
            !joined.contains("list-general.txt"),
            "dpi-список general вырезан при dpi≠winws: {}", joined
        );
        assert!(
            !joined.contains("list-google.txt"),
            "dpi-список google вырезан при dpi≠winws: {}", joined
        );
        assert!(
            joined.contains("--hostlist-exclude=C:/fake/lists/defaults/channel-exclude.txt"),
            "артефакт маршрутизации приписан после юзерского exclude: {}", joined
        );
        assert!(
            skipped.iter().any(|a| a.contains("list-general.txt")),
            "вырезанный аргумент попал в skipped (виден в логе): {:?}", skipped
        );
    }

    #[test]
    fn alt13_and_fake_tls_auto_alt3_resolve_clean() {
        for name in ["1.10.4 - General (ALT13)", "1.10.4 - General (FAKE TLS AUTO ALT3)"] {
            let (final_args, skipped) = resolve(name, true);
            assert_corpus_invariants(&final_args, &skipped, true);
        }
    }

    #[test]
    fn whole_default_corpus_resolves() {
        // Каждый дефолтный профиль обязан разрешаться БЕЗ ошибок и мусора —
        // защита от опечаток в будущих правках profiles_default.json.
        // Движок берётся из профиля: zapret2 получает {LUA_DIR} и свой диалект.
        let profiles = default_profiles();
        assert!(profiles.len() >= 48, "полный корпус на месте, найден {}", profiles.len());
        for p in &profiles {
            let name = p["name"].as_str().unwrap_or("?");
            let engine = WinwsEngine::from_profile(p)
                .unwrap_or_else(|e| panic!("{}: некорректное поле engine: {}", name, e));
            let (final_args, _) = resolve_engine(p, true, true, ResolveMode::Hostlist);
            let joined = final_args.join("\u{1}");
            assert!(!joined.contains('{'), "{}: остались плейсхолдеры", name);
            assert!(!joined.contains('}'), "{}: остались плейсхолдеры", name);
            if engine == WinwsEngine::Zapret2 {
                // Конвертер не должен был протащить bat-синтаксис.
                assert!(!joined.contains('%'), "{}: остался %VAR%", name);
                assert!(!joined.contains('^'), "{}: остался перенос ^", name);
                assert!(!joined.contains("-user.txt"), "{}: upstream user-список", name);
                // --template/--import — штатная механика winws2 (фильтры i/h):
                // профиль 2.0.0 обязан сохранять секции template/import
                // (правка 21.12.26: без них ломается даже discord).
                assert!(joined.contains("--template="), "{}: потеряна секция --template", name);
                assert!(joined.contains("--import="), "{}: потеряна секция --import", name);
                // Пути lua обязаны быть АБСОЛЮТНЫМИ (cwd=winws2 не гарантирует lua).
                for arg in &final_args {
                    if let Some(path) = arg.strip_prefix("--lua-init=@") {
                        assert!(
                            std::path::Path::new(path).is_absolute(),
                            "{}: --lua-init путь обязан быть абсолютным: {}",
                            name, arg
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn all_traffic_keeps_its_legacy_argument_contract() {
        let (args, _) = resolve_args_core_mode(
            "--wf-filter-lan=1 --wf-tcp=80,443 --wf-udp=443 --filter-tcp=1024-65535 --filter-l7=tls --hostlist={LISTS_DIR}/list-general.txt",
            true,
            "C:/fake/lists",
            "C:/fake/bin",
            true,
            ResolveMode::AllTraffic,
        ).expect("legacy AllTraffic resolve");
        assert_eq!(args, [
            "--wf-filter-lan=1",
            "--wf-tcp=80,443",
            "--wf-udp=443",
            "--filter-tcp=1024-65535",
            "--filter-l7=tls",
        ]);
    }

    #[test]
    fn whole_default_corpus_scopes_to_direct_source_ports() {
        for p in &default_profiles() {
            let name = p["name"].as_str().unwrap_or("?");
            let args = p["args"].as_str().expect("args — строка");
            let engine = WinwsEngine::from_profile(p)
                .unwrap_or_else(|e| panic!("{}: engine: {}", name, e));
            let source_tokens = shlex::split(&args.replace("{GAME_FILTER}", "1024-65535"))
                .expect("корпусный профиль парсится");
            let source_l7: Vec<String> = source_tokens.iter()
                .filter(|arg| arg.starts_with("--filter-l7=")).cloned().collect();
            // Доменные матчеры winws2 (--hostlist-domains / --hostlist-exclude-domains)
            // scope-режим ОБЯЗАН сохранить: иначе YouTube WS применит wssize-правила
            // ко всему TLS:443, а не только к googlevideo.com.
            let source_domains: Vec<String> = source_tokens.iter()
                .filter(|arg| arg.starts_with("--hostlist-domains=") || arg.starts_with("--hostlist-exclude-domains="))
                .cloned().collect();

            for dpi_bypass in [true, false] {
                let (final_args, _skipped) = resolve_engine(p, true, dpi_bypass, ResolveMode::AppPorts);
                match engine {
                    WinwsEngine::Zapret1 => {
                        assert_eq!(final_args.iter().filter(|a| a.starts_with("--wf-raw=")).count(), 1, "{}", name);
                        assert_eq!(final_args[0], format!("--wf-raw={}", crate::dpi_direct::windivert_raw_filter()));
                        assert!(final_args.contains(&"--wf-l3=ipv4".to_string()), "{}: IPv4 scope", name);
                        for arg in &final_args {
                            assert!(!arg.starts_with("--hostlist"), "{}: остался hostlist: {}", name, arg);
                            assert!(!arg.starts_with("--wf-tcp=") && !arg.starts_with("--wf-udp="), "{}: прошлый packet filter: {}", name, arg);
                            assert!(!arg.starts_with("--wf-raw=") || arg.as_str() == final_args[0].as_str(), "{}: старый raw filter", name);
                            assert!(!arg.starts_with("--wf-filter-lan"), "{}: raw сам исключает private/LAN", name);
                        }
                    }
                    WinwsEngine::Zapret2 => {
                        // winws2: ровно один --wf-raw-part, БЕЗ --wf-l3.
                        assert_eq!(final_args.iter().filter(|a| a.starts_with("--wf-raw-part=")).count(), 1, "{}", name);
                        assert_eq!(
                            final_args[0],
                            format!("--wf-raw-part={}", crate::dpi_direct::windivert_raw_filter()),
                            "{}: scope-фильтр первым",
                            name
                        );
                        assert!(!final_args.iter().any(|a| a.starts_with("--wf-l3")), "{}: у winws2 нет --wf-l3", name);
                        for arg in &final_args {
                            // Старые packet-фильтры режутся (их заменяет --wf-raw-part)...
                            // Файловые hostlist/ipset zapret2 НЕ режутся (правка
                            // 21.12.26: template i/h и их списки — часть стратегий
                            // 2.0.0; без них ломается даже discord).
                            assert!(
                                !arg.starts_with("--wf-tcp=") && !arg.starts_with("--wf-udp=")
                                    && !arg.starts_with("--wf-tcp-out=") && !arg.starts_with("--wf-udp-out=")
                                    && !arg.starts_with("--wf-tcp-in=") && !arg.starts_with("--wf-udp-in="),
                                "{}: прошлый packet filter: {}", name, arg
                            );
                            assert!(!arg.starts_with("--wf-raw="), "{}: старый raw filter", name);
                            assert!(
                                !arg.starts_with("--wf-raw-part=") || arg.as_str() == final_args[0].as_str(),
                                "{}: лишний wf-raw-part", name
                            );
                            assert!(!arg.starts_with("--wf-filter-lan"), "{}: raw сам исключает private/LAN", name);
                        }
                        // ...а файловые списки/template/import сохраняются как в профиле.
                        let norm = |t: &String| t.replace("{LISTS_DIR}", "C:/fake/lists")
                            .replace("{EXCLUDE_DIR}", "C:/fake/lists");
                        let is_kept = |arg: &String| arg.starts_with("--template=") || arg.starts_with("--import=")
                            || arg.starts_with("--hostlist=") || arg.starts_with("--hostlist-exclude=")
                            || arg.starts_with("--ipset=") || arg.starts_with("--ipset-exclude=");
                        let source_templates: Vec<String> = source_tokens.iter()
                            .filter(|arg| is_kept(arg))
                            // dpi_bypass=false: Этап A штатно режет юзерские
                            // --hostlist= list-general/list-google (см. resolve).
                            .filter(|arg| dpi_bypass
                                || !(arg.starts_with("--hostlist=")
                                    && (arg.contains("list-general.txt") || arg.contains("list-google.txt"))))
                            .map(&norm).collect();
                        let actual_templates: Vec<String> = final_args.iter()
                            .filter(|arg| is_kept(arg)).cloned().collect();
                        assert_eq!(source_templates, actual_templates,
                            "{}: template/import/hostlist/ipset обязаны сохраняться", name);
                        // ...а доменные матчеры остаются один в один.
                        let resolved_domains: Vec<String> = final_args.iter()
                            .filter(|arg| arg.starts_with("--hostlist-domains=") || arg.starts_with("--hostlist-exclude-domains="))
                            .cloned().collect();
                        assert_eq!(source_domains, resolved_domains, "{}: доменные матчеры обязаны сохраняться", name);
                    }
                }

                // Destination-фильтры внутри --new секций scope НЕ имеет права удалять.
                if args.contains("--filter-") {
                    let destination: Vec<String> = source_tokens.iter()
                        .filter(|arg| arg.starts_with("--filter-tcp=") || arg.starts_with("--filter-udp=")).cloned().collect();
                    let actual: Vec<String> = final_args.iter()
                        .filter(|arg| arg.starts_with("--filter-tcp=") || arg.starts_with("--filter-udp=")).cloned().collect();
                    assert_eq!(destination, actual, "{}: destination фильтры секций", name);
                }
                let resolved_l7: Vec<String> = final_args.iter()
                    .filter(|arg| arg.starts_with("--filter-l7=")).cloned().collect();
                assert_eq!(source_l7, resolved_l7, "{}: L7-фильтры должны сохраняться один в один", name);
            }
        }
    }

    #[test]
    fn zapret2_youtube_ws_keeps_googlevideo_scope_in_app_ports() {
        // Отдельный контракт YouTube WS: GooglevideoWS-секция привязана
        // --hostlist-domains=googlevideo.com; после AppPorts-сужения она обязана
        // остаться привязанной только к googlevideo (не «весь TLS:443»).
        let profiles = default_profiles();
        let ws = profiles.iter()
            .find(|p| p["name"] == "2.0.0 - General (YouTube WS)")
            .expect("профиль YouTube WS на месте");
        let engine = WinwsEngine::from_profile(ws).expect("engine YouTube WS");
        assert_eq!(engine, WinwsEngine::Zapret2);
        for dpi_bypass in [true, false] {
            let (final_args, _) = resolve_engine(ws, true, dpi_bypass, ResolveMode::AppPorts);
            assert!(
                final_args.contains(&"--hostlist-domains=googlevideo.com".to_string()),
                "YouTube WS потерял доменную привязку при dpi_bypass={}: {:?}",
                dpi_bypass,
                final_args
            );
            assert!(final_args.contains(&"--wf-tcp-empty=1".to_string()), "опции WS потеряны");
            assert!(final_args.contains(&"--ipcache-hostname=1".to_string()), "опции WS потеряны");
            assert!(
                final_args.iter().any(|a| a.ends_with("/wssize-retry.lua")),
                "lua wssize-retry потерян: {:?}",
                final_args
            );
            // Файловые хостлисты/ipset — часть стратегии 2.0.0 (template i/h),
// scoped-режим их СОХРАНЯЕТ (правка 21.12.26: без них ломается обход).
            assert!(final_args.iter().any(|a| a.starts_with("--hostlist-exclude=")), "файловый exclude потерян");
            if dpi_bypass {
                assert!(final_args.iter().any(|a| a.starts_with("--hostlist=")), "файловый hostlist потерян");
            }
            assert!(final_args.iter().any(|a| a.starts_with("--ipset")), "ipset потерян");
            assert!(final_args.iter().any(|a| a.starts_with("--template=")), "template потерян");
            assert!(final_args.iter().any(|a| a.starts_with("--import=")), "import потерян");
            assert!(!final_args.iter().any(|a| a.starts_with("--wf-l3")), "у winws2 нет --wf-l3");
        }
    }

    #[test]
    fn lua_dir_placeholder_is_rejected_for_zapret1() {
        // {LUA_DIR} принадлежит диалекту zapret2; winws1 не знает lua-движка
        // и не должен молча подставить пустой путь.
        let err = resolve_args_core_mode_for_engine(
            "--lua-init=@\"{LUA_DIR}/blobs.lua\" --wf-tcp-out=443",
            false,
            "C:/fake/lists",
            "C:/fake/bin",
            "",
            true,
            WinwsEngine::Zapret1,
            ResolveMode::Hostlist,
        )
        .expect_err("zapret1 с {LUA_DIR} обязан быть ошибкой");
        assert!(err.contains("zapret2"), "ошибка называет движок-владельца: {}", err);
    }

    #[test]
    fn scoped_mode_keeps_l7_and_removes_only_scoping_filters() {
        let (args, _) = resolve_args_core_mode(
            "--wf-filter-lan=1 --wf-tcp=80,443 --wf-udp=443 --wf-raw=ip --filter-tcp=80 --filter-udp=443 --filter-l7=tls,quic --hostlist={LISTS_DIR}/list-general.txt",
            false,
            "C:/fake/lists",
            "C:/fake/bin",
            true,
            ResolveMode::AppPorts,
        ).expect("scoped resolve");
        assert!(!args.contains(&"--wf-filter-lan=1".to_string()));
        assert!(args.contains(&"--filter-l7=tls,quic".to_string()));
        assert!(args.contains(&"--filter-tcp=80".to_string()));
        assert!(args.contains(&"--filter-udp=443".to_string()));
        assert!(args.contains(&"--wf-l3=ipv4".to_string()));
    }

    #[test]
    fn corpus_fake_bin_paths_are_absolute() {
        // Контракт resolve_args_core (PRP 07.11.26): путь к каждому .bin-фейку
        // после подстановки {BIN_DIR} обязан быть АБСОЛЮТНЫМ. Относительный
        // путь делает запуск winws и монитор фейков зависимыми от CWD
        // процесса (мина «фейк не прочитан: os error 2»). Zapret2-профили
        // .bin-фейков в аргументах не несут (блобы грузит blobs.lua), но
        // прогоняются тем же контрактом.
        let profiles = default_profiles();
        for game_filter in [true, false] {
            for p in &profiles {
                let name = p["name"].as_str().unwrap_or("?");
                let (final_args, _) = resolve_engine(p, game_filter, true, ResolveMode::Hostlist);
                for arg in &final_args {
                    if !arg.contains(".bin") {
                        continue;
                    }
                    let path = arg
                        .split_once('=')
                        .map(|(_, p)| p)
                        .unwrap_or_else(|| panic!("{}: .bin-аргумент без «=путь»: {}", name, arg));
                    assert!(!path.contains('{'), "{}: плейсхолдер не заменён: {}", name, arg);
                    assert!(
                        std::path::Path::new(path).is_absolute(),
                        "{}: путь к фейку обязан быть абсолютным: {}",
                        name,
                        arg
                    );
                }
            }
        }
    }

    #[test]
    fn get_bin_dir_returns_absolute_path() {
        // PRP 07.11.26, шаги 2-3: get_bin_dir обязан вернуть абсолютный путь
        // к bin/ (в cargo test exe лежит в target/debug/deps — поиск
        // поднимается до корня проекта), а не тихий CWD-зависимый «bin».
        let dir = get_bin_dir().expect("bin/ должен находиться в dev-раскладке");
        assert!(
            dir.is_absolute(),
            "get_bin_dir обязан возвращать абсолютный путь, получил: {}",
            dir.display()
        );
    }

    #[test]
    fn find_bin_dir_finds_next_to_exe_and_up_the_tree() {
        // Релиз-раскладка: bin/ рядом с «exe» (0 уровней подъёма).
        let root = std::env::temp_dir().join(format!("dpi_gui_bindir_{}", std::process::id()));
        let app_dir = root.join("app");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&app_dir).expect("создание app/");
        std::fs::create_dir_all(&bin_dir).expect("создание bin/");
        std::fs::write(bin_dir.join(WINWS_EXE), b"stub").expect("заглушка winws.exe");

        let found = find_bin_dir_from(&app_dir, BIN_SEARCH_MAX_UP).expect("bin найден рядом с exe");
        assert_eq!(found, bin_dir, "релиз: bin/ берётся рядом с exe");
        assert!(found.is_absolute(), "найденный путь абсолютный: {}", found.display());

        // Dev-раскладка: target/debug/deps → bin/ в корне (3 уровня подъёма).
        let deep = root.join("target").join("debug").join("deps");
        std::fs::create_dir_all(&deep).expect("создание target/debug/deps");
        let found = find_bin_dir_from(&deep, BIN_SEARCH_MAX_UP).expect("bin найден вверх по дереву");
        assert_eq!(found, bin_dir, "dev: bin/ найден подъёмом до корня");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn find_bin_dir_without_winws_or_bin_is_honest_error() {
        // Пустой корень и bin/ без winws.exe — обе раскладки битые:
        // молчаливый относительный фоллбек запрещён, обязана быть ошибка.
        let root = std::env::temp_dir().join(format!("dpi_gui_bindir_bad_{}", std::process::id()));
        std::fs::create_dir_all(root.join("app").join("bin")).expect("создание app/bin (пустой)");
        let start = root.join("app");

        let err = find_bin_dir_from(&start, 0)
            .expect_err("bin/ без winws.exe обязан дать ошибку");
        assert!(err.contains("bin/"), "причина называет bin/: {}", err);

        std::fs::remove_dir_all(root.join("app")).expect("чистка пустой раскладки");
        let err = find_bin_dir_from(&start, 0)
            .expect_err("без bin/ вообще обязана быть ошибка");
        assert!(err.contains("bin/"), "причина называет bin/: {}", err);

        let _ = std::fs::remove_dir_all(&root);
    }

    // ===================== Живой smoke: два winws на WinDivert 2.2 =====================

    /// PID'ы живых winws.exe/winws2.exe системно (в чужом процессе in-process
    /// scope/owned не видны, поэтому smoke опирается на tasklist).
    fn winws_pids_system() -> Vec<u32> {
        let mut out = Vec::new();
        for exe in ["winws.exe", "winws2.exe"] {
            let filter = format!("IMAGENAME eq {}", exe);
            let Ok(res) = std::process::Command::new("tasklist")
                .args(["/FO", "CSV", "/NH", "/FI", &filter])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            else {
                continue;
            };
            for line in String::from_utf8_lossy(&res.stdout).lines() {
                let cols: Vec<&str> = line.split(',').map(|c| c.trim_matches('"').trim()).collect();
                if cols.len() >= 2 && cols[0].eq_ignore_ascii_case(exe) {
                    if let Ok(pid) = cols[1].parse::<u32>() {
                        out.push(pid);
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Страховка: smoke не должен оставить стенд живым даже при падении assert.
    struct StandSmokeGuard;
    impl Drop for StandSmokeGuard {
        fn drop(&mut self) {
            let _ = stop_test_stand();
        }
    }

    /// Живой smoke §3.1 (02-ответ спеца): тест-стенд (свой winws на тест-пуле
    /// 38400..=38415) рядом с ЖИВЫМ DPI (winws2 на пуле 38100..=38355).
    /// Проверяем: оба процесса живы одновременно; стенд реально обрабатывает
    /// UDP STUN и TLS ClientHello; остановка стенда не трогает живой обход.
    ///
    /// Запуск ТОЛЬКО по явному разрешению владельца, двойной предохранитель:
    /// `DPI_GUI_LIVE_SMOKE=1 cargo test live_smoke_test_stand_parallel -- --ignored --nocapture`
    #[test]
    #[ignore = "живой smoke: настоящий winws рядом с живым DPI; только с DPI_GUI_LIVE_SMOKE=1 и разрешения владельца"]
    fn live_smoke_test_stand_parallel() {
        if std::env::var("DPI_GUI_LIVE_SMOKE").ok().as_deref() != Some("1") {
            panic!(
                "живой smoke требует DPI_GUI_LIVE_SMOKE=1 (явное разрешение владельца) — \
                 без него winws не запускается"
            );
        }
        let profile = std::env::var("DPI_GUI_LIVE_SMOKE_PROFILE")
            .unwrap_or_else(|_| "2.0.0 - General".to_string());

        let live_before = winws_pids_system();
        assert!(
            !live_before.is_empty(),
            "рядом нет живого winws — smoke параллельности бессмыслен (сначала включите DPI-канал)"
        );
        eprintln!("[smoke] живые winws до стенда: {:?}", live_before);

        let pid = start_test_stand_headless(&profile, false, true).expect("старт тест-стенда");
        let _guard = StandSmokeGuard;
        let stand_pid: u32 = pid.parse().expect("PID стенда числом");
        eprintln!("[smoke] тест-стенд профиля «{}» pid={}", profile, stand_pid);
        assert!(test_stand_running(), "стенд не поднялся");

        // Дать драйверу устояться и обоим хендлам — заработать.
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let mid = winws_pids_system();
        for p in &live_before {
            assert!(mid.contains(p), "живой winws {} умер рядом со стендом", p);
        }
        assert!(
            mid.contains(&stand_pid),
            "процесс стенда {} не виден системно (tasklist: {:?})",
            stand_pid,
            mid
        );
        eprintln!("[smoke] оба живы одновременно: {:?}", mid);

        // UDP STUN через тест-пул: стенд реально обрабатывает UDP-пакеты.
        let stun = crate::voice_probe::probe_stun_once(crate::voice_probe::ProbePath::TestStand);
        eprintln!("[smoke] STUN через стенд: {:?}", stun);
        assert!(stun.is_ok(), "STUN через тест-стенд не прошёл: {:?}", stun);

        // TLS ClientHello до gateway.discord.gg через тест-пул.
        let tcp = crate::voice_probe::probe_tcp_gateway(crate::voice_probe::ProbePath::TestStand);
        eprintln!("[smoke] TLS gateway.discord.gg через стенд: {:?}", tcp);
        assert!(tcp.is_ok(), "TCP/TLS через тест-стенд не прошёл: {:?}", tcp);

        stop_test_stand().expect("остановка тест-стенда");
        std::thread::sleep(std::time::Duration::from_millis(400));
        let after = winws_pids_system();
        eprintln!("[smoke] живые winws после остановки стенда: {:?}", after);
        for p in &live_before {
            assert!(after.contains(p), "живой winws {} умер после остановки стенда", p);
        }
        assert!(!after.contains(&stand_pid), "стенд {} не остановился", stand_pid);
    }
}
