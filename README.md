# ProxyHydra

Windows-GUI для обхода DPI-блокировок и управления прокси-каналами. Приложение
объединяет три подсистемы: обход DPI через `winws` + WinDivert, несколько
прокси-каналов (mihomo, WARP MASQUE, Psiphon) и диагностику блокировок
(DNS/DoH, SNI, гео-блок).

> Отображаемое имя — **ProxyHydra**. Технические идентификаторы исторически
> остались прежними (решение владельца 20.12.26, чтобы не ломать автообновление
> и данные пользователя): exe `dpi_gui.exe`, установщик `DPI_GUI_*.exe`,
> папка `%LOCALAPPDATA%\DPI_GUI\`, репозиторий `Sankyuubigan/dpi_gui`.

> Приложение работает от имени администратора: драйвер WinDivert требует
> elevated-прав. Манифест в `src-tauri/build.rs` запрашивает их при запуске.

## Возможности

### Обход DPI

- `winws.exe` + `WinDivert64.sys` / `WinDivert.dll`: обход по SNI/QUIC с
  профилями winws, пользовательскими списками `list-general.txt` /
  `list-exclude.txt` и подставными payload'ами (`tls_*.bin`, `quic_*.bin`,
  `stun*.bin`).
- Честный статус обхода: «активен» только при живом процессе `winws.exe`.
  Загруженная служба WinDivert сама по себе обходом не считается.
- Корректная остановка: `stop_winws()` выгружает службу WinDivert, а не только
  убивает процесс; установщик делает то же в хуках `PREINSTALL`/`PREUNINSTALL`.

### Прокси-каналы

Семь фиксированных типов каналов (создать/удалить нельзя — только включить):

| Канал | Что это |
|-------|---------|
| `paid` | Платный mihomo-профиль пользователя (YAML или подписка по ссылке HAPP/URI; стабильный канал по умолчанию) |
| `dpi` | DPI-обход с явным SOCKS5-listener `127.0.0.1:7903` |
| `wg` | WG-outbound через WARP MASQUE и пул нод (fallback-группа `TR`) |
| `warp` | WARP (Cloudflare) |
| `awg` | WARP AWG |
| `pawg` | AWG Proton WARP |
| `psiphon` | Psiphon (`aether.exe` + `psiphon-tunnel-core.exe` / `lyrebird.exe`) |

- Каналы могут работать одновременно: у каждого mihomo-канала свой
  runtime-процесс, mixed-порт и REST API (`порт + 1200`), proxy-only, TUN off.
- PAC для браузеров: `http://127.0.0.1:7896/proxy.pac` направляет запросы в
  явно выбранный живой канал; остановленный канал → `DIRECT`.
- Перехват программ: правила `exe`/папка → конкретный канал или `direct`
  (`app_routes.json`), отдельный список у каждого канала.
- Запасной канал: гард самолечения WG (204×3/60 с, healthcheck провайдера,
  переключение на живую ноду).

### Диагностика

- Анализ домена: DNS, SNI, TCP/TLS/QUIC-пробы, вердикт по трём слоям отказа
  (DNS-отравление / DPI по SNI / отказ самого сайта).
- Подбор DNS/DoH: сквозная HTTPS-проба через каждый резолвер, а не эвристика
  по владельцу IP.
- Массовый анализ списка доменов и отчёт по каждому.
- Монитор ошибок сети: пассивный сниффер с фильтром фейковых payload'ов winws
  и атрибуцией событий процессу-владельцу сокета.
- Работа с `hosts`: добавление/удаление записей, проверка сайта через IP.
- Вкладка логов: единый `log::Log` плагина `plugin-log-collector`.

### Обновления

- Подписанный автообновлятор Tauri: `latest.json` + minisign-подпись.
- История релизов GitHub и откат на предыдущую версию — плагин
  `plugin-about-updates`.

## Требования

- Windows x64 (практически Windows 10/11).
- Права администратора.
- WebView2 Runtime (в Windows 10/11 обычно уже установлен).
- Для платного канала — mihomo-профиль или ссылка на подписку (HAPP/URI-список/YAML); для WG/WARP/AWG — соответствующие
  креды/аккаунт; для Psiphon — sidecar-файлы из бандла.

Для сборки из исходников дополнительно:

- Visual Studio Build Tools с workload «Desktop development with C++» (MSVC x64).
- Rust stable (`x86_64-pc-windows-msvc`).
- Node.js + npm.
- `rust-build-toolkit` из соседнего репозитория `cross-app-plugins`
  (по умолчанию `..\cross-app-plugins\rust-build-toolkit\cli.cjs`).

## Установка и запуск

1. Скачайте установщик из GitHub Releases:
   [`v26.12.1 / DPI_GUI_26.12.1_x64-setup.exe`](https://github.com/Sankyuubigan/dpi_gui/releases/download/v26.12.1/DPI_GUI_26.12.1_x64-setup.exe).
2. Запустите установщик и подтвердите UAC. Установка идёт в режиме
   `perMachine` (Program Files), а не в профиль пользователя — это требование
   автообновления: elevated-установщик не должен ставить новую версию в папку
   администратора.
3. Запустите ProxyHydra, выберите канал и включите обход. При первом запуске
   создаются `config.json`, `profiles.json` и рабочие списки в
   `%LOCALAPPDATA%\DPI_GUI\`.
4. Обновления проверяются через `latest.json`; подпись проверяется
   pubkey'ом из `tauri.conf.json`. Откат доступен во вкладке «О программе».

## Сборка

Сборка и тесты — только через `.bat`-обёртки проекта:

```batch
REM Dev-режим: чистка node_modules + npm install + tauri dev
dev.bat

REM Сборка через rust-build-toolkit
build.bat

REM Только установщик
generate_installer.bat

REM Полный релиз: сборка, подпись, GitHub Release, bump версии, latest.json
release.bat

REM Тесты через toolkit
test.bat
```

- `build.bat`, `generate_installer.bat`, `release.bat` и `test.bat` ищут
  `rust-build-toolkit\cli.cjs` в `..\cross-app-plugins\`; путь можно переопределить
  переменной `BUILD_TOOLKIT`.
- Эти же скрипты сами инициализируют MSVC через `vswhere` и сбрасывают
  унаследованные `sccache`/`RUSTC_WRAPPER`-обёртки.
- `release.bat` перед сборкой гасит `dpi_gui.exe`, `mihomo.exe`, `aether.exe`,
  `psiphon-tunnel-core.exe`, `lyrebird.exe`, чтобы они не лочили файлы сборки.
  `winws.exe` намеренно не убивается — обход может быть в работе.

## Структура проекта

```
src/                    React + TypeScript + TailwindCSS + Vite
  App.tsx               вкладки: Каналы / Починка сайтов / Настройки / Логи
  components/           ChannelTab, SiteFixTab, SettingsTab, LogsPanel, ...
src-tauri/              Rust + Tauri 2
  src/
    process.rs          запуск/остановка winws, runtime-копии, WinDivert
    proxy_core.rs       жизненный цикл mihomo-каналов
    channels.rs         реестр 7 фиксированных каналов
    diagnostics*.rs     диагностика и отчёты
    dns_pick.rs         подбор DNS/DoH
    site_probe.rs       сквозные HTTPS-пробы
    domain_monitor.rs   пассивный монитор ошибок сети
    pac_server.rs       PAC-сервер для браузеров
    app_routing.rs      правила перехвата программ
    warp.rs / awg.rs / psiphon.rs   прокси-каналы
    win_job.rs          Job Object для дерева процессов
  bin/                  winws, WinDivert, mihomo, aether, warpscout, payload'ы
  defaults/             шаблоны профилей и списков
  installer.nsh         хуки установщика (остановка WinDivert)
docs/blocks.md          технические заметки и «узлы встречи» подсистем
AGENTS.md               инженерная спецификация проекта
```

## Данные и runtime

- Пользовательские данные: `%LOCALAPPDATA%\DPI_GUI\`
  (`config.json`, `profiles.json`, `lists/`, `proxy/`).
- Runtime-копии исполняемых файлов: `%LOCALAPPDATA%\DPI_GUI\runtime\`.
  Бандл в `Program Files\DPI_GUI\bin\` — только источник копий; живые процессы
  запускаются из runtime, чтобы не лочить файлы установки.
- `list-google.txt` и `default-exclude.txt` генерируются в AppData при каждом
  запуске.
- Личные данные (платные профили, WG-ключи) попадают в AppData только
  импортом на машине пользователя и не входят в ресурсы/логи/статусы.

## Документация

- [`AGENTS.md`](AGENTS.md) — архитектура, разрешения, инварианты установки,
  блокировки файлов, диагностика, каналы.
- [`docs/blocks.md`](docs/blocks.md) — технические заметки: DNS/DoH, три слоя
  отказа, референсы по перехвату процессов и DPI-каналу.

## Ограничения

- Это **не VPN и не TUN всего ПК**. PAC действует только на браузеры, остальные
  программы выбираются правилами перехвата.
- Нет гарантии UDP/гео-блока. Часть сайтов ограничивает доступ по региону —
  DNS, hosts и DPI-обход бессильны, нужен VPN/прокси со сменой исходного IP.
- В селектор каналов включаются только каналы, выдержавшие суточную проверку
  стабильности. WARP MASQUE — резерв с непредсказуемой доступностью, а не
  основной канал.
- Стабильный круглосуточный канал сейчас платный (`paid`).
- Нужны права администратора. WinDivert блокирует свой `.sys` при работе:
  не убивайте `winws.exe` вручную, останавливайте обход из приложения.
- Установка только `perMachine`. Переход на `currentUser` сломает
  автообновление: elevated-установщик поставит бинарник в чужой профиль.
