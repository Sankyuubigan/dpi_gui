// Регресс 11.12.26: ch=null при живом канале не должен ронять React (render).
// Запуск: npm run test:channel-note
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const ts = require("typescript");

const sourceFile = path.join(__dirname, "../src/components/channels/channelNote.ts");
const source = fs.readFileSync(sourceFile, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 },
  reportDiagnostics: true,
});
assert.equal(compiled.diagnostics?.length || 0, 0, "channelNote.ts должен компилироваться");
const loaded = { exports: {} };
new Function("module", "exports", compiled.outputText)(loaded, loaded.exports);
const { channelLiveNote, channelRuntimePort, localSocksAddress } = loaded.exports;

test("недоступный статус ch=null безопасен для всех каналов", () => {
  for (const id of ["paid", "dpi", "wg", "warp", "awg", "pawg", "psiphon", "unknown"]) {
    assert.doesNotThrow(() => channelLiveNote(id, null), id);
    assert.equal(channelLiveNote(id, null), null, id);
  }
});

test("пустые и частичные ответы channel_status не роняют UI", () => {
  for (const id of ["paid", "dpi", "wg", "warp", "awg", "pawg", "psiphon"]) {
    for (const status of [{}, { reserve: {} }, { warp: {} }, { warp: { ok: true } }]) {
      assert.doesNotThrow(() => channelLiveNote(id, status), `${id}: ${JSON.stringify(status)}`);
      const note = channelLiveNote(id, status);
      assert.ok(note === null || typeof note === "string", id);
    }
  }
});

test("живой AWG выводит состояние туннеля", () => {
  assert.equal(
    channelLiveNote("awg", { warp: { ok: true, warp: "on", loc: "RU" } }),
    "туннель жив (AWG поверх WARP, выход RU)",
  );
});

// Регресс 12.12.26: «Управление» удалена, список ошибок со всеми действиями
// должен жить на общей вкладке «Починка сайтов», а не в старом ControlTab.
const readSource = (relative) => fs.readFileSync(path.join(__dirname, "..", relative), "utf8");
const appSource = readSource("src/App.tsx");
const siteFixSource = readSource("src/components/SiteFixTab.tsx");
const errorsSource = readSource("src/components/NetworkErrors.tsx");

test("первой вкладкой являются «Каналы», а старого «Управления» нет", () => {
  assert.match(appSource, /\[activeTab, setActiveTab\] = useState\("channel"\)/);
  assert.match(appSource, />\s*Каналы\s*<\/button>/);
  assert.ok(!appSource.includes('activeTab === "control"'));
  assert.ok(!appSource.includes("./components/ControlTab"), "старый ControlTab не должен подключаться");
  assert.ok(!fs.existsSync(path.join(__dirname, "../src/components/ControlTab.tsx")), "ControlTab не должен оставаться мёртвым файлом");
  for (const command of ["start_bypass", "stop_bypass", "check_status"]) {
    assert.ok(!appSource.includes(command), `UI без «Управления» не должен вызывать ${command}`);
  }
});

test("«Починка сайтов» содержит все операции над ошибками сети", () => {
  assert.ok(siteFixSource.includes('NetworkErrors from "./NetworkErrors"'));
  assert.ok(siteFixSource.includes("<NetworkErrors"));
  for (const prop of ["suspicions={suspicions}", "setSuspicions={setSuspicions}", "analysisMap={analysisMap}", "logMsg={logMsg}", "onFixDomain={setUrl}", "hostsRevision={hostsRevision}"]) {
    assert.ok(siteFixSource.includes(prop), `SiteFixTab должен передать ${prop}`);
  }
  for (const command of ["run_mass_analysis", "apply_solution", "apply_solutions_batch", "hosts_entries_for_domains"]) {
    assert.ok(errorsSource.includes(`"${command}"`), `потеряна команда ${command}`);
  }
  for (const action of ["Массовый анализ", "Починить все", "Копировать все", "Очистить", "openContextMenu", "e.stopPropagation()"]) {
    assert.ok(errorsSource.includes(action), `потеряно действие ${action}`);
  }
  for (const legacy of ["start_bypass", "stop_bypass", "Настройки запуска"]) {
    assert.ok(!errorsSource.includes(legacy), `в компоненте ошибок осталась старая панель: ${legacy}`);
  }
  for (const listener of ['"domain_discovery"', '"analysis_progress"']) {
    assert.ok(appSource.includes(listener), `App должен сохранять listener ${listener}`);
  }
  assert.ok(!appSource.includes("sendToSiteFix"), "выбор домена не должен переключать уже открытую вкладку");
});

// Адрес живого listener: primary и сохранённый порт не являются SSOT карточки.
const instanceStatus = {
  proxy_port: 7897,
  instances: [
    { id: "paid", port: 7897, running: true },
    { id: "warp", port: 39123, running: true },
  ],
};
for (const [id, value] of Object.entries({ channelRuntimePort, localSocksAddress })) {
  assert.equal(typeof value, "function", `экспорт ${id} должен существовать`);
}

test("при двух живых каналах адрес берётся у своего instance, не primary", () => {
  assert.equal(channelRuntimePort(instanceStatus, "paid"), 7897);
  assert.equal(channelRuntimePort(instanceStatus, "warp"), 39123);
});

test("остановленный, отсутствующий или невалидный instance не даёт адрес", () => {
  for (const status of [
    null, {}, { instances: null }, { instances: {} }, { proxy_port: 7897 },
    { instances: [{ id: "warp", port: 39123, running: false }] },
    { instances: [{ id: "paid", port: 39123, running: true }] },
    { instances: [{ id: "warp", port: 39123 }] },
    { instances: [{ id: "warp", running: true }] },
  ]) {
    assert.equal(channelRuntimePort(status, "warp"), null, JSON.stringify(status));
  }
  for (const port of [0, -1, 65536, 1.5, "39123", null, true]) {
    assert.equal(channelRuntimePort({ instances: [{ id: "warp", port, running: true }] }, "warp"), null);
    assert.equal(localSocksAddress(port), null);
  }
});

test("formatter не подменяет фактический runtime-порт", () => {
  assert.equal(localSocksAddress(39123), "socks5://127.0.0.1:39123");
  assert.equal(localSocksAddress(null), null);
});

// Рендер самой карточки, не текстовое совпадение в JSX: backend/GUI не запускаются.
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const cardSource = readSource("src/components/channels/ChannelCard.tsx");
assert.ok(readSource("src/components/ChannelTab.tsx").includes("channelRuntimePort(ch, c.id)"));
const cardCompiled = ts.transpileModule(cardSource, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2020,
    jsx: ts.JsxEmit.ReactJSX,
    esModuleInterop: true,
  },
  reportDiagnostics: true,
});
assert.equal(cardCompiled.diagnostics?.length || 0, 0, "ChannelCard.tsx должен транспилироваться");
const cardModule = { exports: {} };
const cardRequire = (id) => {
  if (id === "./Panels") return { __esModule: true, default: () => null, InterceptBlock: () => null };
  if (id === "./TestIcons") return { TestStatusIcons: () => null };
  if (id === "./StabilityCapsule") return { __esModule: true, default: () => null, stabilityTitle: () => "" };
  if (id === "./channelNote") return loaded.exports;
  return require(id);
};
new Function("require", "module", "exports", cardCompiled.outputText)(cardRequire, cardModule, cardModule.exports);
const ChannelCard = cardModule.exports.default;
const baseCard = {
  id: "warp", title: "Тестовый канал", kind: "warp",
  has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: false,
  needs: "", port: 7898, api_port: 9098, enabled: true, running: true,
};
function renderCard(overrides = {}) {
  const props = {
    card: baseCard, isLive: true, isDead: false, channelBusy: false,
    missing: "", testResult: null, testRunning: false, liveNote: null,
    portDraft: {}, livePort: channelRuntimePort(instanceStatus, "warp"),
    dpiProbe: null, dpiProbeBusy: false, dpiProbeTarget: { host: "example.com", port: "80" },
    onEnable() {}, onRetest() {}, onPortDraft() {}, onSavePort() {},
    onProbeDpi() {}, onDpiProbeTarget() {},
    ...overrides,
  };
  return ReactDOMServer.renderToStaticMarkup(React.createElement(ChannelCard, { p: props }));
}

test("карточка рисует адрес живого канала, а DPI и отсутствие runtime порта обработаны", () => {
  const live = renderCard();
  assert.ok(live.includes("Адрес для подключения:"), live);
  assert.ok(live.includes("127.0.0.1:39123"), live);
  assert.ok(live.includes("Копировать"), live);
  const unknown = renderCard({ livePort: channelRuntimePort({ instances: [] }, "warp") });
  assert.ok(!unknown.includes("Адрес для подключения:"), unknown);
  const dpi = renderCard({
    card: {
      ...baseCard, id: "dpi", kind: "dpi", has_mihomo_api: false,
      supports_pac: false, api_port: 0, port: 7903,
      dpi: {
        phase: "ready", configured_port: 7903, bound_port: 39125,
        socks_address: "socks5://127.0.0.1:39125", resolver: "direct", last_error: null,
      },
    },
    livePort: 39125,
  });
  assert.ok(dpi.includes("socks5://127.0.0.1:39125"), dpi);
  assert.ok(dpi.includes("TCP probe"), dpi);
});

test("dpi отличает ошибку выключения от ошибки запуска", () => {
  const dpiBase = {
    ...baseCard, id: "dpi", kind: "dpi", has_mihomo_api: false,
    supports_pac: false, api_port: 0, port: 7903,
    enabled: true, running: false,
  };
  const stoppedWithError = renderCard({
    card: {
      ...dpiBase,
      dpi: {
        phase: "error", configured_port: 7903, bound_port: null,
        socks_address: null, resolver: "", last_error: "ещё активно TCP/UDP lease 1/0",
        stop_error: "ещё активно TCP/UDP lease 1/0",
      },
    },
    isLive: false, isDead: true,
  });
  assert.ok(stoppedWithError.includes("Ошибка выключения DPI"), stoppedWithError);
  assert.ok(stoppedWithError.includes("Повторить выключение"), stoppedWithError);
  assert.ok(stoppedWithError.includes("обход не запущен, часть ресурсов ещё занята"), stoppedWithError);
  assert.ok(!stoppedWithError.includes("ОШИБКА ЗАПУСКА"), stoppedWithError);
  assert.ok(!stoppedWithError.includes("ОШИБКА ВЫКЛЮЧЕНИЯ"), "правый дубль статуса убран", stoppedWithError);
  // Одна кнопка (14.12.26): отдельной второй кнопки «Отключить» нет ни в
  // stop_failed, ни в обычном off-состоянии; главная кнопка — единственный тоггл.
  assert.ok(!stoppedWithError.includes("Отключить"), stoppedWithError);
  const offCard = renderCard({
    card: { ...dpiBase, enabled: false, dpi: { ...dpiBase.dpi, phase: "disabled", last_error: null, stop_error: null } },
    isLive: false, isDead: false,
  });
  assert.ok(offCard.includes("Включить"), offCard);
  assert.ok(!offCard.includes("Отключить"), offCard);
  const liveDpi = renderCard({
    card: { ...dpiBase, running: true, dpi: { phase: "running", configured_port: 7903, bound_port: 7903, socks_address: "socks5://127.0.0.1:7903", resolver: "direct", last_error: null, stop_error: null } },
    isLive: true, isDead: false,
  });
  assert.ok(liveDpi.includes("Выключить"), liveDpi);
  assert.ok(!liveDpi.includes("Отключить"), liveDpi);
  assert.ok(!cardSource.includes(">Отключить<") && !cardSource.includes(">\n              Отключить"), "в разметке карточки не должно быть второй кнопки");

  const startError = renderCard({
    card: {
      ...dpiBase,
      dpi: {
        phase: "error", configured_port: 7903, bound_port: null,
        socks_address: null, resolver: "", last_error: "bind failed", stop_error: null,
      },
    },
    isLive: false, isDead: true,
  });
  assert.ok(startError.includes("Ошибка DPI: bind failed"), startError);
  assert.ok(!startError.includes("ОШИБКА ЗАПУСКА"), startError);
  assert.ok(!startError.includes("ОШИБКА ВЫКЛЮЧЕНИЯ"), startError);
  const channelTab = readSource("src/components/ChannelTab.tsx");
  assert.ok(channelTab.includes("Канал: выключение не удалось"));
  assert.ok(!channelTab.includes("Канал: переключение не удалось"));
});

// Доменные RoutingModes удалены, но браузерный PAC — самостоятельная функция.
test("группового роутера нет, а PAC и перехват программ сохранены", () => {
  const settings = readSource("src/components/SettingsTab.tsx");
  const channels = readSource("src/components/ChannelTab.tsx");
  const capabilities = readSource("src-tauri/capabilities/default.json");
  const buildManifest = readSource("src-tauri/build.rs");
  assert.ok(!settings.includes("RoutingCard"));
  assert.ok(!settings.includes("Geo List"));
  assert.ok(!fs.existsSync(path.join(__dirname, "../src/components/RoutingCard.tsx")));
  for (const command of ["routing_status", "routing_set_mode"]) {
    assert.ok(!settings.includes(`"${command}"`), `старая команда не должна вызываться: ${command}`);
    assert.ok(!buildManifest.includes(`"${command}"`), `AppManifest не должен пересоздавать ACL ${command}`);
    assert.ok(!capabilities.includes(command), `capabilities не должны содержать ${command}`);
    assert.ok(
      !fs.existsSync(path.join(__dirname, `../src-tauri/permissions/autogenerated/${command}.toml`)),
      `autogenerated permission ${command} должен быть удалён`,
    );
  }
  for (const preserved of ['"channel_set_pac"', '"pac_set"', "pac_channel", "supports_pac"]) {
    assert.ok(channels.includes(preserved), `в «Каналах» должен остаться PAC: ${preserved}`);
  }
  for (const preserved of ['"allow-pac-set"', '"allow-channel-set-pac"', '"allow-app-routing-status"']) {
    assert.ok(capabilities.includes(preserved), `сохранить permission ${preserved}`);
  }
  assert.ok(!capabilities.includes("allow-routing-set-mode"));
  assert.ok(!fs.existsSync(path.join(__dirname, "../src-tauri/src/routing.rs")));
  assert.ok(!fs.existsSync(path.join(__dirname, "../src-tauri/defaults/geo-list.txt")));
});

test("legacy платный профиль без type не выпадает из селектора", () => {
  const panels = readSource("src/components/channels/Panels.tsx");
  assert.ok(panels.includes('e.type === "yaml"'), "явный yaml остаётся");
  assert.ok(panels.includes('!e.file.startsWith("__")'), "встроенные __id__ не считаются платными");
  assert.ok(panels.includes("ya?ml$/i.test(e.file)") && panels.includes("!e.file.startsWith"), "legacy .yaml/.yml без type распознаётся по имени файла");
  const proxy = readSource("src-tauri/src/proxy_core.rs");
  assert.ok(proxy.includes('p["type"] = json!("yaml")'), "бэкенд дописывает type legacy-записям");
});

test("Каналы имеют тонкий статус, нижний PAC и красный выключенный индикатор", () => {
  const source_ = readSource("src/components/ChannelTab.tsx");
  assert.match(source_, /bg-white px-4 py-2\.5 rounded-xl border border-gray-100/);
  assert.ok(!source_.includes("bg-white p-6 rounded-xl shadow-sm border border-gray-100\">\n        <div"), "крупная старая плашка не должна возвращаться");
  assert.ok(source_.includes(': "bg-red-500"'), "off-dot красный");
  assert.ok(!source_.includes(': "bg-gray-300"'), "off-dot больше не серый");
  assert.ok(source_.includes('const dot = p.isLive ? "bg-green-500" : p.isDead ? "bg-amber-500"'), "dead/live индикаторы не меняются");
  const detailAt = source_.indexOf("{selectedCard && <ChannelCard");
  const detailClose = source_.indexOf("      )}", detailAt);
  const pacBlockAt = source_.indexOf("Браузеры (PAC):", detailClose);
  const selectAt = source_.indexOf("onChange={(e) => selectPac(e.target.value)}", detailClose);
  assert.ok(detailAt >= 0 && detailClose > detailAt);
  assert.ok(pacBlockAt > detailClose && selectAt > detailClose, "PAC должен быть ниже master-detail всегда, включая пустой список каналов");
  const nextSelect = source_.indexOf("onChange={(e) => selectPac(e.target.value)}", selectAt + 40);
  assert.equal(nextSelect, -1, "один обработчик/блок PAC, не дублирование в шапке");
  assert.ok(selectAt > pacBlockAt && source_.indexOf("Починить систему") > 0 && source_.indexOf("Тест каналов") > 0);
});
