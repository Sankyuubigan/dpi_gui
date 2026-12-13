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
const { channelLiveNote } = loaded.exports;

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
