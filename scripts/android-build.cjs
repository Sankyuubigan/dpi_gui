#!/usr/bin/env node
// Канонический вход Android-сборки ProxyHydra / Hydra (Фаза 3 плана
// «Комбо-канал и плагин», 24-25.12.2026).
//
// Что делает скрипт (fail-closed, без «тихих» APK):
//   1. До сборки проверяет сгенерированный Android-проект
//      (src-tauri/gen/android): minSdk = 29, нейтральные applicationId /
//      namespace = org.localnote.helper, label LocalNote (strings.xml).
//   2. Для release-сборки требует креды подписи: env HYDRA_* либо
//      signing.properties (общий release keystore King Orch/Hydra вне git).
//      Пароли НИКОГДА не печатаются и не хранятся в репо. Debug-сборка
//      release-креды не требует.
//   3. Запускает `npx tauri android build` с проброшенными аргументами.
//   4. После сборки проверяет tauri.properties (versionName = версия
//      tauri.conf.json, versionCode = замороженный из tauri.android.conf.json).
//   5. Читает собранный APK: обязательный ABI-слайс (arm64-v8a по умолчанию),
//      обязательные нативные библиотеки Hydra + plugin-proxy-channels,
//      package/minSdk/version из бинарного манифеста (aapt2), подпись
//      (apksigner). Любое расхождение = exit 1.
//
// Запуск: node scripts/android-build.cjs --apk true --aab false --target aarch64
//         node scripts/android-build.cjs --debug --apk true --aab false --target aarch64
//         node scripts/android-build.cjs --verify-only [--debug] --target aarch64

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const root = path.resolve(__dirname, "..");
const tauriConfPath = path.join(root, "src-tauri", "tauri.conf.json");
const androidConfPath = path.join(root, "src-tauri", "tauri.android.conf.json");
const androidProjectDir = path.join(root, "src-tauri", "gen", "android");
const tauriPropertiesPath = path.join(androidProjectDir, "app", "tauri.properties");
const appGradlePath = path.join(androidProjectDir, "app", "build.gradle.kts");
const stringsXmlPath = path.join(
  androidProjectDir,
  "app",
  "src",
  "main",
  "res",
  "values",
  "strings.xml",
);

const EXPECTED_APP_ID = "org.localnote.helper";
const EXPECTED_MIN_SDK = 29;
const EXPECTED_LABEL = "Combo Channels";

// Пресеты иконки приложения (SSOT — src-tauri/app-icons/presets.json) и их
// Android-отражение: activity-alias `.AppIcon<Id>` в AndroidManifest.xml,
// mipmap-* (legacy + adaptive foreground) и adaptive-icon XML.
const appIconsDir = path.join(root, "src-tauri", "app-icons");
const presetsJsonPath = path.join(appIconsDir, "presets.json");
const manifestXmlPath = path.join(
  androidProjectDir,
  "app",
  "src",
  "main",
  "AndroidManifest.xml",
);
const androidResDir = path.join(androidProjectDir, "app", "src", "main", "res");
const ANDROID_MIPMAP_DENSITIES = ["mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"];
const PRESET_ID_RE = /^[a-z][a-z0-9_]{0,31}$/;
const ANDROID_ALIAS_RE = /^\.[A-Za-z][A-Za-z0-9_]*$/;

// Нативные библиотеки, без которых APK Hydra неработоспособен:
// libhydra_lib.so — мобильный entrypoint (src-tauri/src/lib.rs, crate hydra_lib);
// остальные четыре — jniLibs модуля plugin-proxy-channels/android.
const REQUIRED_NATIVE_LIBS = [
  "libhydra_lib.so",
  "libproxy_jni.so",
  "libmihomo.so",
  "libhev-socks5-tunnel.so",
  "libbyedpi.so",
];

const TARGET_TO_ABI = {
  aarch64: "arm64-v8a",
  x86_64: "x86_64",
  armv7: "armeabi-v7a",
  i686: "x86",
};

function fail(msg) {
  console.error(`[android-build] ОШИБКА: ${msg}`);
  process.exit(1);
}

function warn(msg) {
  console.warn(`[android-build] ВНИМАНИЕ: ${msg}`);
}

function info(msg) {
  console.log(`[android-build] ${msg}`);
}

function hostVersion() {
  if (!fs.existsSync(tauriConfPath)) fail(`не найден ${tauriConfPath}`);
  let conf;
  try {
    conf = JSON.parse(fs.readFileSync(tauriConfPath, "utf8"));
  } catch (e) {
    fail(`tauri.conf.json не парсится: ${e.message}`);
  }
  const v = conf && conf.version;
  if (typeof v !== "string" || !/^\d+\.\d+\.\d+/.test(v)) {
    fail(`в tauri.conf.json нет корректного поля version (получено: ${JSON.stringify(v)})`);
  }
  return v;
}

function androidConfig() {
  if (!fs.existsSync(androidConfPath)) return {};
  try {
    return JSON.parse(fs.readFileSync(androidConfPath, "utf8"));
  } catch (e) {
    fail(`tauri.android.conf.json не парсится: ${e.message}`);
  }
}

function expectedVersionCode() {
  const conf = androidConfig();
  const explicit =
    conf && conf.bundle && conf.bundle.android ? conf.bundle.android.versionCode : undefined;
  if (Number.isInteger(explicit) && explicit > 0) return explicit;
  const m = hostVersion().match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) fail(`не удалось вычислить versionCode из version=${hostVersion()}`);
  return Number(m[1]) * 1000000 + Number(m[2]) * 1000 + Number(m[3]);
}

/**
 * Fail-closed проверка сгенерированного Android-проекта: minSdk 29 и
 * нейтральные applicationId/label. Генпроект лежит в git (как у King Orch),
 * поэтому дрейф должен ловиться до сборки, а не на телефоне.
 */
function verifyGeneratedProject() {
  if (!fs.existsSync(androidProjectDir)) {
    fail(
      `не найден Android-проект ${androidProjectDir}; выполните "npm run android:init" ` +
        `(tauri android init)`,
    );
  }
  if (!fs.existsSync(appGradlePath)) fail(`не найден ${appGradlePath}`);
  const gradle = fs.readFileSync(appGradlePath, "utf8");

  const minSdkMatch = gradle.match(/\bminSdk\s*=\s*(\d+)/);
  if (!minSdkMatch) fail(`в ${appGradlePath} не задан minSdk (ожидался ${EXPECTED_MIN_SDK})`);
  if (Number(minSdkMatch[1]) !== EXPECTED_MIN_SDK) {
    fail(
      `minSdk=${minSdkMatch[1]}, ожидался ${EXPECTED_MIN_SDK} ` +
        `(требование плана: getConnectionOwnerUid/W^X для plugin-proxy-channels)`,
    );
  }

  const appIdMatch = gradle.match(/\bapplicationId\s*=\s*"([^"]+)"/);
  if (!appIdMatch) fail(`в ${appGradlePath} не задан applicationId`);
  if (appIdMatch[1] !== EXPECTED_APP_ID) {
    fail(`applicationId=${appIdMatch[1]}, ожидался ${EXPECTED_APP_ID}`);
  }
  const namespaceMatch = gradle.match(/\bnamespace\s*=\s*"([^"]+)"/);
  if (namespaceMatch && namespaceMatch[1] !== EXPECTED_APP_ID) {
    fail(`namespace=${namespaceMatch[1]}, ожидался ${EXPECTED_APP_ID}`);
  }

  if (!fs.existsSync(stringsXmlPath)) fail(`не найден ${stringsXmlPath}`);
  const strings = fs.readFileSync(stringsXmlPath, "utf8");
  const labelMatch = strings.match(/<string\s+name="app_name">([^<]+)<\/string>/);
  if (!labelMatch) fail(`в ${stringsXmlPath} нет app_name`);
  if (labelMatch[1] !== EXPECTED_LABEL) {
    fail(`app_name=${JSON.stringify(labelMatch[1])}, ожидался ${JSON.stringify(EXPECTED_LABEL)}`);
  }

  info(
    `gen/android OK: applicationId=${EXPECTED_APP_ID}, label=${EXPECTED_LABEL}, minSdk=${EXPECTED_MIN_SDK}`,
  );
  verifyAppIconAliases();
}

/**
 * Fail-closed сверка пресетов иконки: presets.json ↔ AndroidManifest.xml
 * (activity-alias .AppIcon<Id>, ровно один enabled и это default; у
 * .MainActivity НЕТ launcher-фильтра) ↔ mipmap-* / adaptive-icon XML ↔ .ico.
 * Дрейф ловится до сборки: сломанный alias = приложение без иконки в лаунчере.
 */
function verifyAppIconAliases() {
  if (!fs.existsSync(presetsJsonPath)) fail(`не найден ${presetsJsonPath}`);
  let presets;
  try {
    const parsed = JSON.parse(fs.readFileSync(presetsJsonPath, "utf8"));
    presets = parsed.presets;
  } catch (e) {
    fail(`presets.json не разобран: ${e.message}`);
  }
  if (!Array.isArray(presets) || presets.length === 0) {
    fail("presets.json: пустой список presets");
  }
  const ids = new Set();
  let defaultCount = 0;
  for (const p of presets) {
    if (!PRESET_ID_RE.test(p.id || "")) fail(`presets.json: невалидный id ${JSON.stringify(p.id)}`);
    if (ids.has(p.id)) fail(`presets.json: дубль id ${p.id}`);
    ids.add(p.id);
    if (!ANDROID_ALIAS_RE.test(p.android_alias || "")) {
      fail(`presets.json: невалидный android_alias у ${p.id}: ${JSON.stringify(p.android_alias)}`);
    }
    if (p.is_default) defaultCount++;
  }
  if (defaultCount !== 1) fail(`presets.json: ровно один is_default, сейчас ${defaultCount}`);

  if (!fs.existsSync(manifestXmlPath)) fail(`не найден ${manifestXmlPath}`);
  const manifest = fs.readFileSync(manifestXmlPath, "utf8");

  const mainActivity = manifest.match(
    /<activity\b[^>]*android:name="\.MainActivity"[\s\S]*?(?:\/>|<\/activity>)/,
  );
  if (!mainActivity) fail("манифест: не найден .MainActivity");
  if (mainActivity[0].includes("android.intent.category.LAUNCHER")) {
    fail(
      ".MainActivity имеет LAUNCHER-фильтр — приложение покажет ДВА ярлыка; " +
        "лаунчер-точки только у activity-alias .AppIcon<Id>",
    );
  }

  // Alias'ы парсим до закрывающего тега целиком: внутри <intent-filter> есть
  // самозакрывающиеся <action/>…, ленивый обрыв на первом "/>" ломал блок.
  const aliasBlocks = [...manifest.matchAll(/<activity-alias\b[\s\S]*?<\/activity-alias>/g)].map(
    (m) => m[0],
  );
  const aliasByName = new Map();
  for (const block of aliasBlocks) {
    const nameMatch = block.match(/android:name="([^"]+)"/);
    if (nameMatch) aliasByName.set(nameMatch[1], block);
  }
  const colorsPath = path.join(androidResDir, "values", "colors.xml");
  if (!fs.existsSync(colorsPath)) fail(`не найден ${colorsPath}`);
  const colorsXml = fs.readFileSync(colorsPath, "utf8");

  let enabledCount = 0;
  for (const p of presets) {
    const alias = p.android_alias;
    const block = aliasByName.get(alias);
    if (!block) fail(`манифест: нет activity-alias ${alias} для пресета ${p.id}`);
    if (!block.includes('android:targetActivity=".MainActivity"')) {
      fail(`alias ${alias}: targetActivity должен быть .MainActivity`);
    }
    if (!block.includes('android:exported="true"')) fail(`alias ${alias}: нужен exported="true"`);
    const iconRes = (block.match(/android:icon="@mipmap\/([^"]+)"/) || [])[1];
    const expectedIcon = `ic_launcher_${p.id}`;
    if (iconRes !== expectedIcon) {
      fail(`alias ${alias}: icon=@mipmap/${iconRes || "(нет)"}, ожидался @mipmap/${expectedIcon}`);
    }
    if (!block.includes('<category android:name="android.intent.category.LAUNCHER"')) {
      fail(`alias ${alias}: нет LAUNCHER intent-filter`);
    }
    const enabled = /android:enabled="true"/.test(block);
    if (enabled) enabledCount++;
    if (enabled !== Boolean(p.is_default)) {
      fail(
        `alias ${alias}: enabled=${enabled}, а is_default=${Boolean(p.is_default)} ` +
          `(включённым обязан быть ровно default-пресет)`,
      );
    }
    for (const density of ANDROID_MIPMAP_DENSITIES) {
      for (const suffix of ["", "_foreground"]) {
        const file = path.join(androidResDir, `mipmap-${density}`, `${expectedIcon}${suffix}.png`);
        if (!fs.existsSync(file)) fail(`нет mipmap: ${file}`);
      }
    }
    const adaptivePath = path.join(androidResDir, "mipmap-anydpi-v26", `${expectedIcon}.xml`);
    if (!fs.existsSync(adaptivePath)) fail(`нет adaptive-icon: ${adaptivePath}`);
    const adaptiveXml = fs.readFileSync(adaptivePath, "utf8");
    if (!adaptiveXml.includes(`@color/ic_launcher_${p.id}_background`)) {
      fail(`${adaptivePath}: не ссылается на @color/ic_launcher_${p.id}_background`);
    }
    if (!adaptiveXml.includes(`@mipmap/${expectedIcon}_foreground`)) {
      fail(`${adaptivePath}: не ссылается на @mipmap/${expectedIcon}_foreground`);
    }
    if (!colorsXml.includes(`name="ic_launcher_${p.id}_background"`)) {
      fail(`colors.xml: нет цвета ic_launcher_${p.id}_background`);
    }
    const icoPath = path.join(appIconsDir, `${p.id}.ico`);
    if (!fs.existsSync(icoPath)) fail(`нет .ico для Windows-ярлыков: ${icoPath}`);
  }
  if (enabledCount !== 1) {
    fail(`включённых alias'ов ${enabledCount}, ожидался ровно 1`);
  }
  for (const name of aliasByName.keys()) {
    if (name.startsWith(".AppIcon") && !presets.some((p) => p.android_alias === name)) {
      fail(`манифест: неизвестный alias ${name} (нет в presets.json)`);
    }
  }
  info(
    `app-icons OK: пресетов ${presets.length}, alias'ов ${aliasByName.size}, ` +
      `включён ${presets.find((p) => p.is_default).android_alias}`,
  );
}

function verifyTauriProperties({ required = true } = {}) {
  if (!fs.existsSync(tauriPropertiesPath)) {
    if (required) {
      fail(`не найден ${tauriPropertiesPath} — Tauri не сгенерировал versionName/versionCode`);
    }
    warn(`${tauriPropertiesPath} отсутствует — проверка версии по tauri.properties пропущена`);
    return null;
  }
  const text = fs.readFileSync(tauriPropertiesPath, "utf8");
  const read = (key) => {
    const m = text.match(new RegExp(`^${key}=(.+)$`, "m"));
    return m ? m[1].trim() : null;
  };
  const actualName = read("tauri.android.versionName");
  const actualCode = Number(read("tauri.android.versionCode"));
  const wantName = hostVersion();
  const wantCode = expectedVersionCode();
  if (actualName !== wantName) {
    fail(
      `tauri.properties: versionName=${JSON.stringify(actualName)}, ожидался ${wantName}. ` +
        `Версия Android-сборки обязана совпадать с tauri.conf.json.`,
    );
  }
  if (actualCode !== wantCode) {
    fail(
      `tauri.properties: versionCode=${actualCode}, ожидался ${wantCode}. ` +
        `versionCode заморожен в tauri.android.conf.json (bundle.android.versionCode).`,
    );
  }
  info(`tauri.properties: versionName=${actualName}, versionCode=${actualCode} (OK)`);
  return { versionName: actualName, versionCode: actualCode };
}

// ── Release-подпись APK ──
// Единый приватный release keystore для King Orch и Hydra лежит ВНЕ git.
// Ищем signing.properties: env HYDRA_SIGNING_PROPERTIES -> gen/android ->
// gen/android/app -> HYDRA_APK_KEYS_DIR -> общая папка apk_keys рядом с
// проектами (sibling docusaurus-starter). Пароли не печатаем.
function findSigningProperties() {
  const candidates = [
    process.env.HYDRA_SIGNING_PROPERTIES,
    path.join(androidProjectDir, "signing.properties"),
    path.join(androidProjectDir, "app", "signing.properties"),
    process.env.HYDRA_APK_KEYS_DIR
      ? path.join(process.env.HYDRA_APK_KEYS_DIR, "signing.properties")
      : null,
    path.resolve(
      root,
      "..",
      "docusaurus-starter",
      "docs",
      "Sega Mega Note",
      "Моя картотека",
      "software",
      "настройки",
      "apk_keys",
      "signing.properties",
    ),
  ].filter((p) => typeof p === "string" && p.length > 0);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function hasEnvSigningCreds() {
  return ["HYDRA_KEYSTORE", "HYDRA_KEYSTORE_PASSWORD", "HYDRA_KEY_ALIAS", "HYDRA_KEY_PASSWORD"].every(
    (k) => typeof process.env[k] === "string" && process.env[k].length > 0,
  );
}

function resolveSigningEnv({ debug }) {
  const envCreds = hasEnvSigningCreds();
  const propsPath = findSigningProperties();
  if (!envCreds && !propsPath) {
    if (debug) {
      info("debug-сборка: release-креды не требуются (используется debug-подпись AGP)");
      return {};
    }
    fail(
      "не найдены креды release-подписи: задайте HYDRA_SIGNING_PROPERTIES " +
        "(signing.properties с keystore/storepass/alias/keypass) или env " +
        "HYDRA_KEYSTORE/HYDRA_KEYSTORE_PASSWORD/HYDRA_KEY_ALIAS/HYDRA_KEY_PASSWORD",
    );
  }
  return propsPath ? { HYDRA_SIGNING_PROPERTIES: propsPath } : {};
}

function parseArgValue(args, name) {
  const i = args.indexOf(name);
  return i !== -1 && i + 1 < args.length ? args[i + 1] : null;
}

function androidEnvDir() {
  return process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT || "";
}

/** Находит бинарь из build-tools (самая свежая версия, где он есть). */
function findBuildTool(names) {
  const sdk = androidEnvDir();
  if (!sdk) return null;
  const btDir = path.join(sdk, "build-tools");
  if (!fs.existsSync(btDir)) return null;
  const versions = fs
    .readdirSync(btDir)
    .filter((d) => /^\d+\./.test(d))
    .sort((a, b) => {
      const pa = a.split(".").map(Number);
      const pb = b.split(".").map(Number);
      for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const diff = (pa[i] || 0) - (pb[i] || 0);
        if (diff !== 0) return diff;
      }
      return 0;
    })
    .reverse();
  for (const v of versions) {
    for (const n of names) {
      const p = path.join(btDir, v, n);
      if (fs.existsSync(p)) return p;
    }
  }
  return null;
}

// Имена файлов в APK. Читаем центральный каталог ZIP сами, без unzip.
function listZipEntryNames(zipPath) {
  const fd = fs.openSync(zipPath, "r");
  try {
    const size = fs.fstatSync(fd).size;
    const tailSize = Math.min(size, 22 + 0xffff);
    const tail = Buffer.alloc(tailSize);
    fs.readSync(fd, tail, 0, tailSize, size - tailSize);
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) {
        eocd = i;
        break;
      }
    }
    if (eocd < 0) throw new Error("EOCD не найден — файл не является zip");
    const count = tail.readUInt16LE(eocd + 10);
    const cdSize = tail.readUInt32LE(eocd + 12);
    const cdOffset = tail.readUInt32LE(eocd + 16);
    if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      throw new Error("zip64 не поддерживается");
    }
    const cd = Buffer.alloc(cdSize);
    fs.readSync(fd, cd, 0, cdSize, cdOffset);
    const names = [];
    let p = 0;
    for (let i = 0; i < count; i++) {
      if (p + 46 > cd.length || cd.readUInt32LE(p) !== 0x02014b50) {
        throw new Error(`битая запись центрального каталога #${i}`);
      }
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      names.push(cd.toString("utf8", p + 46, p + 46 + nameLen));
      p += 46 + nameLen + extraLen + commentLen;
    }
    return names;
  } finally {
    fs.closeSync(fd);
  }
}

function listFilesRecursive(dir, out = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) listFilesRecursive(p, out);
    else if (e.isFile()) out.push(p);
  }
  return out;
}

/**
 * Ищет APK сборки. Release: только ПОДПИСАННЫЙ `*-release.apk` (не
 * `-unsigned.apk`); debug: `*-debug.apk`. Предпочитает universal-флейвор и
 * самый свежий файл.
 */
function findApk({ debug }) {
  const apkRoot = path.join(androidProjectDir, "app", "build", "outputs", "apk");
  const all = listFilesRecursive(apkRoot).filter((p) => p.toLowerCase().endsWith(".apk"));
  const wanted = debug
    ? all.filter((p) => /-debug\.apk$/i.test(path.basename(p)))
    : all.filter(
        (p) => /-release\.apk$/i.test(path.basename(p)) && !/-unsigned\.apk$/i.test(p),
      );
  if (wanted.length === 0) {
    if (!debug) {
      const unsigned = all.find(
        (p) => /-release-unsigned\.apk$/i.test(path.basename(p)) || /-unsigned\.apk$/i.test(path.basename(p)),
      );
      if (unsigned) {
        fail(
          `release APK не подписан (найден только ${unsigned}). ` +
            `Проверьте креды HYDRA_SIGNING_PROPERTIES/HYDRA_* и signingConfig в build.gradle.kts.`,
        );
      }
      fail(`не найден подписанный release APK в ${apkRoot}`);
    }
    fail(`не найден debug APK в ${apkRoot}`);
  }
  const score = (p) => {
    let s = 0;
    if (p.includes(`${path.sep}universal${path.sep}`)) s += 10;
    if (path.basename(p).startsWith("app-universal-")) s += 5;
    return s;
  };
  wanted.sort((a, b) => {
    const d = score(b) - score(a);
    if (d !== 0) return d;
    return fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs;
  });
  return wanted[0];
}

function verifyApkManifest(apk, { expectedName, expectedCode }) {
  const aapt2 = findBuildTool(["aapt2.exe", "aapt2"]);
  if (!aapt2) {
    fail(
      "aapt2 не найден в Android SDK build-tools — невозможно fail-closed проверить " +
        "package/minSdk/version в APK (задайте ANDROID_HOME/ANDROID_SDK_ROOT)",
    );
  }
  const res = spawnSync(aapt2, ["dump", "badging", apk], {
    encoding: "utf8",
    shell: false,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) fail(`не удалось запустить aapt2: ${res.error.message}`);
  if (res.status !== 0) {
    fail(`aapt2 dump badging завершился с кодом ${res.status}: ${(res.stderr || "").trim()}`);
  }
  const out = res.stdout || "";
  const pkg = out.match(/^package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'/m);
  if (!pkg) fail(`aapt2: не удалось разобрать package-строку APK:\n${out.slice(0, 500)}`);
  const [, pkgName, versionCode, versionName] = pkg;
  if (pkgName !== EXPECTED_APP_ID) {
    fail(`APK package=${pkgName}, ожидался ${EXPECTED_APP_ID}`);
  }
  if (Number(versionCode) !== expectedCode) {
    fail(`APK versionCode=${versionCode}, ожидался ${expectedCode}`);
  }
  if (expectedName && versionName !== expectedName) {
    fail(`APK versionName=${versionName}, ожидался ${expectedName}`);
  }
  const sdkMatch = out.match(/^sdkVersion:'(\d+)'/m) || out.match(/minSdkVersion:'(\d+)'/m);
  if (!sdkMatch) fail("aapt2: в badging APK не найден minSdkVersion");
  if (Number(sdkMatch[1]) !== EXPECTED_MIN_SDK) {
    fail(`APK minSdkVersion=${sdkMatch[1]}, ожидался ${EXPECTED_MIN_SDK}`);
  }
  info(`APK manifest: package=${pkgName}, versionName=${versionName}, versionCode=${versionCode}, minSdk=${sdkMatch[1]} (OK)`);
}

function verifyApkSignature(apk, { debug }) {
  const apksigner = findBuildTool(["apksigner.bat", "apksigner"]);
  if (!apksigner) {
    if (debug) {
      warn("apksigner не найден — подпись debug APK не проверена");
      return;
    }
    fail(
      "apksigner не найден в Android SDK build-tools — невозможно fail-closed проверить " +
        "подпись release APK (задайте ANDROID_HOME/ANDROID_SDK_ROOT)",
    );
  }
  const env = { ...process.env };
  const javaCandidates = [];
  if (env.JAVA_HOME) javaCandidates.push(path.join(env.JAVA_HOME, "bin", "java.exe"));
  // JDK из стандартной раскладки Android-инструментов этой машины.
  for (const cand of ["D:/Programs/android/jdk17", "D:/Programs/android/jdk21"]) {
    javaCandidates.push(path.join(cand, "bin", "java.exe"));
  }
  const javaExe = javaCandidates.find((p) => fs.existsSync(p)) || "java";
  if (!env.JAVA_HOME && javaExe !== "java") {
    env.JAVA_HOME = path.resolve(path.dirname(javaExe), "..");
    env.PATH = `${path.join(env.JAVA_HOME, "bin")}${path.delimiter}${env.PATH || ""}`;
  }
  // .bat напрямую из spawnSync(shell:false) на Windows даёт EINVAL —
  // запускаем apksigner.jar через java (как это делает сам apksigner.bat).
  const apksignerJar = path.join(path.dirname(apksigner), "lib", "apksigner.jar");
  const useJar = /\.bat$/i.test(apksigner) && fs.existsSync(apksignerJar);
  const command = useJar ? javaExe : apksigner;
  const args = useJar
    ? ["-jar", apksignerJar, "verify", "--verbose", apk]
    : ["verify", "--verbose", apk];
  const res = spawnSync(command, args, {
    encoding: "utf8",
    env,
    shell: !useJar && /\.(bat|cmd)$/i.test(apksigner),
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) fail(`не удалось запустить apksigner: ${res.error.message}`);
  if (res.status !== 0) {
    fail(
      `apksigner verify провалился (код ${res.status}): ` +
        `${(res.stderr || res.stdout || "").trim().slice(0, 800)}`,
    );
  }
  const verified = /^Verifies$/m.test(res.stdout || "");
  if (!verified) fail(`apksigner: неожиданный вывод:\n${(res.stdout || "").slice(0, 500)}`);
  info(`APK подпись: apksigner verify OK${debug ? " (debug)" : " (release)"}`);
}

function verifyApk({ isDebug, abisToCheck, expectedName, expectedCode }) {
  const apk = findApk({ debug: isDebug });
  info(`APK: ${apk}`);
  let entries;
  try {
    entries = listZipEntryNames(apk);
  } catch (e) {
    fail(`не удалось прочитать APK ${apk}: ${e.message}`);
  }
  const soNames = entries.filter((n) => n.startsWith("lib/") && n.endsWith(".so"));
  const abisInApk = [...new Set(soNames.map((n) => n.split("/")[1]))];
  if (abisInApk.length === 0) fail(`в APK ${apk} нет нативных библиотек (.so)`);

  for (const abi of abisToCheck) {
    if (!abisInApk.includes(abi)) {
      fail(
        `в APK нет ABI-слайса ${abi} (есть: ${abisInApk.join(", ") || "нет .so"}). ` +
          `APK не запустится на устройстве этого ABI.`,
      );
    }
    const prefix = `lib/${abi}/`;
    const missing = REQUIRED_NATIVE_LIBS.filter((n) => !soNames.includes(prefix + n));
    if (missing.length > 0) {
      fail(`в APK (${abi}) нет обязательных нативных библиотек: ${missing.join(", ")}`);
    }
    info(`ABI ${abi}: обязательные .so на месте (${REQUIRED_NATIVE_LIBS.length} шт.)`);
  }

  verifyApkManifest(apk, { expectedName, expectedCode });
  verifyApkSignature(apk, { debug: isDebug });
  return apk;
}

function main() {
  const verifyOnly = process.argv.includes("--verify-only");
  const passthrough = process.argv.slice(2).filter((a) => a !== "--verify-only");
  const isDebug = passthrough.includes("--debug");

  const target = parseArgValue(passthrough, "--target");
  let abisToCheck;
  if (target) {
    const abi = TARGET_TO_ABI[target];
    if (!abi) {
      fail(`неизвестный --target ${target}; поддерживаются: ${Object.keys(TARGET_TO_ABI).join(", ")}`);
    }
    abisToCheck = [abi];
  } else {
    warn("--target не задан: проверяется обязательный телефонный слайс arm64-v8a");
    abisToCheck = ["arm64-v8a"];
  }

  info(`режим: ${isDebug ? "debug" : "release"}${verifyOnly ? " (verify-only)" : ""}`);
  info(`версия хоста: ${hostVersion()}, versionCode: ${expectedVersionCode()}`);

  verifyGeneratedProject();

  if (!verifyOnly) {
    const signingEnv = resolveSigningEnv({ debug: isDebug });
    info(`подпись APK: ${signingEnv.HYDRA_SIGNING_PROPERTIES ?? (hasEnvSigningCreds() ? "env HYDRA_*" : "debug")}`);
    const env = { ...process.env, ...signingEnv };
    // Desktop-плагины (shell/process/dialog/updater) живут в cfg(windows) и в
    // Android-сборку не попадают; их старые pin'ы в package.json дают ложный
    // version-mismatch у tauri CLI. Мобильный фронт (mobile/index.html) не
    // использует @tauri-apps/api — игнорируем проверку версий явно.
    const buildArgs = ["android", "build", ...passthrough];
    if (!buildArgs.includes("--ignore-version-mismatches")) {
      buildArgs.push("--ignore-version-mismatches");
    }
    const res = spawnSync("npx", ["tauri", ...buildArgs], {
      cwd: root,
      env,
      stdio: "inherit",
      shell: true,
    });
    if (res.error) fail(`не удалось запустить tauri android build: ${res.error.message}`);
    if (res.status !== 0) fail(`tauri android build завершился с кодом ${res.status}`);
  } else {
    info("режим --verify-only: сборка не запускается");
  }

  const props = verifyTauriProperties({ required: !verifyOnly });
  const expectedName = props ? props.versionName : hostVersion();
  const expectedCode = props ? props.versionCode : expectedVersionCode();

  const apk = verifyApk({ isDebug, abisToCheck, expectedName, expectedCode });
  info(
    `ГЕЙТ ПРОЙДЕН: ${apk} (ABI ${abisToCheck.join(", ")}, libs OK, minSdk ${EXPECTED_MIN_SDK}, ` +
      `package ${EXPECTED_APP_ID}, versionName ${expectedName}, versionCode ${expectedCode})`,
  );
}

if (require.main !== module) {
  module.exports = {
    hostVersion,
    androidConfig,
    expectedVersionCode,
    verifyGeneratedProject,
    verifyAppIconAliases,
    verifyTauriProperties,
    findSigningProperties,
    listZipEntryNames,
    findApk,
    findBuildTool,
    TARGET_TO_ABI,
    EXPECTED_APP_ID,
    EXPECTED_MIN_SDK,
    EXPECTED_LABEL,
    REQUIRED_NATIVE_LIBS,
  };
} else {
  main();
}
