#!/usr/bin/env node
// Android-фронтенд статический (mobile/index.html): шага сборки нет.
// `tauri.android.conf.json` указывает build.beforeBuildCommand на этот скрипт —
// так Android-сборка не запускает desktop-конвейер (tsc/vite/dist).
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const entry = path.join(root, "mobile", "index.html");
if (!fs.existsSync(entry)) {
  console.error(`[android-frontend] ОШИБКА: не найден ${entry}`);
  process.exit(1);
}
console.log(`[android-frontend] static frontend: ${entry}`);
