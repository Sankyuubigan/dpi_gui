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
