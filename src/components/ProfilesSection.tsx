import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { confirm as tauriConfirm } from "@tauri-apps/plugin-dialog";
import { Activity, Stethoscope, Globe, FolderOpen, Square, Volume2, Loader2 } from "lucide-react";
import { useTestingLog } from "./useTestingLog";
import { OP_DIAGNOSTICS, OP_PROFILE_TEST, runOp } from "../ops";

/// Секция «Профили обхода» (16.11.26: отдельная вкладка «Профили обхода»
/// убрана; 21.12.26: плашка перенесена в футер карточки DPI-канала): открытие
/// profiles.json, тест всех профилей по домену и диагностика с авто-профилем.
export default function ProfilesSection({ profiles, setProfiles, config, url, setUrl, isTesting, setIsTesting, activeOp, setActiveOp, embedded = false, dpiActive = false, activeInterceptChannels = [] }: {
  profiles: any[];
  setProfiles: Dispatch<SetStateAction<any[]>>;
  config: any;
  url: string;
  setUrl: Dispatch<SetStateAction<string>>;
  isTesting: boolean;
  setIsTesting: Dispatch<SetStateAction<boolean>>;
  /// Имя идущей долгой операции (src/ops.ts); кнопка «Стоп» рендерится,
  /// когда оно совпадает с операцией этой вкладки.
  activeOp: string | null;
  setActiveOp: Dispatch<SetStateAction<string | null>>;
  /// Внутри карточки канала: без внешней белой рамки/тени (не «карточка в карточке»).
  embedded?: boolean;
  /// DPI-канал сейчас включён (chState): тест профилей/диагностика требуют
  /// выключить его — иначе бэкенд откажет кодом DPI_CHANNEL_ACTIVE.
  dpiActive?: boolean;
  /// Каналы с живым перехватом программ (app_capture): тест выгружает
  /// WinDivert и остановит релей — спрашиваем подтверждение заранее.
  activeInterceptChannels?: string[];
}) {
  const gameFilter = Boolean(config?.game_filter);
  const [diag, setDiag] = useState<any>(null);
  // Этап 3 (02-ответ): проверка ТРАНСПОРТА голоса Discord (STUN/IP Discovery/
  // TCP gateway) — блок раскрыт всегда, без галочки (22.12.26: галочка
  // сбивала с толку); результат с честной пометкой, что SRTP/Opus не проверяются.
  const [voiceSel, setVoiceSel] = useState<string>(
    String(config?.selected_profile ?? config?.dpiProfile ?? profiles[0]?.name ?? ""),
  );
  const [voiceBusy, setVoiceBusy] = useState(false);
  // Какая именно проба идёт (для спиннера на нужной кнопке) и прогресс замера
  // N/30 из события voice-soak-progress (замер идёт ~5 минут — без прогресса
  // он выглядел зависанием).
  const [voiceMode, setVoiceMode] = useState<"quick" | "soak" | "all" | null>(null);
  const [voiceProgress, setVoiceProgress] = useState<{ sent: number; received: number; total: number } | null>(null);
  const [voiceResult, setVoiceResult] = useState<any>(null);
  // «Голос: проверка ВСЕХ профилей» — цикл по всем профилям (каждый через
  // profile_voice_quick на своём тест-стенде) с прогрессом N/M и сводкой.
  const [voiceAllProgress, setVoiceAllProgress] = useState<{ total: number; done: number; current: string } | null>(null);
  const [voiceAllSummary, setVoiceAllSummary] = useState<{
    ok: { name: string; stunRecv: number; stunSent: number }[];
    failed: { name: string; reason: string }[];
    total: number;
    elapsedSecs: number;
    stopped: boolean;
  } | null>(null);

  useEffect(() => {
    let un: (() => void) | undefined;
    void listen<any>("voice-soak-progress", (ev) => {
      const p = ev?.payload || {};
      setVoiceProgress({
        sent: Number(p.sent ?? 0),
        received: Number(p.received ?? 0),
        total: Number(p.total ?? 30),
      });
    }).then((fn) => { un = fn; });
    return () => { un?.(); };
  }, []);
  const [testProgress, setTestProgress] = useState<{ total: number; done: number; current: string } | null>(null);
  // Итог «Теста профилей» в GUI (не только в логе): сколько рабочих, их
  // список, провалы с вердиктами. Панель живёт под плашкой прогресса.
  const [testSummary, setTestSummary] = useState<{
    url: string;
    total: number;
    done: number;
    ok: string[];
    failed: { name: string; verdict: string }[];
    counts: Record<string, number>;
    elapsedSecs: number;
    stopped: boolean;
  } | null>(null);
  // «Стоп» нажат: рвёт фронт-цикл по профилям и помечает Err-ответы бэкенда
  // как ожидаемую остановку, а не ошибку.
  const stopRef = useRef(false);
  const { appendEntry, appendLog } = useTestingLog();

  const openProfilesFile = async () => {
    try {
      await invoke("open_file", { fileType: "profiles" });
    } catch (e: any) {
      appendLog(`[Ошибка] Не удалось открыть profiles.json: ${e}`);
    }
  };

  // Кнопка «Стоп»: фронт-флаг (мгновенно рвёт цикл по профилям после
  // текущего) + сигнал бэкенду (текущая операция завершится в ближайшей
  // контрольной точке: тест профиля вернёт вердикт «Отменено», диагностика — Err).
  const stopCurrentOp = async () => {
    if (!activeOp) return;
    stopRef.current = true;
    appendEntry("[Стоп] Останавливаю — операция завершится в ближайшей контрольной точке...", "warn");
    try {
      await invoke("cancel_operation", { name: activeOp });
    } catch { /* сигнал отмены не важнее операции: ошибку игнорируем */ }
  };

  // D1 (22-ответ, этап 3.1): до цикла по 48 профилям — честный вопрос и
  // выключение DPI-канала. Бэкенд всё равно откажет кодом DPI_CHANNEL_ACTIVE,
  // но юзер должен узнать причину ДО прогона, а не из 48 ошибок.
  const confirmDialog = async (msg: string): Promise<boolean> => {
    try { return await tauriConfirm(msg); }
    catch { appendLog(`Диалог подтверждения недоступен: ${msg}`); return false; }
  };

  const preflight = async (): Promise<boolean> => {
    if (dpiActive) {
      const ok = await confirmDialog(
        "DPI-канал сейчас включён. Тест профилей и диагностика требуют выключить его на время проверки. Выключить DPI-канал и продолжить?"
      );
      if (!ok) {
        appendEntry("[Тест] Отменено: DPI-канал активен.", "warn");
        return false;
      }
      try {
        await invoke("channel_enable", { id: "dpi", on: false });
        appendLog("[Тест] DPI-канал выключен на время проверки.");
      } catch (e: any) {
        appendEntry(`[Ошибка] Не удалось выключить DPI-канал: ${e}`, "fail");
        return false;
      }
    }
    if (activeInterceptChannels.length > 0) {
      const names = activeInterceptChannels.map((n) => `«${n}»`).join(", ");
      const ok = await confirmDialog(
        `Во время теста перехват программ на каналах ${names} будет остановлен (выгружается WinDivert). Продолжить?`
      );
      if (!ok) {
        appendEntry("[Тест] Отменено: активен перехват программ.", "warn");
        return false;
      }
    }
    return true;
  };

  const runProfileTest = async () => {
    if (!url) return;
    if (!await preflight()) return;
    setIsTesting(true);
    stopRef.current = false;
    const total = profiles.length;
    setTestProgress({ total, done: 0, current: "..." });
    setTestSummary(null);
    appendEntry(`[Тест] Пинг сайта ${url} по всем профилям (всего ${total})...`, "info");
    const startTime = Date.now();
    const flatUrl = url.replace(/^https?:\/\//, "").split("/")[0];
    const counts: Record<string, number> = {};
    const successes: string[] = [];
    const failures: { name: string; verdict: string }[] = [];
    // Сколько профилей реально отчитались (ранний break по занятому winws
    // или «Стоп» оставляет done < total — панель честно помечает «остановлено»).
    let processed = 0;

    try {
      for (let i = 0; i < profiles.length; i++) {
        const p = profiles[i];
        const num = i + 1;
        setTestProgress({ total, done: i, current: p.name });
        const isAuto = String(p.name ?? "").startsWith("Авто-профиль");
        appendLog(
          `[${num}/${total}] Тест профиля: ${p.name}` +
          (isAuto ? ` — авто-профиль, привязан к своему домену (на ${flatUrl} не показателен)` : "")
        );
        try {
          const outcome: any = await invoke("test_profile", {
            profileName: p.name,
            url,
            gameFilter
          });
          const secs = ((outcome.elapsed_ms ?? 0) / 1000).toFixed(1);
          if (outcome.ok) {
            appendEntry(`   Результат: ${outcome.verdict || "УСПЕХ"} · ${secs}с`, "ok");
            counts["УСПЕХ"] = (counts["УСПЕХ"] ?? 0) + 1;
            successes.push(String(p.name ?? ""));
          } else {
            appendEntry(`   Результат: ${outcome.verdict || "Неудача"} · ${secs}с`, "fail");
            if (outcome.detail && outcome.detail !== outcome.verdict) {
              appendLog(`   Причина: ${outcome.detail}`);
            }
            const key = outcome.verdict || "Неудача";
            counts[key] = (counts[key] ?? 0) + 1;
            failures.push({ name: String(p.name ?? ""), verdict: outcome.verdict || "Неудача" });
          }
        } catch (e: any) {
          const text = String(e);
          // Кодированный отказ бэкенда (D1): глобальный winws занят — рвём
          // цикл сразу, а не показываем 48 одинаковых ошибок.
          if (text.startsWith("DPI_CHANNEL_ACTIVE") || text.startsWith("APP_CAPTURE_ACTIVE")) {
            appendEntry(`   Результат: ${text}`, "fail");
            appendLog(`=== ТЕСТ ПРЕРВАН (пройдено ${i} из ${total}): глобальный winws занят DPI-каналом/перехватом ===`);
            break;
          }
          appendEntry(`   Результат: Ошибка теста: ${e}`, "fail");
          counts["Ошибка теста"] = (counts["Ошибка теста"] ?? 0) + 1;
          failures.push({ name: String(p.name ?? ""), verdict: "Ошибка теста" });
        }

        processed = i + 1;
        // «Стоп»: честная остановка — текущий профиль уже отчитался
        // (обычно вердиктом «Отменено»), следующие не запускаем.
        if (stopRef.current) {
          appendLog(`=== ТЕСТИРОВАНИЕ ОСТАНОВЛЕНО (пройдено ${i + 1} из ${total}) ===`);
          break;
        }
      }
      if (!stopRef.current) {
        setTestProgress({ total, done: total, current: "" });
        const totalSecs = ((Date.now() - startTime) / 1000).toFixed(0);
        appendLog(`=== ТЕСТИРОВАНИЕ ЗАВЕРШЕНО (${totalSecs}с) ===`);
        const summary = Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(" · ");
        appendLog(`Итог: ${summary}`);
        if (successes.length > 0) {
          appendEntry(`Успешные профили: ${successes.join(", ")}`, "ok");
        } else {
          appendEntry("Успешных профилей нет", "fail");
        }
        if (failures.length > 0) {
          appendEntry(
            `Неудачные профили: ${failures.map((f) => `${f.name} (${f.verdict})`).join(", ")}`,
            "fail"
          );
        }
      }
      // Сводка в GUI (не только в логе): панель под плашкой прогресса.
      setTestSummary({
        url,
        total,
        done: processed,
        ok: successes,
        failed: failures,
        counts,
        elapsedSecs: Math.round((Date.now() - startTime) / 1000),
        stopped: stopRef.current || processed < total,
      });
    } catch (e: any) {
      appendLog(`[Ошибка]: ${e}`);
    } finally {
      setTestProgress(null);
      setIsTesting(false);
    }
  };

  const runVoiceProbe = async (deep: boolean) => {
    const profileName = voiceSel || String(config?.selected_profile ?? config?.dpiProfile ?? profiles[0]?.name ?? "");
    if (!profileName) return;
    setVoiceBusy(true);
    setVoiceMode(deep ? "soak" : "quick");
    setVoiceProgress(deep ? { sent: 0, received: 0, total: 30 } : null);
    setVoiceResult(null);
    try {
      const r: any = deep
        ? await invoke("profile_voice_soak", { profileName, probes: 30 })
        : await invoke("profile_voice_quick", { profileName });
      setVoiceResult(r);
      const tcpOk = Boolean(r?.tcp?.ok);
      const stunVerdict = r?.stun?.verdict ?? "—";
      appendEntry(
        `[Голос] ${profileName}: TCP gateway ${tcpOk ? "OK" : "FAIL"}; ` +
          `STUN ${r?.stun?.received ?? 0}/${r?.stun?.sent ?? 0} (${stunVerdict}); путь: ${r?.path ?? "—"}`,
        tcpOk ? "ok" : "warn",
      );
      if (r?.note) appendLog(String(r.note));
    } catch (e: any) {
      appendEntry(`[Голос] Ошибка пробы: ${e}`, "fail");
    } finally {
      setVoiceBusy(false);
      setVoiceMode(null);
      setVoiceProgress(null);
    }
  };

  // Быстрая голосовая проверка ВСЕХ профилей подряд (требование владельца
  // 22.12.26): каждый профиль — `profile_voice_quick` на своём временном
  // тест-стенде (preflight выключает DPI-канал, иначе все пробы ушли бы в
  // один живой пул). Вердикт «рабочий» = TCP gateway OK И хотя бы одна
  // STUN-проба прошла. ~5–15 с на профиль → 48 профилей ≈ 5–10 минут.
  const runVoiceAll = async () => {
    if (!profiles.length || voiceBusy || isTesting) return;
    if (!await preflight()) return;
    setVoiceBusy(true);
    setVoiceMode("all");
    setVoiceResult(null);
    setVoiceAllSummary(null);
    stopRef.current = false;
    const total = profiles.length;
    const ok: { name: string; stunRecv: number; stunSent: number }[] = [];
    const failed: { name: string; reason: string }[] = [];
    const startTime = Date.now();
    appendEntry(`[Голос] Быстрая проверка Discord-транспорта по ВСЕМ профилям (всего ${total})...`, "info");
    try {
      let processed = 0;
      for (let i = 0; i < profiles.length; i++) {
        if (stopRef.current) break;
        const p = profiles[i];
        const num = i + 1;
        setVoiceAllProgress({ total, done: i, current: String(p.name ?? "…") });
        appendLog(`[${num}/${total}] Голосовая проверка профиля: ${p.name}`);
        try {
          const r: any = await invoke("profile_voice_quick", { profileName: p.name });
          processed = num;
          if (stopRef.current) break;
          const tcpOk = Boolean(r?.tcp?.ok);
          const stunRecv = Number(r?.stun?.received ?? 0);
          const stunSent = Number(r?.stun?.sent ?? 0);
          const verdict = String(r?.stun?.verdict ?? "");
          if (tcpOk && stunRecv > 0) {
            ok.push({ name: String(p.name ?? ""), stunRecv, stunSent });
            appendEntry(`   Результат: ГОЛОС OK (TCP ${r?.tcp?.rtt_ms ?? "—"} мс, STUN ${stunRecv}/${stunSent})`, "ok");
          } else {
            const reason = !tcpOk
              ? `TCP gateway FAIL${r?.tcp?.error ? ` (${r.tcp.error})` : ""}`
              : `STUN ${stunRecv}/${stunSent}${verdict ? ` (${verdict})` : " (нет ответа)"}`;
            failed.push({ name: String(p.name ?? ""), reason });
            appendEntry(`   Результат: ГОЛОС FAIL — ${reason}`, "fail");
          }
        } catch (e: any) {
          processed = num;
          const text = String(e);
          // Кодированный отказ бэкенда: winws занят — рвём цикл сразу.
          if (text.startsWith("DPI_CHANNEL_ACTIVE") || text.startsWith("APP_CAPTURE_ACTIVE")) {
            appendEntry(`   Результат: ${text}`, "fail");
            appendLog(`=== ГОЛОСОВОЙ ТЕСТ ПРЕРВАН (пройдено ${num - 1} из ${total}) ===`);
            break;
          }
          failed.push({ name: String(p.name ?? ""), reason: `ошибка: ${text}` });
          appendEntry(`   Результат: Ошибка голосовой пробы: ${e}`, "fail");
        }
        if (stopRef.current) {
          appendLog(`=== ГОЛОСОВОЙ ТЕСТ ОСТАНОВЛЕН (пройдено ${num} из ${total}) ===`);
          break;
        }
      }
      setVoiceAllSummary({
        ok,
        failed,
        total,
        elapsedSecs: Math.round((Date.now() - startTime) / 1000),
        stopped: stopRef.current || processed < total,
      });
      appendLog(`=== ГОЛОСОВОЙ ТЕСТ ВСЕХ ПРОФИЛЕЙ ЗАВЕРШЁН (${Math.round((Date.now() - startTime) / 1000)}с) ===`);
    } finally {
      setVoiceBusy(false);
      setVoiceMode(null);
      setVoiceAllProgress(null);
    }
  };

  const stopVoiceProbe = async () => {
    // Фронт-флаг обязателен: profile_voice_quick сбрасывает cancel-флаг в
    // начале КАЖДОГО вызова — без stopRef цикл запустил бы следующий профиль.
    stopRef.current = true;
    try {
      await invoke("cancel_operation", { name: OP_PROFILE_TEST });
      appendEntry("[Голос] Остановка: текущая проба/профиль завершится, следующие не запустятся...", "warn");
    } catch { /* сигнал отмены не важнее операции */ }
  };

  const runDiagnostics = async () => {
    if (!url) return;
    if (!await preflight()) return;
    setIsTesting(true);
    stopRef.current = false;
    setDiag(null);
    appendEntry(`[Диагностика] Комплексная проверка соединение для: ${url}...`, "info");
    appendEntry("Это займёт до ~1-2 минут: пробы DNS, WinDivert, connect, и прогон desync-техник.", "info");
    appendEntry("Если какой-то инструмент не сработает — он будет пропущен, диагностика продолжится.", "info");

    try {
      const report: any = await invoke("run_diagnostics", { url, gameFilter });
      setDiag(report);
      appendLog("=== ДИАГНОСТИКА ЗАВЕРШЕНА ===");
      appendLog(`Отпечаток: ${report.fingerprint}`);
      // Обновляем список профилей (мог добавиться авто-профиль)
      try {
        const loaded: any[] = await invoke("get_profiles");
        setProfiles(loaded);
      } catch { /* ignore */ }
    } catch (e: any) {
      if (stopRef.current) {
        appendEntry("[Диагностика] Остановлена пользователем.", "warn");
      } else {
        appendLog(`[Ошибка диагностики]: ${e}`);
      }
    } finally {
      setIsTesting(false);
    }
  };

  return (
    <div className={embedded ? "flex flex-col gap-3" : "flex flex-col h-full gap-4"}>
      <div className={embedded ? "" : "bg-white p-6 rounded-xl shadow-sm border border-gray-100"}>
        <h2 className="text-xl font-bold text-gray-800 mb-4">Профили обхода</h2>
        <p className="text-gray-500 mb-4 text-sm">
          Тестирование профилей и диагностика по домену. Конфигурация аргументов
          движков обхода хранится в profiles.json — открывается кнопкой с папкой.
        </p>
        <p className="text-gray-500 mb-4 text-xs">
          Тест идёт по всем профилям подряд (сейчас их 48: 23 на winws.exe и 25 на
          winws2.exe/zapret2) — это несколько минут. У профилей 2.0.0 прогрев дольше
          (winws2 поднимает Lua и блобы), поэтому первые секунды каждого такого
          профиля не показательны.
        </p>

        <div className="flex gap-2 mb-4">
          <div className="relative flex-1">
            <Globe className="absolute left-3 top-3 text-gray-400" size={20} />
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Введите домен (например, twitter.com)"
              className="w-full pl-10 pr-4 py-2 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 outline-none"
            />
          </div>
        </div>

        {/* Две главные «пачечные» проверки — одинакового размера и веса:
            все профили по домену (HTTPS) и все профили по голосу Discord. */}
        <div className="flex flex-wrap gap-3 items-stretch">
          <button
            onClick={() => runOp(setActiveOp, OP_PROFILE_TEST, runProfileTest)}
            disabled={isTesting || voiceBusy || !config}
            title="Прогон ВСЕХ профилей по домену из поля выше: для каждого профиля поднимается winws и делается HTTPS-проба сайта (~несколько минут). Голос Discord здесь НЕ проверяется — это кнопка «Голос по ВСЕМ профилям»."
            className="flex-1 min-w-[220px] flex items-center justify-center gap-2 bg-indigo-600 hover:bg-indigo-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            {isTesting && activeOp === OP_PROFILE_TEST ? (
              <Loader2 size={18} className="animate-spin" />
            ) : (
              <Activity size={18} />
            )}
            Тест ВСЕХ профилей по домену
          </button>
          {activeOp === OP_PROFILE_TEST && isTesting && (
            <button
              onClick={stopCurrentOp}
              title="Остановить тест профилей: текущий профиль завершится с вердиктом «Отменено», остальные будут пропущены"
              className="shrink-0 flex items-center justify-center gap-1.5 border-2 border-rose-300 text-rose-600 hover:bg-rose-50 px-3 py-2 rounded-lg font-bold transition"
            >
              <Square size={16} /> Стоп
            </button>
          )}
          <button
            onClick={() => void runVoiceAll()}
            disabled={voiceBusy || isTesting || !profiles.length}
            title="Быстрая голосовая проверка Discord-транспорта АВТОМАТИЧЕСКИ по ВСЕМ профилям (~5–10 минут): TCP gateway.discord.gg + 5 STUN UDP на каждом. Итог: сколько профилей держат UDP Discord."
            className="flex-1 min-w-[220px] flex items-center justify-center gap-2 bg-sky-600 hover:bg-sky-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            {voiceMode === "all" ? <Loader2 size={18} className="animate-spin" /> : <Volume2 size={18} />}
            {voiceMode === "all" ? "Идёт голос по всем профилям…" : "Голос по ВСЕМ профилям (быстрая)"}
          </button>
        </div>

        <div className="flex gap-3 mt-3">
          <button
            onClick={() => runOp(setActiveOp, OP_DIAGNOSTICS, runDiagnostics)}
            disabled={isTesting || voiceBusy || !config}
            className="flex-1 flex items-center justify-center gap-2 bg-rose-600 hover:bg-rose-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            <Stethoscope size={18} /> Диагностика + авто-профиль
          </button>
          {activeOp === OP_DIAGNOSTICS && isTesting && (
            <button
              onClick={stopCurrentOp}
              title="Остановить диагностику: завершится в ближайшей контрольной точке (между техниками/пробами)"
              className="shrink-0 flex items-center justify-center gap-1.5 border-2 border-rose-300 text-rose-600 hover:bg-rose-50 px-3 py-2 rounded-lg font-bold transition"
            >
              <Square size={16} /> Стоп
            </button>
          )}
          <button
            onClick={openProfilesFile}
            className="shrink-0 p-2 border border-gray-300 rounded-lg hover:bg-gray-100 transition"
            title="Открыть profiles.json (конфигурация аргументов winws) в Блокноте"
          >
            <FolderOpen size={18} className="text-gray-600" />
          </button>
        </div>

        {/* Этап 3: транспорт голоса Discord — блок раскрыт ВСЕГДА
            (галочка убрана 22.12.26 по требованию владельца: сбивала с толку). */}
        <div className="mt-4 rounded-lg border border-gray-200 bg-gray-50 p-3">
          <div className="flex items-center gap-1.5 mb-2 text-sm font-bold text-gray-700">
            <Volume2 size={16} className="text-sky-600" /> Транспорт Discord (голос, UDP)
          </div>
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="text-xs font-semibold text-gray-600">Профиль обхода для проверки:</span>
              <select
                value={voiceSel}
                onChange={(e) => setVoiceSel(e.target.value)}
                disabled={voiceBusy}
                className="border border-gray-300 rounded-lg px-2 py-1.5 bg-white max-w-full"
              >
                {profiles.map((p: any) => (
                  <option key={p.name} value={p.name}>{p.name}</option>
                ))}
              </select>
            </div>
            <p className="text-[11px] leading-snug text-gray-500">
              Обе кнопки ниже проверяют <b>только профиль, выбранный в списке выше</b>.
              «Быстрая»: 5 STUN + Discord IP Discovery + TCP gateway.discord.gg (~секунды).
              «Замер голоса»: 30 STUN-проб с шагом 10 с (~5 минут) — потери/джиттер UDP-транспорта
              голоса через этот профиль. Прогон по всем профилям сразу — кнопка
              <b> «Голос по ВСЕМ профилям (быстрая)»</b> сверху; если DPI-канал включён — его
              предложат выключить на время прогона, иначе каждый профиль поднимается на своём
              временном тест-стенде.
            </p>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <button
                onClick={() => runVoiceProbe(false)}
                disabled={voiceBusy || isTesting || !profiles.length}
                title="Быстрая проверка ВЫБРАННОГО профиля: STUN UDP + Discord IP Discovery + TCP gateway.discord.gg"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:bg-gray-400 text-white text-xs font-semibold"
              >
                {voiceMode === "quick" ? <Loader2 size={14} className="animate-spin" /> : <Volume2 size={14} />}
                Быстрая проверка выбранного профиля
              </button>
              <button
                onClick={() => runVoiceProbe(true)}
                disabled={voiceBusy || isTesting || !profiles.length}
                title="30 STUN-проб с шагом 10 секунд (~5 минут) через ВЫБРАННЫЙ профиль (не все профили)"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-sky-300 text-sky-700 hover:bg-sky-50 disabled:text-gray-400 text-xs font-semibold"
              >
                {voiceMode === "soak" ? <Loader2 size={14} className="animate-spin" /> : <Activity size={14} />}
                {voiceMode === "soak"
                  ? "Идёт замер выбранного профиля…"
                  : "Замер голоса: 30 проб × 10 с (~5 мин, только этот профиль)"}
              </button>
              {voiceBusy && (voiceMode === "soak" || voiceMode === "all") && (
                <button
                  onClick={() => void stopVoiceProbe()}
                  title="Остановить: текущая проба/профиль завершится, остальные не запустятся"
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-300 text-rose-600 hover:bg-rose-50 text-xs font-semibold"
                >
                  <Square size={12} /> Стоп
                </button>
              )}
            </div>
              {voiceBusy && voiceMode === "soak" && (() => {
                const sent = voiceProgress?.sent ?? 0;
                const received = voiceProgress?.received ?? 0;
                const total = voiceProgress?.total ?? 30;
                const pct = total > 0 ? Math.min(100, Math.round((sent / total) * 100)) : 0;
                const loss = sent > 0 ? Math.round(((sent - received) / sent) * 1000) / 10 : 0;
                return (
                  <div className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="inline-flex items-center gap-1.5 font-semibold">
                        <Loader2 size={13} className="animate-spin" />
                        Замер «{voiceSel || "…"}»: {sent}/{total} проб
                      </span>
                      <span className="text-sky-700">
                        получено {received}, потери {loss}%
                      </span>
                    </div>
                    <div className="mt-1.5 h-1.5 rounded-full bg-sky-100 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-sky-500 transition-all duration-300"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })()}
              {voiceBusy && voiceMode === "all" && (() => {
                const done = voiceAllProgress?.done ?? 0;
                const total = voiceAllProgress?.total ?? profiles.length;
                const pct = total > 0 ? Math.min(100, Math.round((done / total) * 100)) : 0;
                return (
                  <div className="rounded-md border border-indigo-200 bg-indigo-50 px-3 py-2 text-xs text-indigo-800">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="inline-flex items-center gap-1.5 font-semibold">
                        <Loader2 size={13} className="animate-spin" />
                        Голос по всем профилям: {done}/{total}
                      </span>
                      <span className="truncate max-w-[60%]">сейчас: {voiceAllProgress?.current ?? "…"}</span>
                    </div>
                    <div className="mt-1.5 h-1.5 rounded-full bg-indigo-100 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-indigo-500 transition-all duration-300"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })()}
          </div>
          {voiceResult && (
            <div className="mt-2 text-xs text-gray-700 space-y-1">
              {voiceResult.mode === "deep" ? (
                <p>
                  <b>Замер голоса:</b> {voiceResult.verdict} · получено{" "}
                  {voiceResult.metrics?.received ?? 0}/{voiceResult.metrics?.sent ?? 0}, потери{" "}
                  {voiceResult.metrics?.loss_pct ?? "—"}%
                </p>
              ) : (
                <>
                  <p>
                    <b>TCP gateway.discord.gg:</b>{" "}
                    {voiceResult.tcp?.ok
                      ? `OK (${voiceResult.tcp?.rtt_ms} мс)`
                      : `FAIL (${voiceResult.tcp?.error ?? "нет ответа"})`}
                  </p>
                  <p>
                    <b>STUN UDP:</b> {voiceResult.stun?.received ?? 0}/{voiceResult.stun?.sent ?? 0} ·{" "}
                    {voiceResult.stun?.verdict ?? "—"}
                  </p>
                  <p>
                    <b>Discord IP Discovery:</b>{" "}
                    {voiceResult.ipd?.status === "probed"
                      ? `${voiceResult.ipd?.received ?? 0}/${voiceResult.ipd?.sent ?? 0} · ${voiceResult.ipd?.verdict ?? "—"}`
                      : `пропущено — ${voiceResult.ipd?.hint ?? "нет voice_ipd_endpoint"}`}
                  </p>
                  <p>
                    <b>Порт &gt;50100:</b>{" "}
                    {voiceResult.high_port?.status === "probed"
                      ? voiceResult.high_port?.ok
                        ? `OK (${voiceResult.high_port?.rtt_ms} мс)`
                        : `FAIL (${voiceResult.high_port?.error ?? "нет ответа"})`
                      : `пропущено — ${voiceResult.high_port?.hint ?? "нет voice_high_port_endpoint"}`}
                  </p>
                </>
              )}
              {voiceResult.note && (
                <p className="text-amber-700">{String(voiceResult.note)}</p>
              )}
            </div>
          )}
        </div>
      </div>

      {testProgress && (
        <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100">
          <div className="flex justify-between items-center text-xs text-gray-600 mb-1">
            <span className="font-semibold">Тест профилей</span>
            <span>{testProgress.done}/{testProgress.total}</span>
          </div>
          <div className="w-full h-3 bg-gray-200 rounded-full overflow-hidden">
            <div
              className="h-full bg-indigo-600 transition-all duration-300"
              style={{ width: `${testProgress.total > 0 ? (testProgress.done / testProgress.total) * 100 : 0}%` }}
            ></div>
          </div>
          {testProgress.current && (
            <div className="text-xs text-gray-500 mt-1.5">Сейчас: {testProgress.current}</div>
          )}
        </div>
      )}

      {testSummary && !testProgress && (
        <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
          <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
            <h3 className="font-bold text-gray-800">Итог теста профилей · {testSummary.url}</h3>
            <span className="text-xs text-gray-500">
              проверено {testSummary.done}/{testSummary.total} за {testSummary.elapsedSecs}с
              {testSummary.stopped ? " · прервано" : ""}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 mb-3 text-xs">
            <span className="inline-flex items-center gap-1 rounded-full border border-green-200 bg-green-50 px-2.5 py-0.5 font-bold text-green-700">
              <span className="inline-block h-1.5 w-1.5 rounded-full bg-green-500" />
              рабочих: {testSummary.ok.length}
            </span>
            {Object.entries(testSummary.counts)
              .filter(([k]) => k !== "УСПЕХ")
              .map(([k, v]) => (
                <span key={k} className="inline-flex items-center gap-1 rounded-full border border-gray-200 bg-gray-50 px-2.5 py-0.5 font-bold text-gray-600 tabular-nums">
                  {k}: {v}
                </span>
              ))}
          </div>
          {testSummary.ok.length > 0 && (
            <div className="mb-2">
              <div className="text-xs font-semibold text-gray-600 mb-1">Рабочие профили ({testSummary.ok.length}):</div>
              <div className="flex flex-wrap gap-1">
                {testSummary.ok.map((n) => (
                  <span key={n} className="px-2 py-0.5 rounded-full border border-green-200 bg-green-50 text-green-700 text-xs font-semibold">
                    {n}
                  </span>
                ))}
              </div>
            </div>
          )}
          {testSummary.failed.length > 0 && (
            <details className="text-xs">
              <summary className="cursor-pointer text-gray-600 font-semibold">
                Не прошли ({testSummary.failed.length}) — раскрыть список
              </summary>
              <div className="mt-1.5 space-y-0.5 max-h-40 overflow-y-auto">
                {testSummary.failed.map((f) => (
                  <div key={f.name} className="flex items-baseline gap-2">
                    <span className="font-semibold text-gray-700">{f.name}</span>
                    <span className="text-gray-500">{f.verdict}</span>
                  </div>
                ))}
              </div>
            </details>
          )}
        </div>
      )}

      {voiceAllSummary && !voiceAllProgress && (
        <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
          <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
            <h3 className="font-bold text-gray-800">Итог голосовой проверки всех профилей (Discord)</h3>
            <span className="text-xs text-gray-500">
              проверено {voiceAllSummary.ok.length + voiceAllSummary.failed.length}/{voiceAllSummary.total} за{" "}
              {voiceAllSummary.elapsedSecs}с{voiceAllSummary.stopped ? " · прервано" : ""}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 mb-3 text-xs">
            <span className="inline-flex items-center gap-1 rounded-full border border-green-200 bg-green-50 px-2.5 py-0.5 font-bold text-green-700">
              <span className="inline-block h-1.5 w-1.5 rounded-full bg-green-500" />
              голос держат: {voiceAllSummary.ok.length}
            </span>
            {voiceAllSummary.failed.length > 0 && (
              <span className="inline-flex items-center gap-1 rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 font-bold text-red-700">
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-red-500" />
                не прошли: {voiceAllSummary.failed.length}
              </span>
            )}
          </div>
          {voiceAllSummary.ok.length > 0 && (
            <div className="mb-2">
              <div className="text-xs font-semibold text-gray-600 mb-1">
                Профили с рабочим UDP-транспортом Discord ({voiceAllSummary.ok.length}):
              </div>
              <div className="flex flex-wrap gap-1">
                {voiceAllSummary.ok.map((v) => (
                  <span
                    key={v.name}
                    title={`TCP gateway OK; STUN ${v.stunRecv}/${v.stunSent}`}
                    className="px-2 py-0.5 rounded-full border border-green-200 bg-green-50 text-green-700 text-xs font-semibold"
                  >
                    {v.name}
                  </span>
                ))}
              </div>
            </div>
          )}
          {voiceAllSummary.failed.length > 0 && (
            <details className="text-xs">
              <summary className="cursor-pointer text-gray-600 font-semibold">
                Не прошли ({voiceAllSummary.failed.length}) — раскрыть список с причинами
              </summary>
              <div className="mt-1.5 space-y-0.5 max-h-40 overflow-y-auto">
                {voiceAllSummary.failed.map((f) => (
                  <div key={f.name} className="flex items-baseline gap-2">
                    <span className="font-semibold text-gray-700">{f.name}</span>
                    <span className="text-gray-500">{f.reason}</span>
                  </div>
                ))}
              </div>
            </details>
          )}
          <p className="text-[11px] text-gray-400 mt-2">
            Критерий: TCP до gateway.discord.gg ОК и получена хотя бы одна STUN-проба UDP.
            SRTP/Opus-кодек этой пробой не проверяется.
          </p>
        </div>
      )}

      {diag && (
        <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
          <div className="flex items-center justify-between mb-2">
            <h3 className="font-bold text-gray-800">Результат диагностики</h3>
            {diag.generated_profile_name ? (
              <span className={`px-2 py-1 rounded text-xs font-bold ${diag.generated_profile_verified === true ? "bg-green-100 text-green-700" : diag.generated_profile_verified === false ? "bg-red-100 text-red-700" : "bg-gray-100 text-gray-600"}`}>
                {diag.generated_profile_verified === true ? "ПРОФИЛЬ РАБОТАЕТ" : diag.generated_profile_verified === false ? "ПРОФИЛЬ НЕ ПРОШЁЛ" : "ПРОФИЛЬ СОЗДАН"}
              </span>
            ) : null}
          </div>

          <div className="grid grid-cols-2 gap-2 mb-3 text-xs">
            <div>Права админа: <b>{diag.admin_ok ? "ДА" : "НЕТ"}</b></div>
            <div>WinDivert: <b className={diag.windivert_ok ? "text-green-600" : "text-red-600"}>{diag.windivert_ok ? "OK" : "FAIL"}</b></div>
            <div>IPv6: <b>{diag.ipv6_available ? "есть" : "нет"}</b></div>
            <div>CONNECT 443: <b>{diag.connect_443}</b></div>
            <div>HTTPS (без обхода): <b>{diag.tls_sni}</b></div>
            <div>QUIC/UDP 443: <b>{diag.quic}</b></div>
          </div>

          <div className="mb-3">
            <div className="font-semibold text-gray-700 mb-1">Прогон desync-техник:</div>
            <div className="flex flex-wrap gap-1">
              {(diag.techniques || []).map((t: any) => (
                <span key={t.name} className={`px-2 py-0.5 rounded text-xs ${t.passed ? "bg-green-100 text-green-700" : "bg-red-50 text-red-500"}`} title={t.detail}>
                  {t.name}: {t.passed ? "OK" : "x"}
                </span>
              ))}
            </div>
          </div>

          {diag.existing_profiles && diag.existing_profiles.length > 0 && (
            <div className="mb-3">
              <div className="font-semibold text-gray-700 mb-1">Ваши профили:</div>
              <div className="flex flex-wrap gap-1">
                {diag.existing_profiles.map((t: any) => (
                  <span key={t.name} className={`px-2 py-0.5 rounded text-xs ${t.passed ? "bg-green-100 text-green-700" : "bg-red-50 text-red-500"}`} title={t.detail}>
                    {t.name}: {t.passed ? "OK" : "x"}
                  </span>
                ))}
              </div>
            </div>
          )}

          <div className="bg-gray-900 text-blue-300 font-mono text-xs p-3 rounded break-all whitespace-pre-wrap mb-2">
            {diag.fingerprint}
          </div>

          <div className="text-gray-700 whitespace-pre-wrap break-words">{diag.recommendation}</div>

          {diag.generated_profile_name && (
            <div className="mt-2">
              <div className="font-semibold text-gray-700">Авто-профиль: {diag.generated_profile_name}</div>
              <div className="bg-gray-100 text-gray-700 font-mono text-xs p-2 rounded break-all whitespace-pre-wrap mt-1">
                {diag.generated_profile_args}
              </div>
              <div className="text-xs text-gray-500 mt-1">Профиль уже добавлен в список и выбирается в выпадающем списке DPI-профиля выше.</div>
            </div>
          )}
        </div>
      )}

    </div>
  );
}
