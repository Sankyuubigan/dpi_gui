import { useEffect, useState, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { confirm as tauriConfirm } from "@tauri-apps/plugin-dialog";
import { Activity, Stethoscope, Globe, FolderOpen, Square, Volume2, Loader2 } from "lucide-react";
import { useTestingLog } from "./useTestingLog";
import { errText } from "../ops";
import { useJobRegistry, type JobSnapshot } from "../jobs";

/// Секция «Профили обхода» (плашка в футере карточки DPI-канала): тест всех
/// профилей по домену, тест всех по голосу Discord, замер голоса профиля,
/// диагностика с авто-профилем.
///
/// 22.12.26 (спец, Этап 4): секция — ТОЛКАЯ ПРОЕКЦИЯ бэкенд-реестра заданий
/// (`job_registry.rs`): локальных циклов больше НЕТ. Все долгие прогоны
/// выполняет бэкенд и эмитит `job_event` со снапшотом {kind,status,progress,
/// summary}; здесь — `job_get_state` при mount + слушатель + кнопки
/// job_start/job_cancel. Ремаунт вкладки (смена таба) больше не теряет
/// прогон и не плодит второй цикл — главный баг из логов jura-.
export default function ProfilesSection({ profiles, setProfiles, config, url, setUrl, setIsTesting, embedded = false, dpiActive = false, activeInterceptChannels = [] }: {
  profiles: any[];
  setProfiles: Dispatch<SetStateAction<any[]>>;
  config: any;
  url: string;
  setUrl: Dispatch<SetStateAction<string>>;
  isTesting: boolean;
  setIsTesting: Dispatch<SetStateAction<boolean>>;
  /// Имя идущей долгой операции (src/ops.ts) — используется соседними
  /// секциями вкладки; наши прогоны теперь идут через реестр заданий.
  activeOp: string | null;
  setActiveOp: Dispatch<SetStateAction<string | null>>;
  /// Внутри карточки канала: без внешней белой рамки/тени (не «карточка в карточке»).
  embedded?: boolean;
  /// DPI-канал сейчас включён (chState): тест профилей/диагностика требуют
  /// выключить его — иначе бэкенд откажет кодом dpi_channel_active.
  dpiActive?: boolean;
  /// Каналы с живым перехватом программ (app_capture): тест выгружает
  /// WinDivert и остановит релей — спрашиваем подтверждение заранее.
  activeInterceptChannels?: string[];
}) {
  const gameFilter = Boolean(config?.game_filter);
  const { appendEntry, appendLog } = useTestingLog();

  // Блок «Транспорт Discord»: профиль для одиночных проб берётся из верхнего
  // селектора DPI-канала (config.dpiProfile) — своего дублирующего списка НЕТ
  // (22.12.26, требование владельца: «один выпадающий список, чтобы не путать»).
  // Одиночная быстрая проба выбранного профиля — короткая (секунды), ей
  // хватает локального busy; долгие прогоны — в реестре заданий.
  const [quickBusy, setQuickBusy] = useState(false);
  const [quickResult, setQuickResult] = useState<any>(null);
  // Отказ запуска задания (job_start): показываем под кнопками, не в логе.
  const [startError, setStartError] = useState<string | null>(null);
  const selectedDpiProfile = String(config?.dpiProfile ?? config?.selected_profile ?? "");

  const onJobFinished = (snap: JobSnapshot) => {
    if (snap.kind === "diagnostics" && snap.status === "completed") {
      // Диагностика могла добавить авто-профиль — обновляем список.
      void invoke("get_profiles").then((loaded: any) => setProfiles(loaded)).catch(() => {});
    }
  };
  const { view, starting, startJob, cancelJob } = useJobRegistry(onJobFinished);
  const activeJob = view.active;
  // Пока бэкенд выполняет задание — общий «идёт тест» для всей вкладки
  // (соседние секции честно блокируются; сам прогон переживает ремаунт).
  useEffect(() => { setIsTesting(Boolean(activeJob)); }, [activeJob, setIsTesting]);

  const jobBusy = Boolean(activeJob) || starting;
  const lastTest = activeJob?.kind === "profile_test_all" ? null : (view.last["profile_test_all"] ?? null);
  const lastVoiceAll = activeJob?.kind === "voice_all" ? null : (view.last["voice_all"] ?? null);
  const lastSoak = activeJob?.kind === "voice_soak" ? null : (view.last["voice_soak"] ?? null);
  const lastDiag = activeJob?.kind === "diagnostics" ? null : (view.last["diagnostics"] ?? null);

  const openProfilesFile = async () => {
    try {
      await invoke("open_file", { fileType: "profiles" });
    } catch (e: any) {
      appendLog(`[Ошибка] Не удалось открыть profiles.json: ${e}`);
    }
  };

  // D1 (22-ответ, этап 3.1): до цикла по всем профилям — честный вопрос и
  // выключение DPI-канала. Бэкенд всё равно откажет кодом dpi_channel_active,
  // но юзер должен узнать причину ДО прогона, а не из сводки с ошибкой.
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
        appendEntry(`[Ошибка] Не удалось выключить DPI-канал: ${errText(e)}`, "fail");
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

  // Общий запуск задания: preflight (по необходимости) + job_start; отказ
  // бэкенда — типизированный AppError (errText), его же показываем под кнопками.
  const launch = async (kind: "profile_test_all" | "voice_all" | "voice_soak" | "diagnostics", params: Record<string, unknown>, needPreflight: boolean) => {
    setStartError(null);
    try {
      if (needPreflight && !(await preflight())) return;
      const snap = await startJob(kind, params);
      if (!snap) return; // повторный клик в момент старта — игнорируем
    } catch (e: any) {
      const text = errText(e);
      appendEntry(`[Ошибка] ${text}`, "fail");
      setStartError(text);
    }
  };

  const runQuickProbe = async () => {
    const profileName = selectedDpiProfile;
    if (!profileName || quickBusy) return;
    setQuickBusy(true);
    setQuickResult(null);
    try {
      const r: any = await invoke("profile_voice_quick", { profileName });
      setQuickResult(r);
      const gateway = r?.gateway_tcp ?? r?.tcp;
      const stun = r?.neutral_stun ?? r?.stun;
      const tcpOk = Boolean(gateway?.ok);
      const overall = String(r?.overall ?? (tcpOk ? "ok" : "failed"));
      const ws = r?.voice_ws_tcp;
      const wsText = ws?.status === "probed"
        ? (ws?.ok ? `voice_ws OK (${ws?.rtt_ms} мс)` : `voice_ws FAIL (${ws?.error ?? "нет ответа"})`)
        : `voice_ws ${ws?.status ?? "skipped"}`;
      appendEntry(
        `[Голос] ${profileName}: overall=${overall}; ` +
          `gateway ${tcpOk ? "OK" : "FAIL"}; ${wsText}; ` +
          `STUN ${stun?.received ?? 0}/${stun?.sent ?? 0} (${stun?.verdict ?? "—"}); путь: ${r?.path ?? "—"}`,
        overall === "failed" ? "warn" : "ok",
      );
      if (r?.note) appendLog(String(r.note));
    } catch (e: any) {
      appendEntry(`[Голос] Ошибка пробы: ${errText(e)}`, "fail");
    } finally {
      setQuickBusy(false);
    }
  };

  const stopBtn = (title: string, small = false) => (
    <button
      onClick={() => void cancelJob()}
      title={title}
      className={small
        ? "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-rose-300 text-rose-600 hover:bg-rose-50 text-xs font-semibold"
        : "shrink-0 flex items-center justify-center gap-1.5 border-2 border-rose-300 text-rose-600 hover:bg-rose-50 px-3 py-2 rounded-lg font-bold transition"}
    >
      <Square size={small ? 12 : 16} /> Стоп
    </button>
  );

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
          профиля не показательны. Прогон живёт в приложении: смена вкладки его
          не прерывает и не теряет.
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
            все профили по домену (HTTPS) и все профили по голосу Discord.
            Обе ушли в бэкенд-реестр заданий (job_start). */}
        <div className="flex flex-wrap gap-3 items-stretch">
          <button
            onClick={() => void launch("profile_test_all", { url, game_filter: gameFilter }, true)}
            disabled={jobBusy || !config}
            title="Прогон ВСЕХ профилей по домену из поля выше: для каждого профиля поднимается winws и делается HTTPS-проба сайта (~несколько минут). Голос Discord здесь НЕ проверяется — это кнопка «Тест ВСЕХ профилей по Voice Call Discord»."
            className="flex-1 min-w-[220px] flex items-center justify-center gap-2 px-3 bg-indigo-600 hover:bg-indigo-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            {activeJob?.kind === "profile_test_all" ? (
              <Loader2 size={18} className="shrink-0 animate-spin" />
            ) : (
              <Activity size={18} className="shrink-0" />
            )}
            <span className="text-center leading-tight">
              {activeJob?.kind === "profile_test_all" ? "Идёт тест всех профилей по домену…" : "Тест ВСЕХ профилей по домену"}
            </span>
          </button>
          <button
            onClick={() => void launch("voice_all", {}, true)}
            disabled={jobBusy || !profiles.length}
            title="Быстрая голосовая проверка Discord-транспорта АВТОМАТИЧЕСКИ по ВСЕМ профилям (~5–10 минут): TCP gateway.discord.gg + 5 STUN UDP на каждом. Итог: сколько профилей держат UDP Discord."
            className="flex-1 min-w-[220px] flex items-center justify-center gap-2 px-3 bg-sky-600 hover:bg-sky-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            {activeJob?.kind === "voice_all" ? (
              <Loader2 size={18} className="shrink-0 animate-spin" />
            ) : (
              <Volume2 size={18} className="shrink-0" />
            )}
            <span className="text-center leading-tight">
              {activeJob?.kind === "voice_all"
                ? "Идёт тест всех профилей по Voice Call Discord…"
                : "Тест ВСЕХ профилей по Voice Call Discord"}
            </span>
          </button>
        </div>

        <div className="flex gap-3 mt-3">
          <button
            onClick={() => void launch("diagnostics", { url, game_filter: gameFilter }, true)}
            disabled={jobBusy || !config}
            className="flex-1 flex items-center justify-center gap-2 px-3 bg-rose-600 hover:bg-rose-700 disabled:bg-gray-400 text-white py-2 rounded-lg font-bold transition"
          >
            {activeJob?.kind === "diagnostics" ? (
              <Loader2 size={18} className="shrink-0 animate-spin" />
            ) : (
              <Stethoscope size={18} className="shrink-0" />
            )}
            <span className="text-center leading-tight">Диагностика + авто-профиль</span>
          </button>
          <button
            onClick={openProfilesFile}
            className="shrink-0 p-2 border border-gray-300 rounded-lg hover:bg-gray-100 transition"
            title="Открыть profiles.json (конфигурация аргументов winws) в Блокноте"
          >
            <FolderOpen size={18} className="text-gray-600" />
          </button>
        </div>

        {startError && (
          <div className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
            {startError}
          </div>
        )}

        {/* Транспорт голоса Discord — блок раскрыт ВСЕГДА (галочка убрана
            22.12.26 по требованию владельца: сбивала с толку). */}
        <div className="mt-4 rounded-lg border border-gray-200 bg-gray-50 p-3">
          <div className="flex items-center gap-1.5 mb-2 text-sm font-bold text-gray-700">
            <Volume2 size={16} className="text-sky-600" /> Транспорт Discord (голос, UDP)
          </div>
          <div className="space-y-2">
            <p className="text-[11px] leading-snug text-gray-500">
              Обе кнопки ниже проверяют <b>профиль, выбранный в списке «DPI-профиль (профиль обхода)» выше</b>
              {selectedDpiProfile ? <> — сейчас <b>{selectedDpiProfile}</b></> : <> — сейчас профиль не выбран</>}.
              «Быстрая»: 5 STUN + Discord IP Discovery + TCP gateway.discord.gg (~секунды).
              «Замер голоса»: 30 STUN-проб с шагом 10 с (~5 минут) — потери/джиттер UDP-транспорта
              голоса через этот профиль. Прогон по всем профилям сразу — кнопка
              <b> «Тест ВСЕХ профилей по Voice Call Discord»</b> сверху; если DPI-канал включён — его
              предложат выключить на время прогона, иначе каждый профиль поднимается на своём
              временном тест-стенде.
            </p>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <button
                onClick={() => void runQuickProbe()}
                disabled={jobBusy || quickBusy || !selectedDpiProfile}
                title={selectedDpiProfile
                  ? `Быстрая проверка профиля «${selectedDpiProfile}»: STUN UDP + Discord IP Discovery + TCP gateway.discord.gg`
                  : "Сначала выбери DPI-профиль в карточке канала выше"}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-700 disabled:bg-gray-400 text-white text-xs font-semibold"
              >
                {quickBusy ? <Loader2 size={14} className="animate-spin" /> : <Volume2 size={14} />}
                Быстрая проверка выбранного профиля
              </button>
              <button
                onClick={() => void launch("voice_soak", {
                  profile: selectedDpiProfile,
                  probes: 30,
                }, false)}
                disabled={jobBusy || quickBusy || !selectedDpiProfile}
                title={selectedDpiProfile
                  ? `30 STUN-проб с шагом 10 секунд (~5 минут) через профиль «${selectedDpiProfile}»`
                  : "Сначала выбери DPI-профиль в карточке канала выше"}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-sky-300 text-sky-700 hover:bg-sky-50 disabled:text-gray-400 text-xs font-semibold"
              >
                {activeJob?.kind === "voice_soak" ? <Loader2 size={14} className="animate-spin" /> : <Activity size={14} />}
                {activeJob?.kind === "voice_soak"
                  ? "Идёт замер выбранного профиля…"
                  : "Замер голоса: 30 проб × 10 с (~5 мин, только этот профиль)"}
              </button>
              {activeJob?.kind === "voice_soak" &&
                stopBtn("Остановить замер: текущая проба завершится, остальные не запустятся", true)}
            </div>
          </div>
          {quickResult && (() => {
            const gateway = quickResult.gateway_tcp ?? quickResult.tcp;
            const stun = quickResult.neutral_stun ?? quickResult.stun;
            const ipd = quickResult.voice_udp_ipd ?? quickResult.ipd;
            const ws = quickResult.voice_ws_tcp;
            return (
            <div className="mt-2 text-xs text-gray-700 space-y-1">
              <p>
                <b>Итог:</b>{" "}
                <span className={quickResult.overall === "failed" ? "text-red-700 font-semibold" : ""}>
                  {quickResult.overall ?? "—"}
                </span>
              </p>
              <p>
                <b>TCP gateway.discord.gg:</b>{" "}
                {gateway?.ok
                  ? `OK (${gateway?.rtt_ms} мс)`
                  : `FAIL (${gateway?.error ?? "нет ответа"})`}
              </p>
              <p>
                <b>Voice WS (TLS):</b>{" "}
                {ws?.status === "probed"
                  ? (ws?.ok ? `OK (${ws?.rtt_ms} мс)` : `FAIL (${ws?.error ?? "нет ответа"})`)
                  : `${ws?.status ?? "skipped"}${ws?.hint ? ` — ${ws.hint}` : ""}`}
              </p>
              <p>
                <b>STUN UDP:</b> {stun?.received ?? 0}/{stun?.sent ?? 0} ·{" "}
                {stun?.verdict ?? "—"}
              </p>
              <p>
                <b>Discord IP Discovery:</b>{" "}
                {ipd?.status === "probed"
                  ? `${ipd?.received ?? 0}/${ipd?.sent ?? 0} · ${ipd?.verdict ?? "—"}`
                  : `пропущено — ${ipd?.hint ?? ipd?.error ?? "нет voice_ipd_endpoint"}`}
              </p>
              <p>
                <b>Порт &gt;50100:</b>{" "}
                {quickResult.high_port?.status === "probed"
                  ? quickResult.high_port?.ok
                    ? `OK (${quickResult.high_port?.rtt_ms} мс)`
                    : `FAIL (${quickResult.high_port?.error ?? "нет ответа"})`
                  : `пропущено — ${quickResult.high_port?.hint ?? "нет voice_high_port_endpoint"}`}
              </p>
              {quickResult.note && (
                <p className="text-amber-700">{String(quickResult.note)}</p>
              )}
            </div>
            );
          })()}
        </div>
      </div>

      {/* Прогресс бэкенд-заданий: прогресс приходит из job_event (снапшот),
          не из локального цикла — панель переживает смену вкладки. */}
      {activeJob && (activeJob.kind === "profile_test_all" || activeJob.kind === "voice_all") && (() => {
        const p = activeJob.progress;
        const pct = p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : 0;
        const byDomain = activeJob.kind === "profile_test_all";
        return (
          <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100">
            <div className="flex justify-between items-center text-xs text-gray-600 mb-1">
              <span className="font-semibold">
                {byDomain ? "Тест профилей по домену" : "Голос по всем профилям (Discord)"}
              </span>
              <span className="tabular-nums">{p.done}/{p.total}</span>
            </div>
            <div className="w-full h-3 bg-gray-200 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${byDomain ? "bg-indigo-600" : "bg-sky-600"}`}
                style={{ width: `${pct}%` }}
              ></div>
            </div>
            <div className="flex items-center justify-between gap-2 mt-1.5">
              <span className="text-xs text-gray-500 truncate">
                {p.current ? `Сейчас: ${p.current}` : "…"}
              </span>
              {stopBtn(byDomain
                ? "Остановить тест профилей: текущий профиль завершится с вердиктом «Отменено», остальные будут пропущены"
                : "Остановить голосовой тест: текущая проба завершится, остальные профили не запустятся")}
            </div>
          </div>
        );
      })()}

      {activeJob?.kind === "voice_soak" && (() => {
        const p = activeJob.progress;
        const sent = p.sent ?? 0;
        const received = p.received ?? 0;
        const total = Math.max(p.total, 1);
        const pct = Math.min(100, Math.round((sent / total) * 100));
        const loss = sent > 0 ? Math.round(((sent - received) / sent) * 1000) / 10 : 0;
        return (
          <div className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-800">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <Loader2 size={13} className="animate-spin" />
                Замер «{p.current || selectedDpiProfile || "…"}»: {sent}/{total} проб
              </span>
              <span className="text-sky-700">получено {received}, потери {loss}%</span>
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

      {activeJob?.kind === "diagnostics" && (
        <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 flex items-center justify-between gap-2 text-xs text-gray-600">
          <span className="inline-flex items-center gap-1.5 font-semibold">
            <Loader2 size={13} className="animate-spin" />
            Идёт диагностика {activeJob.progress.current ? `для ${activeJob.progress.current}` : ""} — до ~1–2 минут
          </span>
          {stopBtn("Остановить диагностику: завершится в ближайшей контрольной точке (между техниками/пробами)")}
        </div>
      )}

      {/* Итоги — из снапшотов завершённых заданий реестра (job_event). */}
      {lastTest && (lastTest.summary || lastTest.error) && (() => {
        const s = lastTest.summary;
        const err = lastTest.error;
        return (
          <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
            <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
              <h3 className="font-bold text-gray-800">Итог теста профилей{s?.url ? ` · ${s.url}` : ""}</h3>
              <span className="text-xs text-gray-500">
                {s
                  ? `проверено ${s.done}/${s.total} за ${s.elapsed_secs}с${s.stopped ? " · прервано" : ""}`
                  : lastTest.status === "cancelled" ? "остановлено" : `задание #${lastTest.id}`}
              </span>
            </div>
            {s ? (
              <>
                <div className="flex flex-wrap items-center gap-1.5 mb-3 text-xs">
                  <span className="inline-flex items-center gap-1 rounded-full border border-green-200 bg-green-50 px-2.5 py-0.5 font-bold text-green-700">
                    <span className="inline-block h-1.5 w-1.5 rounded-full bg-green-500" />
                    рабочих: {s.ok?.length ?? 0}
                  </span>
                  {Object.entries(s.counts ?? {})
                    .filter(([k]) => k !== "УСПЕХ")
                    .map(([k, v]: [string, any]) => (
                      <span key={k} className="inline-flex items-center gap-1 rounded-full border border-gray-200 bg-gray-50 px-2.5 py-0.5 font-bold text-gray-600 tabular-nums">
                        {k}: {v}
                      </span>
                    ))}
                </div>
                {(s.ok?.length ?? 0) > 0 && (
                  <div className="mb-2">
                    <div className="text-xs font-semibold text-gray-600 mb-1">Рабочие профили ({s.ok.length}):</div>
                    <div className="flex flex-wrap gap-1">
                      {s.ok.map((n: string) => (
                        <span key={n} className="px-2 py-0.5 rounded-full border border-green-200 bg-green-50 text-green-700 text-xs font-semibold">
                          {n}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {(s.failed?.length ?? 0) > 0 && (
                  <details className="text-xs">
                    <summary className="cursor-pointer text-gray-600 font-semibold">
                      Не прошли ({s.failed.length}) — раскрыть список
                    </summary>
                    <div className="mt-1.5 space-y-0.5 max-h-40 overflow-y-auto">
                      {s.failed.map((f: any) => (
                        <div key={f.name} className="flex items-baseline gap-2">
                          <span className="font-semibold text-gray-700">{f.name}</span>
                          <span className="text-gray-500">{f.verdict}</span>
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </>
            ) : (
              <div className={`rounded-lg px-3 py-2 text-xs ${lastTest.status === "cancelled" ? "border border-gray-200 bg-gray-50 text-gray-600" : "border border-red-200 bg-red-50 text-red-700"}`}>
                {lastTest.status === "cancelled" ? "Тест остановлен." : `Тест прерван: ${err?.message ?? "ошибка бэкенда"}`}
              </div>
            )}
          </div>
        );
      })()}

      {lastVoiceAll && (lastVoiceAll.summary || lastVoiceAll.error) && (() => {
        const s = lastVoiceAll.summary;
        return (
          <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
            <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
              <h3 className="font-bold text-gray-800">Итог голосовой проверки всех профилей (Discord)</h3>
              <span className="text-xs text-gray-500">
                {s
                  ? `проверено ${(s.ok?.length ?? 0) + (s.failed?.length ?? 0)}/${s.total} за ${s.elapsed_secs}с${s.stopped ? " · прервано" : ""}`
                  : lastVoiceAll.status === "cancelled" ? "остановлено" : `задание #${lastVoiceAll.id}`}
              </span>
            </div>
            {s ? (
              <>
                <div className="flex flex-wrap items-center gap-1.5 mb-3 text-xs">
                  <span className="inline-flex items-center gap-1 rounded-full border border-green-200 bg-green-50 px-2.5 py-0.5 font-bold text-green-700">
                    <span className="inline-block h-1.5 w-1.5 rounded-full bg-green-500" />
                    голос держат: {s.ok?.length ?? 0}
                  </span>
                  {(s.failed?.length ?? 0) > 0 && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-red-200 bg-red-50 px-2.5 py-0.5 font-bold text-red-700">
                      <span className="inline-block h-1.5 w-1.5 rounded-full bg-red-500" />
                      не прошли: {s.failed.length}
                    </span>
                  )}
                </div>
                {(s.ok?.length ?? 0) > 0 && (
                  <div className="mb-2">
                    <div className="text-xs font-semibold text-gray-600 mb-1">
                      Профили с рабочим UDP-транспортом Discord ({s.ok.length}):
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {s.ok.map((v: any) => (
                        <span
                          key={v.name}
                          title={`TCP gateway OK; STUN ${v.stun_recv}/${v.stun_sent}`}
                          className="px-2 py-0.5 rounded-full border border-green-200 bg-green-50 text-green-700 text-xs font-semibold"
                        >
                          {v.name}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
                {(s.failed?.length ?? 0) > 0 && (
                  <details className="text-xs">
                    <summary className="cursor-pointer text-gray-600 font-semibold">
                      Не прошли ({s.failed.length}) — раскрыть список с причинами
                    </summary>
                    <div className="mt-1.5 space-y-0.5 max-h-40 overflow-y-auto">
                      {s.failed.map((f: any) => (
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
              </>
            ) : (
              <div className={`rounded-lg px-3 py-2 text-xs ${lastVoiceAll.status === "cancelled" ? "border border-gray-200 bg-gray-50 text-gray-600" : "border border-red-200 bg-red-50 text-red-700"}`}>
                {lastVoiceAll.status === "cancelled"
                  ? "Голосовой тест остановлен."
                  : `Голосовой тест прерван: ${lastVoiceAll.error?.message ?? "ошибка бэкенда"}`}
              </div>
            )}
          </div>
        );
      })()}

      {lastSoak && (lastSoak.summary || lastSoak.error) && (() => {
        const s = lastSoak.summary;
        return (
          <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
            <div className="flex items-center justify-between flex-wrap gap-2 mb-2">
              <h3 className="font-bold text-gray-800">Замер голоса выбранного профиля</h3>
              <span className="text-xs text-gray-500">
                {s ? `за ${lastSoak.elapsed_secs}с` : lastSoak.status === "cancelled" ? "остановлено" : `задание #${lastSoak.id}`}
              </span>
            </div>
            {s ? (
              <div className="text-xs text-gray-700 space-y-1">
                <p>
                  <b>Замер «{s.path ?? ""}»:</b> {s.verdict ?? "—"} · получено{" "}
                  {s.metrics?.received ?? 0}/{s.metrics?.sent ?? 0}, потери{" "}
                  {s.metrics?.loss_pct ?? "—"}%
                </p>
                {s.note && <p className="text-amber-700">{String(s.note)}</p>}
              </div>
            ) : (
              <div className={`rounded-lg px-3 py-2 text-xs ${lastSoak.status === "cancelled" ? "border border-gray-200 bg-gray-50 text-gray-600" : "border border-red-200 bg-red-50 text-red-700"}`}>
                {lastSoak.status === "cancelled"
                  ? "Замер остановлен."
                  : `Замер не выполнен: ${lastSoak.error?.message ?? "ошибка бэкенда"}`}
              </div>
            )}
          </div>
        );
      })()}

      {lastDiag && (lastDiag.summary || lastDiag.error) && (() => {
        const d = lastDiag.summary;
        if (!d) {
          return (
            <div className={`rounded-lg px-3 py-2 text-xs ${lastDiag.status === "cancelled" ? "border border-gray-200 bg-gray-50 text-gray-600" : "border border-red-200 bg-red-50 text-red-700"}`}>
              {lastDiag.status === "cancelled"
                ? "Диагностика остановлена."
                : `Диагностика не выполнена: ${lastDiag.error?.message ?? "ошибка бэкенда"}`}
            </div>
          );
        }
        return (
          <div className="bg-white p-4 rounded-xl shadow-sm border border-gray-100 text-sm">
            <div className="flex items-center justify-between mb-2">
              <h3 className="font-bold text-gray-800">Результат диагностики</h3>
              {d.generated_profile_name ? (
                <span className={`px-2 py-1 rounded text-xs font-bold ${d.generated_profile_verified === true ? "bg-green-100 text-green-700" : d.generated_profile_verified === false ? "bg-red-100 text-red-700" : "bg-gray-100 text-gray-600"}`}>
                  {d.generated_profile_verified === true ? "ПРОФИЛЬ РАБОТАЕТ" : d.generated_profile_verified === false ? "ПРОФИЛЬ НЕ ПРОШЁЛ" : "ПРОФИЛЬ СОЗДАН"}
                </span>
              ) : null}
            </div>

            <div className="grid grid-cols-2 gap-2 mb-3 text-xs">
              <div>Права админа: <b>{d.admin_ok ? "ДА" : "НЕТ"}</b></div>
              <div>WinDivert: <b className={d.windivert_ok ? "text-green-600" : "text-red-600"}>{d.windivert_ok ? "OK" : "FAIL"}</b></div>
              <div>IPv6: <b>{d.ipv6_available ? "есть" : "нет"}</b></div>
              <div>CONNECT 443: <b>{d.connect_443}</b></div>
              <div>HTTPS (без обхода): <b>{d.tls_sni}</b></div>
              <div>QUIC/UDP 443: <b>{d.quic}</b></div>
            </div>

            <div className="mb-3">
              <div className="font-semibold text-gray-700 mb-1">Прогон desync-техник:</div>
              <div className="flex flex-wrap gap-1">
                {(d.techniques || []).map((t: any) => (
                  <span key={t.name} className={`px-2 py-0.5 rounded text-xs ${t.passed ? "bg-green-100 text-green-700" : "bg-red-50 text-red-500"}`} title={t.detail}>
                    {t.name}: {t.passed ? "OK" : "x"}
                  </span>
                ))}
              </div>
            </div>

            {d.existing_profiles && d.existing_profiles.length > 0 && (
              <div className="mb-3">
                <div className="font-semibold text-gray-700 mb-1">Ваши профили:</div>
                <div className="flex flex-wrap gap-1">
                  {d.existing_profiles.map((t: any) => (
                    <span key={t.name} className={`px-2 py-0.5 rounded text-xs ${t.passed ? "bg-green-100 text-green-700" : "bg-red-50 text-red-500"}`} title={t.detail}>
                      {t.name}: {t.passed ? "OK" : "x"}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="bg-gray-900 text-blue-300 font-mono text-xs p-3 rounded break-all whitespace-pre-wrap mb-2">
              {d.fingerprint}
            </div>

            <div className="text-gray-700 whitespace-pre-wrap break-words">{d.recommendation}</div>

            {d.generated_profile_name && (
              <div className="mt-2">
                <div className="font-semibold text-gray-700">Авто-профиль: {d.generated_profile_name}</div>
                <div className="bg-gray-100 text-gray-700 font-mono text-xs p-2 rounded break-all whitespace-pre-wrap mt-1">
                  {d.generated_profile_args}
                </div>
                <div className="text-xs text-gray-500 mt-1">Профиль уже добавлен в список и выбирается в выпадающем списке DPI-профиля выше.</div>
              </div>
            )}
          </div>
        );
      })()}

    </div>
  );
}
