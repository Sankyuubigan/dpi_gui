import { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import ControlTab from "./components/ControlTab";
import ChannelTab from "./components/ChannelTab";
import SettingsTab from "./components/SettingsTab";
import SiteFixTab from "./components/SiteFixTab";
import AppRoutingTab from "./AppRoutingTab";
import ProfilesSection from "./components/ProfilesSection";
import LogsPanel from "./components/LogsPanel";
import { logFront, onLogMessage, readLogTail, initFrontendErrorCapture } from "@my-tauri-plugins/plugin-logs";

const MAX_LOG_LINES = 5000; // лог живёт ВСЮ сессию приложения (PRP §7.1)
const MAX_SUSPICIONS = 200; // список подозрений — рабочая память (PRP §7.2)

export interface Suspicion {
  domain: string;
  /// Машинная причина: "rst" | "retrans" (человекочитаемую берём через reasonToHuman).
  reason: string;
  client_ip_port: string;
  /// ШАГ D (PRP §7.5): названия наших списков, где нашёлся домен; пусто = нигде.
  lists: string[];
  /// ШАГ E (PRP §7.6): процесс, который стучался; пустая строка = не определился.
  proc: string;
  /// Полный путь exe того же процесса (хинт при наведении мыши);
  /// пустая строка = путь не отдала система.
  procPath: string;
  lastTs: number; // observed_at_ms последнего события по домену
  count: number; // сколько событий по этому домену было (дедуп по домену)
}

/// Найденное решение анализа (кнопка «Починить сайт»). Контракт serde —
/// в src-tauri/src/site_solution.rs (SSOT), поля в camelCase.
export type SolutionAction =
  | { type: "addToBypassList"; domains: string[] }
  | { type: "addToExcludeList"; domains: string[] }
  | { type: "writeHosts"; ip: string; domain: string }
  | { type: "removeHosts"; domain: string };

export interface SiteSolution {
  found: boolean;
  actions: SolutionAction[];
  summary: string;
  noneReason: string | null;
}

/// Результат «Подбора DNS» (SSOT контракта — serde DnsPickOutcome в
/// dns_pick.rs, поля camelCase). Живёт в App: результат должен переживать
/// смену вкладок, а «Починка сайтов» рисует его в своей области результатов.
export interface DnsPickResult {
  domain: string;
  entries: {
    service: string;
    resolved: string[];
    kind: string;
    note: string;
    probe: string | null;
    probeNote: string;
  }[];
  summary: string;
  /// "ok" | "warn" | "fail"
  verdictLevel: "ok" | "warn" | "fail";
}

/// Статус анализа домена из «Ошибок сети» (события analysis_progress бэкенда).
/// Ключ карты — домен. Данные для бейджа в списке ошибок и кнопки «Починить».
export interface AnalysisStatus {
  /// "queued" | "running" | "done" | "failed"
  state: "queued" | "running" | "done" | "failed";
  found: boolean;
  summary: string;
  noneReason: string | null;
  error: string | null;
  /// Полное решение при state === "done" && found — данные для «Починить».
  solution: SiteSolution | null;
}

export default function App() {
  const [activeTab, setActiveTab] = useState("control");
  const [isRunning, setIsRunning] = useState(false);
  const [profiles, setProfiles] = useState<any[]>([]);
  const [config, setConfig] = useState<any>({ selected_profile: "", game_filter: false });
  const [testingUrl, setTestingUrl] = useState("youtube.com");
  const [testingIsTesting, setTestingIsTesting] = useState(false);
  // Какая долгая операция идёт прямо сейчас (имена — src/ops.ts). Одновременно
  // одна: isTesting глобален. Нужно вкладкам, чтобы показать кнопку «Стоп»
  // ровно у запущенной операции; жизнь activeOp — в runOp (ops.ts).
  const [activeOp, setActiveOp] = useState<string | null>(null);
  // Решение последнего анализа (кнопка «Починить сайт»). null = анализа ещё
  // не было / решение неприменимо. Живёт здесь же, чтобы переживать смену вкладки.
  const [siteSolution, setSiteSolution] = useState<SiteSolution | null>(null);
  // Результаты «Починки сайтов» для области внизу вкладки (16.11.26):
  // отчёт «Анализа сайта» ({домен запуска, полный текст}) и результат
  // «Подбора DNS». null = не запускалось / запущено заново. Живут в App, а не
  // в SiteFixTab: вкладка размонтируется при переключении, а результаты
  // должны переживать её смену (та же причина, что у siteSolution выше).
  const [analysisResult, setAnalysisResult] = useState<{ domain: string; report: string } | null>(null);
  const [dnsPick, setDnsPick] = useState<DnsPickResult | null>(null);

  // Лог и список подозрений живут ЗДЕСЬ, в App, а НЕ в ControlTab:
  // App никогда не размонтируется при смене вкладок, поэтому лог сохраняется
  // на всё время работы приложения (PRP §7.1, баг «лог чистится при смене вкладки»).
  const [logs, setLogs] = useState<string[]>([]);
  const [suspicions, setSuspicions] = useState<Suspicion[]>([]);
  // Статусы анализа по доменам (бейджи в «Ошибках сети», данные для
  // «Починить»). Заполняется кнопкой «Массовый анализ» и ручным анализом.
  // Живёт в App — переживает смену вкладок.
  const [analysisMap, setAnalysisMap] = useState<Record<string, AnalysisStatus>>({});

  // Единый конвейер (08.11.26): фронт-строки идут через плагин logs
  // (logFront → лог-файл → событие logs:message → подписка ниже). Прямого
  // setLogs здесь больше нет: всё в логе живёт в файле, панели и вкладке «Логи».
  const logMsg = (msg: string) => {
    logFront(msg);
  };

  // Слушатели бэкенд-событий: «log» (общий журнал) и «domain_discovery»
  // (фоновой детектор подозрительных доменов). Дедуп по домену: повтор события
  // по уже известному домену обновляет его строку (причина/ip/время/счётчик),
  // новых строк не создаёт (PRP §7.2).
  useEffect(() => {
    // Единый конвейер логов плагина (08.11.26): панель подключается позже
    // старта сессии, поэтому история добирается из файла (readLogTail), а
    // живые строки приходят событием logs:message. Ошибки UI тоже в общий
    // лог (initFrontendErrorCapture — один раз на старте приложения).
    initFrontendErrorCapture();
    let unLog: (() => void) | null = null;
    readLogTail(5000)
      .then((tail) => {
        setLogs(tail.split("\n").filter((s) => s.trim().length > 0));
        return onLogMessage((line) => {
          setLogs((prev) => {
            // Гонка «хвост файла ↔ подписка» может задвоить последнюю строку.
            if (prev.length > 0 && prev[prev.length - 1] === line) return prev;
            return [...prev, line].slice(-MAX_LOG_LINES);
          });
        });
      })
      .then((u) => { unLog = u ?? null; })
      .catch((e) => logFront(`[Логи] ОШИБКА чтения истории лога: ${e}`));
    const unDiscovery = listen<any>("domain_discovery", (event) => {
      const ev = event.payload;
      const lists: string[] = ev.lists || [];
      const proc: string = ev.proc_name || "";
      const procPath: string = ev.proc_path || "";
      // Анализ доменов НИКОГДА не запускается автоматически: он глушит обход,
      // и фоновые запуски делали обход выключенным чаще, чем включённым
      // (инцидент 27.10.26). Домены анализирует только кнопка
      // «Массовый анализ» или ручной анализ на вкладке «Починка сайтов».
      setSuspicions(prev => {
        const idx = prev.findIndex(s => s.domain === ev.domain);
        if (idx >= 0) {
          const old = prev[idx];
          const next = [...prev];
          next[idx] = {
            ...old,
            reason: ev.reason,
            client_ip_port: ev.client_ip_port,
            lists,
            proc,
            procPath,
            lastTs: ev.observed_at_ms || Date.now(),
            count: old.count + 1,
          };
          return next;
        }
        const cur: Suspicion = {
          domain: ev.domain,
          reason: ev.reason,
          client_ip_port: ev.client_ip_port,
          lists,
          proc,
          procPath,
          lastTs: ev.observed_at_ms || Date.now(),
          count: 1,
        };
        return [...prev, cur].slice(-MAX_SUSPICIONS);
      });
      // Человекочитаемую строку "[БЛОКИРОВКА?] …" в лог пишет сам бэкенд через
      // app_log (listen("log") выше) — С ТЕКСТОМ СПИСКОВ (ШАГ D). Здесь ручное
      // дублирование НЕ нужно: раньше фронт дублировал строку без списков (баг).
    });

    const unAnalysis = listen<any>("analysis_progress", (event) => {
      const ev = event.payload;
      setAnalysisMap(prev => {
        const next: Record<string, AnalysisStatus> = {
          ...prev,
          [ev.domain]: {
            state: ev.state,
            found: !!ev.found,
            summary: ev.summary || "",
            noneReason: ev.noneReason ?? null,
            error: ev.error ?? null,
            solution: ev.solution ?? null,
          },
        };
        // Мягкий потолок карты: старые записи вытесняются (ключей ~ домены сессии).
        const keys = Object.keys(next);
        if (keys.length > 500) {
          for (const k of keys.slice(0, keys.length - 500)) delete next[k];
        }
        return next;
      });
    });

    return () => {
      if (unLog) unLog();
      unDiscovery.then(f => f());
      unAnalysis.then(f => f());
    };
  }, []);

  // Загрузка конфигурации при старте
  useEffect(() => {
    async function init() {
      try {
        await invoke("init_app");
        const loadedConfig: any = await invoke("get_config");
        setConfig(loadedConfig);
        const loadedProfiles: any[] = await invoke("get_profiles");
        setProfiles(loadedProfiles);

        // Честный старт (инцидент 08.11.26 «исчезли профили»): молчаливая
        // пустота недопустима — в общий лог идёт факт загрузки с числом
        // профилей; при ошибке — её текст, а не пустой экран без причин.
        logMsg(
          `[Старт] Профили загружены: ${loadedProfiles.length} шт.; выбранный профиль: «${loadedConfig?.selected_profile || "—"}»`,
        );

        // Проверяем, запущен ли процесс
        const status: boolean = await invoke("check_status");
        setIsRunning(status);
      } catch (e) {
        logMsg(`[Старт] ОШИБКА инициализации: ${e} — конфиг и профили не загружены.`);
        console.error("Initialization error:", e);
      }
    }
    init();

    // Периодическая проверка статуса
    const interval = setInterval(async () => {
      const status: boolean = await invoke("check_status");
      setIsRunning(status);
    }, 2000);
    return () => clearInterval(interval);
  }, []);

  const saveConfig = async (newConfig: any) => {
    setConfig(newConfig);
    await invoke("save_config", { config: newConfig });
  };

  // Перенос домена из списка ошибок сети на вкладку «Починка сайтов»:
  // подставляем его в поле анализа (testingUrl — SSOT, живёт здесь) и
  // переключаем вкладку. SiteFixTab смонтируется с уже заполненным полем.
  const sendToSiteFix = (domain: string) => {
    setTestingUrl(domain);
    setActiveTab("sitefix");
  };

  return (
    <div
      className="flex flex-col h-full bg-gray-50"
      // ПКМ в программе отключена (по требованию UI): нативное контекстное меню
      // webview только мешает. Исключения:
      // 1) поля ввода (input/textarea/contenteditable) — событие НЕ гасим, чтобы
      //    WebView2 показал своё нативное меню («Вставить/Копировать/Выделить
      //    всё»): вставку из буфера выполняет сам WebView2, без JS-чтения буфера;
      // 2) строки «Ошибок сети» в ControlTab — их onContextMenu делает
      //    stopPropagation, так что этот обработчик для них не срабатывает и
      //    открывается наше ПКМ-меню.
      onContextMenu={(e) => {
        const t = e.target;
        if (t instanceof Element && t.closest("input, textarea, [contenteditable]")) return;
        e.preventDefault();
      }}
    >
      {/* Навигация */}
      <div className="flex border-b bg-white shadow-sm">
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "control" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("control")}
        >
          Управление
        </button>
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "channel" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("channel")}
        >
          Канал
        </button>
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "sitefix" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("sitefix")}
        >
          Починка сайтов
        </button>
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "apps" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("apps")}
        >
          Программы
        </button>
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "settings" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("settings")}
        >
          Настройки
        </button>
        <button
          className={`px-4 py-3 font-semibold ${activeTab === "logs" ? "text-blue-600 border-b-2 border-blue-600" : "text-gray-500 hover:text-gray-700"}`}
          onClick={() => setActiveTab("logs")}
        >
          Логи
        </button>
      </div>

      {/* Содержимое вкладок */}
      <div className="flex-1 overflow-auto p-4">
        {activeTab === "control" && (
          <ControlTab
            isRunning={isRunning}
            profiles={profiles}
            config={config}
            saveConfig={saveConfig}
            suspicions={suspicions}
            setSuspicions={setSuspicions}
            analysisMap={analysisMap}
            logMsg={logMsg}
            onFixDomain={sendToSiteFix}
          />
        )}
        {activeTab === "channel" && (
          <ChannelTab logMsg={logMsg} />
        )}
        {activeTab === "sitefix" && (
          <SiteFixTab
            url={testingUrl}
            setUrl={setTestingUrl}
            isTesting={testingIsTesting}
            setIsTesting={setTestingIsTesting}
            solution={siteSolution}
            setSolution={setSiteSolution}
            activeOp={activeOp}
            setActiveOp={setActiveOp}
            analysisResult={analysisResult}
            setAnalysisResult={setAnalysisResult}
            dnsPick={dnsPick}
            setDnsPick={setDnsPick}
          />
        )}
        {activeTab === "apps" && <AppRoutingTab logMsg={logMsg} />}
        {activeTab === "settings" && (
          <div className="flex flex-col gap-4">
            <SettingsTab />
            {/* Секция «Профили обхода» (16.11.26: вкладка «Профили обхода»
                убрана) — плашка целиком живёт в «Настройках» снизу. */}
            <ProfilesSection
              profiles={profiles}
              setProfiles={setProfiles}
              config={config}
              url={testingUrl}
              setUrl={setTestingUrl}
              isTesting={testingIsTesting}
              setIsTesting={setTestingIsTesting}
              activeOp={activeOp}
              setActiveOp={setActiveOp}
            />
          </div>
        )}
        {activeTab === "logs" && (
          <div className="h-full flex flex-col">
            <LogsPanel lines={logs} onClear={() => setLogs([])} full />
          </div>
        )}
      </div>
    </div>
  );
}
