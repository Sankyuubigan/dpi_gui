import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Globe, KeyRound, Shield, Cloud, Radio, Loader2, RotateCcw, Copy, FlaskConical, Volume2,
  ChevronDown, ChevronRight,
} from "lucide-react";
import TypePanel, { InterceptBlock } from "./Panels";
import { TestStatusIcons } from "./TestIcons";
import { localSocksAddress } from "./channelNote";
import StabilityCapsule from "./StabilityCapsule";
import ComboMembersEditor, { type ComboMemberOption } from "./ComboMembersEditor";

export type Card = {
  id: string;
  title: string;
  kind: string;
  has_socks_port: boolean;
  has_mihomo_api: boolean;
  supports_pac: boolean;
  supports_intercept: boolean;
  needs: string;
  egress_scope?: string;
  combo?: any;
  port: number;
  api_port: number;
  enabled: boolean;
  running: boolean;
  intercept?: boolean;
  // v2 (мульти-ячейки): бейдж типа, привязка конфига, готовность (SSOT — канал).
  name?: string;
  type_title?: string;
  multi?: boolean;
  configured?: boolean;
  ready?: boolean;
  ready_error?: string;
  config?: { paid_profile?: string; wg_creds?: string; members?: string[] };
  slot?: number;
  reserve?: any;
  // Стабильность (Этап 4): доля успешных проб через сам канал за 24ч.
  stability?: {
    percent: number;
    ok: number;
    fail: number;
    probes: number;
    window_hours: number;
    covered_hours: number;
    sufficient: boolean;
    label: string;
    tier?: string;
    min_probes?: number;
    probe_url?: string;
    probe_label?: string;
    stable_covered_hours?: number;
    last_error: string;
    last_fail_ts: number;
    source: string;
    recent?: {
      ok: number;
      fail: number;
      total: number;
      consec_fail: number;
      last_ts: number;
      last_ok: boolean;
      last_error: string;
      last_exit_group: string;
      last_exit_node: string;
    };
    exit_breakdown?: { exit: string; ok: number; fail: number; fail_rate: number }[];
    // DPI: второй ряд — UDP STUN через живой DPI-пул (раздельные TCP/UDP).
    udp?: {
      percent: number;
      ok: number;
      fail: number;
      probes: number;
      covered_hours: number;
      sufficient: boolean;
      label: string;
      tier?: string;
      min_probes?: number;
      last_error: string;
    };
  };
  // Стабильность нод (Этап 5, paid): худшие ноды по history mihomo /proxies.
  node_stability?: {
    window_hours: number;
    nodes: number;
    unstable?: number;
    ready?: number;
    max_probes?: number;
    min_probes?: number;
    fail_rate_pct?: number;
    consec_fail_limit?: number;
    probe_source?: string;
    probe_label?: string;
    worst: {
      node: string;
      probes: number;
      fail: number;
      fail_rate: number;
      consec_fail: number;
      label: string;
      unstable?: boolean;
      groups?: string[];
      in_auto?: boolean;
      in_match_direct?: boolean;
      is_active?: boolean;
      alive?: boolean | null;
      last_ok_ts?: number;
      last_fail_ts?: number;
    }[];
  };
  dpi?: {
    phase: string;
    configured_port: number;
    bound_port: number | null;
    socks_address: string | null;
    resolver: string;
    last_error: string | null;
    stop_error?: string | null;
    active_leases?: { tcp: number; udp: number };
    pending_workers?: number;
  };
};

export function CardIcon({ kind }: { kind: string }) {
  switch (kind) {
    case "paid": return <Globe size={18} className="text-sky-500" />;
    case "dpi": return <Shield size={18} className="text-sky-500" />;
    case "wg": return <KeyRound size={18} className="text-emerald-500" />;
    case "warp": return <Cloud size={18} className="text-indigo-500" />;
    case "awg":
    case "pawg": return <Shield size={18} className="text-violet-500" />;
    default: return <Radio size={18} className="text-amber-500" />;
  }
}

/** Карточка канала: настройки типа, желаемый enable и фактическое live-состояние. */
export default function ChannelCard({ p }: { p: any }) {
  const { card, isLive, channelBusy, missing, testResult, testRunning, onEnable, onRetest } = p;
  const c: Card = card;
  const [copyResult, setCopyResult] = useState("");
  const [voiceBusy, setVoiceBusy] = useState(false);
  const [voice, setVoice] = useState<any>(null);
  const [nodeStabilityOpen, setNodeStabilityOpen] = useState(false);
  // Комбо (25.12.26): черновик приоритета участников выбранного комбо.
  // Начальный порядок — живой c.combo.members (совпадает с config.members),
  // fallback — config. ChannelCard монтируется с key={selectedCard.id}, поэтому
  // useState-инициализация валидна до смены самой карточки.
  const comboInitial: string[] = c.kind === "combo"
    ? Array.isArray(c.combo?.members) && c.combo.members.length
      ? [...c.combo.members]
      : [...(c.config?.members ?? [])]
    : [];
  const [comboDraft, setComboDraft] = useState<string[]>(comboInitial);
  const [comboBusy, setComboBusy] = useState(false);
  const [comboSaveErr, setComboSaveErr] = useState("");
  const comboOriginal: string[] = c.kind === "combo"
    ? Array.isArray(c.combo?.members) && c.combo.members.length
      ? c.combo.members
      : (c.config?.members ?? [])
    : [];
  const comboDirty = comboDraft.join("\u0000") !== comboOriginal.join("\u0000");
  const comboAvailable: ComboMemberOption[] = ((p.cards as Card[]) ?? [])
    .filter((x) => x.kind !== "combo" && x.egress_scope === "tunnel")
    .map((x) => ({ id: x.id, title: x.title, kind: x.kind, port: x.port, running: x.running }));

  async function saveComboMembers() {
    if (comboBusy || channelBusy) return;
    setComboBusy(true);
    setComboSaveErr("");
    try {
      const err = await p.onComboMembers(c.id, comboDraft);
      if (err) setComboSaveErr(String(err));
    } catch (e: any) {
      setComboSaveErr(String(e));
    } finally {
      setComboBusy(false);
    }
  }
  async function runVoiceProbe() {
    setVoiceBusy(true);
    setVoice(null);
    try {
      setVoice(await invoke("channel_voice_probe", { id: c.id }));
    } catch (e: any) {
      setVoice({ error: String(e) });
    } finally {
      setVoiceBusy(false);
    }
  }
  const dpiStopError = c.kind === "dpi" && !isLive && Boolean(c.dpi?.stop_error);
  const retryDpi = c.kind === "dpi" && c.enabled && !isLive && !dpiStopError;
  // Одна кнопка-тоггл (14.12.26): live или незавершённый stop → on=false,
  // иначе on=true. Второй кнопки «Отключить» больше нет.
  const enableAction = isLive || dpiStopError ? false : true;
  const dpiCounters = c.kind === "dpi" && c.dpi
    ? `workers=${c.dpi.pending_workers ?? 0}, lease TCP/UDP ${c.dpi.active_leases?.tcp ?? 0}/${c.dpi.active_leases?.udp ?? 0}`
    : "";
  const socksAddress = c.dpi?.socks_address || `socks5://127.0.0.1:${c.port}`;
  const liveSocksAddress = isLive && c.kind !== "dpi" && c.has_socks_port
    ? localSocksAddress(p.livePort ?? null)
    : null;
  // Стабильность (Этап 4): честный процент по пробам через сам канал.
  // До порога (≥20 проб и ≥1ч) показываем «наблюдаем», а не 100%.
  const st = c.stability;
  const ns = c.kind === "paid" ? c.node_stability : undefined;
  const nsWorst = ns?.worst ?? [];
  const nsUnstable = Number(ns?.unstable ?? nsWorst.length);
  const nsReady = Number(ns?.ready ?? 0);
  const nsMaxProbes = Number(ns?.max_probes ?? 0);
  const nsMinProbes = Number(ns?.min_probes ?? 15);
  const nsFailRate = Number(ns?.fail_rate_pct ?? 20);
  const nsConsecLimit = Number(ns?.consec_fail_limit ?? 5);
  const stProbeLabel = String(st?.probe_label || "YouTube/204");
  const fmtTs = (ts?: number) => {
    if (!ts) return "—";
    try { return new Date(ts * 1000).toLocaleString(); } catch { return String(ts); }
  };

  async function copyAddress(address: string) {
    try {
      await navigator.clipboard.writeText(address);
      setCopyResult("Адрес скопирован.");
    } catch {
      setCopyResult("Не удалось скопировать адрес; выдели его вручную.");
    }
  }

  return (
    <div className="bg-white p-5 rounded-xl shadow-sm border border-gray-100">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap">
          <CardIcon kind={c.kind} />
          <h3 className="font-bold text-gray-800">{c.title}</h3>
          <TestStatusIcons r={testResult} />
        </div>
        <div className="flex items-center gap-2">
          {testResult && !testRunning && (
            <button
              onClick={() => onRetest(c.id)}
              title="Перетестировать только этот канал"
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-gray-300 text-gray-500 hover:bg-gray-50 text-xs font-semibold"
            >
              <RotateCcw size={12} /> тест
            </button>
          )}
          <button
            onClick={() => onEnable(c.id, enableAction)}
            disabled={channelBusy || (!isLive && !dpiStopError && Boolean(missing))}
            title={
              isLive
                ? "Выключить канал"
                : dpiStopError
                  ? `Повторить остановку и освобождение занятых ресурсов (${dpiCounters})`
                  : retryDpi
                    ? "Повторить запуск DPI listener и scoped winws"
                    : missing
                      ? `Канал не готов: ${missing}`
                      : "Включить канал"
            }
            className={
              "inline-flex items-center gap-2 px-4 py-2 rounded-md font-bold text-sm transition-colors " +
              (isLive
                ? "border border-gray-300 text-gray-700 hover:bg-gray-50"
                : missing || channelBusy
                  ? "bg-gray-200 text-gray-400 cursor-not-allowed"
                  : "bg-sky-600 hover:bg-sky-700 text-white")
            }
          >
            {channelBusy ? <Loader2 size={14} className="animate-spin" /> : null}
            {isLive ? "Выключить" : dpiStopError ? "Повторить выключение" : "Включить"}
          </button>
        </div>
      </div>

      {!isLive && missing && (
        <p className="mt-2 text-sm text-amber-700">Не готов: {missing}</p>
      )}
      {isLive && p.liveNote && (
        <p className="mt-2 text-sm text-gray-600">{p.liveNote}</p>
      )}

      {c.has_socks_port && (
        <div className="mt-3 flex items-center gap-2 flex-wrap text-sm">
          <span className="text-gray-600">Порт канала:</span>
          <input
            type="number"
            min={1024}
            max={c.has_mihomo_api ? 65000 : 65535}
            value={p.portDraft[c.id] ?? String(c.port)}
            onChange={(e) => p.onPortDraft(c.id, e.target.value)}
            disabled={channelBusy}
            className="border rounded px-2 py-1 w-24"
          />
          {c.has_mihomo_api && <span className="text-gray-400 text-xs">API {c.api_port}</span>}
          <button
            onClick={() => p.onSavePort(c.id)}
            disabled={channelBusy}
            className="px-3 py-1 rounded border border-gray-300 text-gray-600 hover:bg-gray-50 text-xs font-semibold"
          >
            Сохранить
          </button>
          {isLive && c.has_mihomo_api && (
            <span className="text-xs text-gray-500">
              живой порт ядра: <b>{p.livePort ?? "?"}</b>
            </span>
          )}
          {p.portErr && (
            <span className="basis-full text-xs text-red-600 break-words">{p.portErr}</span>
          )}
        </div>
      )}

      {c.kind === "dpi" && st?.udp && (
        <div className="mt-1.5 flex items-center gap-1.5 text-xs text-gray-500">
          <span>UDP (STUN):</span>
          <StabilityCapsule
            st={st.udp}
            size="xs"
            title="UDP-ряд: STUN через живой DPI-пул, отдельно от TCP."
          />
        </div>
      )}

      {ns && (
        <div className="mt-2 rounded-lg border border-amber-200 bg-amber-50 text-xs">
          <button
            type="button"
            onClick={() => setNodeStabilityOpen((v) => !v)}
            aria-expanded={nodeStabilityOpen}
            title="Показать/скрыть статистику стабильности нод из пассивной history mihomo /proxies (отдельно от пробера канала YouTube/204)"
            className="w-full flex items-center gap-1.5 px-2 py-2 text-left text-amber-900 hover:bg-amber-100/60 rounded-lg"
          >
            {nodeStabilityOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            <span className="font-semibold text-amber-800">
              Стабильность нод за {ns.window_hours}ч
            </span>
            <span className="text-amber-900/80">
              · наблюдаемых {ns.nodes}
              {nsUnstable > 0 ? ` · нестабильных ${nsUnstable}` : ""}
              {ns.nodes > 0 && nsReady === 0
                ? ` · мало данных (макс. ${nsMaxProbes}/${nsMinProbes} проб)`
                : ""}
            </span>
          </button>
          {nodeStabilityOpen && (
            <div className="border-t border-amber-200 px-2 py-2 text-amber-900">
              <p className="text-[11px] text-amber-700">
                Пассивные проверки самого ядра mihomo (URL группы/провайдера), отдельно от
                пробера канала ({stProbeLabel}) и ручных проб «Проверить». «Активна сейчас» —
                текущая leaf-нода выбранного выхода; «в Авто»/«прямая нода» объясняют, где нода
                реально участвует.
              </p>
              {nsWorst.length > 0 ? (
                <>
                  <p className="mt-1 font-semibold text-amber-800">
                    Худшие нестабильные ноды
                    {nsUnstable > nsWorst.length ? ` (${nsWorst.length} из ${nsUnstable})` : ""}:
                  </p>
                  <ul className="mt-1 space-y-1">
                    {nsWorst.map((n) => {
                      const groups = Array.isArray(n.groups) ? n.groups : [];
                      return (
                        <li
                          key={n.node}
                          title={
                            `Сбоев ${n.fail} из ${n.probes}; подряд: ${n.consec_fail}; ` +
                            `последний ok: ${fmtTs(n.last_ok_ts)}; последний fail: ${fmtTs(n.last_fail_ts)}`
                          }
                        >
                          <span className="font-semibold">{n.node}</span>
                          {" — "}
                          {n.fail}/{n.probes} сбоев ({n.fail_rate}%)
                          {n.alive === false && (
                            <span className="ml-1 px-1.5 py-0 rounded bg-red-100 text-red-700 font-bold">не отвечает</span>
                          )}
                          <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
                            {n.is_active && (
                              <span className="px-1.5 py-0 rounded bg-green-100 text-green-700 font-bold">активна сейчас</span>
                            )}
                            {groups.map((g) => (
                              <span key={g} className="px-1.5 py-0 rounded bg-violet-100 text-violet-700">в «{g}»</span>
                            ))}
                            {n.in_auto && (
                              <span className="px-1.5 py-0 rounded bg-sky-100 text-sky-700">в Авто</span>
                            )}
                            {n.in_match_direct && (
                              <span className="px-1.5 py-0 rounded bg-emerald-100 text-emerald-700">прямая нода</span>
                            )}
                          </span>
                          {n.consec_fail > n.fail && (
                            <span className="text-amber-800">
                              {" "}· подряд: {n.consec_fail} (вкл. ранее 24ч)
                            </span>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </>
              ) : (
                <p className="mt-1">
                  {ns.nodes === 0
                    ? "Данных по нодам ещё нет: включи платный канал и подожди первые пробы mihomo."
                    : nsReady === 0
                      ? `Нестабильных нод нет, но пока мало данных: ни одна из ${ns.nodes} нод не набрала ${nsMinProbes} проб за ${ns.window_hours}ч (сейчас максимум ${nsMaxProbes}).`
                      : `Нестабильных нод нет: из ${ns.nodes} наблюдаемых у ${nsReady} достаточно проб, сбои в пределах нормы.`}
                </p>
              )}
              <p className="mt-1 text-amber-700">
                Порог: ≥{nsMinProbes} проб и (сбоев &gt;{nsFailRate}% или {nsConsecLimit} подряд).
                Источник: пассивные проверки ядра mihomo (/proxies), {String(ns.probe_label || "URL ядра")}.
                Ноды не исключаются автоматически — это информация, а не действие.
              </p>
            </div>
          )}
        </div>
      )}

      {liveSocksAddress && (
        <div className="mt-3 rounded-lg border border-gray-200 bg-gray-50 p-3 text-sm">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-gray-600">Адрес для подключения:</span>
            <code className="text-gray-900 select-all">127.0.0.1:{p.livePort}</code>
            <button
              onClick={() => copyAddress(liveSocksAddress)}
              title="Скопировать SOCKS5-адрес этого живого канала"
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-gray-300 text-gray-600 hover:bg-white text-xs"
            >
              <Copy size={12} /> Копировать
            </button>
          </div>
          {copyResult && <p className="mt-1 text-xs text-gray-500">{copyResult}</p>}
        </div>
      )}

      {c.kind === "dpi" && (
        <div className="mt-3 rounded-lg border border-gray-200 bg-gray-50 p-3 text-sm">
          <div className="flex items-center gap-2 flex-wrap">
            <code className="text-gray-900 select-all">{socksAddress}</code>
            <button
              onClick={() => copyAddress(socksAddress)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-gray-300 text-gray-600 hover:bg-white text-xs"
            >
              <Copy size={12} /> Копировать
            </button>
            <button
              onClick={() => p.onProbeDpi()}
              disabled={!isLive || p.dpiProbeBusy}
              title="NO_AUTH negotiation и удалённый TCP CONNECT через фактический bound listener. Это НЕ probe UDP, DPI wire path, Discord или геоблока."
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-gray-300 text-gray-600 hover:bg-white disabled:text-gray-400 text-xs"
            >
              {p.dpiProbeBusy ? <Loader2 size={12} className="animate-spin" /> : <FlaskConical size={12} />}
              TCP probe
            </button>
          </div>
          <p className="mt-1 text-xs text-gray-600">
            {c.dpi?.socks_address ? `Фактический listener: ${c.dpi.bound_port}` : `Listener не запущен; настроен порт ${c.port}`}.
            {c.dpi?.resolver ? ` Resolver: ${c.dpi.resolver}.` : ""}
          </p>
          <p className="mt-1 text-xs text-amber-700">
            DPI-listener, пул портов и перехват работают только пока открыт ProxyHydra.
            Процесс обхода (winws.exe / winws2.exe) переживает закрытие окна и усыновляется при следующем запуске.
          </p>
          <div className="mt-2 flex items-center gap-2 flex-wrap text-xs">
            <span className="text-gray-600">Цель TCP probe:</span>
            <input
              aria-label="Hostname или IPv4 для DPI TCP probe"
              value={p.dpiProbeTarget.host}
              onChange={(e) => p.onDpiProbeTarget("host", e.target.value)}
              disabled={!isLive || p.dpiProbeBusy}
              className="border rounded px-2 py-1 w-48 bg-white"
            />
            <input
              aria-label="TCP-порт для DPI probe"
              type="number"
              min={1}
              max={65535}
              value={p.dpiProbeTarget.port}
              onChange={(e) => p.onDpiProbeTarget("port", e.target.value)}
              disabled={!isLive || p.dpiProbeBusy}
              className="border rounded px-2 py-1 w-24 bg-white"
            />
          </div>
          <p className="mt-1 text-xs text-gray-600">
            Поддержаны TCP CONNECT и UDP ASSOCIATE (multi-remote, без фрагментации), только если клиент сам использует эти команды SOCKS5.
            Наличие адреса не добавляет UDP в Discord или другую программу без такой поддержки.
            Внешний IP не меняется, геоблоки не обходятся. Прозрачный перехват — отдельный экспериментальный режим.
          </p>
          {copyResult && <p className="mt-1 text-xs text-gray-500">{copyResult}</p>}
          {p.dpiProbe?.result && <p className="mt-1 text-xs text-green-700">{p.dpiProbe.result}</p>}
          {p.dpiProbe?.error && <p className="mt-1 text-xs text-red-700">TCP probe: {p.dpiProbe.error}</p>}
          {c.dpi?.last_error && (
            <p className="mt-2 text-xs text-red-700">
              {dpiStopError ? "Ошибка выключения DPI (обход не запущен, часть ресурсов ещё занята): "
                : isLive ? "Последняя ошибка конфигурации: " : "Ошибка DPI: "}{c.dpi.last_error}
            </p>
          )}
        </div>
      )}

      {c.kind === "combo" && (
        <div className="mt-3 rounded-lg border border-sky-200 bg-sky-50 p-3 text-sm">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <label className="text-xs text-gray-600 font-semibold">
              Участники комбо (порядок = приоритет failover, тащи за ⠿):
            </label>
            <button
              onClick={() => void saveComboMembers()}
              disabled={comboBusy || channelBusy || !comboDirty || comboDraft.length === 0}
              title="Сохранить порядок участников; живой listener обновляется без рестарта"
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-sky-600 hover:bg-sky-700 disabled:bg-gray-300 text-white text-xs font-semibold"
            >
              {comboBusy && <Loader2 size={12} className="animate-spin" />}
              Сохранить состав
            </button>
          </div>
          <div className="mt-2">
            <ComboMembersEditor
              members={comboDraft}
              available={comboAvailable}
              onChange={setComboDraft}
              disabled={comboBusy || channelBusy}
            />
          </div>
          {comboSaveErr && <p className="mt-1 text-xs text-red-600 break-words">{comboSaveErr}</p>}
          <p className="mt-1 text-xs text-gray-500">
            Сохранение применяет приоритет к живому listener'у сразу — без рестарта и разрыва активных сессий.
          </p>
        </div>
      )}

      <TypePanel p={p} />
      {isLive && (
        <div className="mt-3 rounded-lg border border-gray-200 bg-gray-50 p-3 text-xs text-gray-700">
          <button
            onClick={runVoiceProbe}
            disabled={voiceBusy}
            title="Пробы транспорта голоса Discord через живой канал: TCP gateway, STUN UDP, IP Discovery (если задан endpoint)"
            className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-gray-300 bg-white hover:bg-gray-50 disabled:text-gray-400 text-xs"
          >
            {voiceBusy ? <Loader2 size={12} className="animate-spin" /> : <Volume2 size={12} />}
            Проверить транспорт голоса (UDP)
          </button>
          {voice && (
            <div className="mt-2 space-y-0.5">
              {voice.error ? (
                <p className="text-red-700">{voice.error}</p>
              ) : (() => {
                const gateway = voice.gateway_tcp ?? voice.tcp;
                const stun = voice.neutral_stun ?? voice.stun;
                const ipd = voice.voice_udp_ipd ?? voice.ipd;
                const ws = voice.voice_ws_tcp;
                return (
                <>
                  <p>
                    <b>Итог:</b>{" "}
                    <span className={voice.overall === "failed" ? "text-red-700 font-semibold" : ""}>
                      {voice.overall ?? "—"}
                    </span>
                  </p>
                  <p>
                    <b>TCP gateway:</b>{" "}
                    {gateway?.ok ? `OK (${gateway?.rtt_ms} мс)` : `FAIL (${gateway?.error ?? "нет ответа"})`}
                    {" · "}
                    <b>WS TLS:</b>{" "}
                    {ws?.status === "probed"
                      ? (ws?.ok ? `OK (${ws?.rtt_ms} мс)` : `FAIL (${ws?.error ?? "нет ответа"})`)
                      : (ws?.status ?? "skipped")}
                    {" · "}
                    <b>STUN:</b> {stun?.received ?? 0}/{stun?.sent ?? 0} ({stun?.verdict ?? "—"})
                  </p>
                  <p>
                    <b>IP Discovery:</b>{" "}
                    {ipd?.status === "probed"
                      ? `${ipd?.received ?? 0}/${ipd?.sent ?? 0} (${ipd?.verdict ?? "—"})`
                      : "пропущено (нет voice_ipd_endpoint в config.json)"}
                  </p>
                </>
                );
              })()}
              {voice.udp_relay && voice.udp_relay.udp_running === false && (
                <p className="text-red-700">
                  UDP-релей перехвата не запущен — голос/QUIC не перехватываются
                  {voice.udp_relay.cause ? `: ${String(voice.udp_relay.cause)}` : ""}
                </p>
              )}
              {voice.note && <p className="text-amber-700">{String(voice.note)}</p>}
            </div>
          )}
        </div>
      )}
      {c.supports_intercept && <InterceptBlock p={p} />}
      {p.footer && (
        <div className="mt-4 pt-4 border-t border-gray-200">{p.footer}</div>
      )}
    </div>
  );
}
