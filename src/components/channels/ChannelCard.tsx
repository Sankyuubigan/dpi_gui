import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Globe, KeyRound, Shield, Cloud, Radio, Loader2, CheckCircle2, RotateCcw, Copy, FlaskConical, Volume2,
} from "lucide-react";
import TypePanel, { InterceptBlock } from "./Panels";
import { TestStatusIcons } from "./TestIcons";
import { localSocksAddress } from "./channelNote";

export type Card = {
  id: string;
  title: string;
  kind: string;
  has_socks_port: boolean;
  has_mihomo_api: boolean;
  supports_pac: boolean;
  supports_intercept: boolean;
  needs: string;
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
  config?: { paid_profile?: string; wg_creds?: string };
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
    last_error: string;
    last_fail_ts: number;
    source: string;
    // DPI: второй ряд — UDP STUN через живой DPI-пул (раздельные TCP/UDP).
    udp?: {
      percent: number;
      ok: number;
      fail: number;
      probes: number;
      covered_hours: number;
      sufficient: boolean;
      label: string;
      last_error: string;
    };
  };
  // Стабильность нод (Этап 5, paid): худшие ноды по history mihomo /proxies.
  node_stability?: {
    window_hours: number;
    nodes: number;
    worst: {
      node: string;
      probes: number;
      fail: number;
      fail_rate: number;
      consec_fail: number;
      label: string;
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
  const { card, isLive, isDead, channelBusy, missing, testResult, testRunning, onEnable, onRetest } = p;
  const c: Card = card;
  const [copyResult, setCopyResult] = useState("");
  const [voiceBusy, setVoiceBusy] = useState(false);
  const [voice, setVoice] = useState<any>(null);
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
  const experimental = c.kind !== "paid";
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
  const stProbes = Number(st?.probes ?? 0);
  const stPercent = Number(st?.percent ?? 0);
  const stFail = Number(st?.fail ?? 0);
  const stSufficient = Boolean(st?.sufficient);
  const stLabel = String(st?.label ?? "");
  const stBadgeClass = !stSufficient
    ? "bg-gray-100 text-gray-500"
    : stPercent >= 99.5
      ? "bg-green-100 text-green-700"
      : stPercent >= 97
        ? "bg-amber-100 text-amber-700"
        : "bg-red-100 text-red-700";
  const stTitle = stProbes > 0
    ? `Проб за ${st?.window_hours ?? 24}ч: ${stProbes} (успешных ${st?.ok ?? 0}, сбоев ${stFail}); ` +
      `покрытие ${st?.covered_hours ?? 0}ч.` +
      (st?.last_error ? ` Последняя ошибка: ${st.last_error}.` : "") +
      (st?.source === "prober"
        ? " Источник: собственный пробер канала (1/мин, целевой хост redirector.googlevideo.com/generate_204)."
        : " Источник: гард канала.") +
      (stSufficient ? "" : " Для вердикта нужно ≥20 проб и ≥1ч наблюдения.")
    : "Проб ещё нет: включи канал — стабильность начнёт считаться по пробам 1/мин.";
  const stBadgeText = stProbes === 0
    ? "наблюдаем: 0 проб"
    : stSufficient
      ? `${stPercent}% · ${stLabel}`
      : `наблюдаем: ${stProbes}/20 проб${stFail > 0 ? `, ошибок ${stFail}` : ""}`;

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
          {c.multi && c.type_title && (
            <span className="px-2 py-0.5 rounded bg-gray-100 text-gray-600 text-xs font-semibold">
              {c.type_title}
            </span>
          )}
          <span
            className={
              "inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold " +
              (isLive
                ? "bg-green-100 text-green-700"
                : isDead || retryDpi
                  ? "bg-amber-100 text-amber-700"
                  : "bg-gray-100 text-gray-500")
            }
          >
            {isLive && <CheckCircle2 size={12} />}
            {isLive
              ? "ВКЛЮЧЁН"
              : dpiStopError
                ? "ОШИБКА ВЫКЛЮЧЕНИЯ"
                : isDead
                  ? "ОШИБКА ЗАПУСКА"
                  : retryDpi
                    ? "НЕ ЗАПУЩЕН"
                    : "ВЫКЛЮЧЕН"}
          </span>
          {(experimental || stProbes > 0) && (
            <span
              className={"inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold " + stBadgeClass}
              title={stTitle}
            >
              {stBadgeText}
            </span>
          )}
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
          <span className="text-xs text-gray-500 basis-full">
            {c.kind === "dpi" && isLive
              ? "Включённый DPI сразу проверяет и применяет новый порт; старые SOCKS-сессии при смене порта закрываются. Ошибка bind сохраняет прежний рабочий listener."
              : "Порт применяется при включении канала."} Порт не должен совпадать с listener,
            API другого канала или служебными диапазонами DPI — сохранение проверит конфликты.
          </span>
          {p.portErr && (
            <span className="basis-full text-xs text-red-600 break-words">{p.portErr}</span>
          )}
        </div>
      )}

      {c.kind === "dpi" && st?.udp && (
        <p className="mt-1 text-xs text-gray-500" title="UDP-ряд: STUN через живой DPI-пул, отдельно от TCP.">
          UDP (STUN): {Number(st.udp.probes ?? 0) === 0
            ? "наблюдаем: 0 проб"
            : st.udp.sufficient
              ? `${st.udp.percent}% · ${st.udp.label}`
              : `наблюдаем: ${st.udp.probes}/20 проб${st.udp.fail > 0 ? `, ошибок ${st.udp.fail}` : ""}`}
        </p>
      )}

      {c.kind === "paid" && c.node_stability && (c.node_stability.worst?.length ?? 0) > 0 && (
        <div className="mt-2 rounded-lg border border-amber-200 bg-amber-50 p-2 text-xs">
          <p className="font-semibold text-amber-800">
            Нестабильные ноды за {c.node_stability.window_hours}ч (из {c.node_stability.nodes} наблюдаемых):
          </p>
          <ul className="mt-1 space-y-0.5 text-amber-900">
            {c.node_stability.worst.map((n) => (
              <li key={n.node} title={`Сбоев ${n.fail} из ${n.probes}; подряд в конце серии: ${n.consec_fail}`}>
                {n.node} — {n.fail}/{n.probes} сбоев ({n.fail_rate}%)
              </li>
            ))}
          </ul>
          <p className="mt-1 text-amber-700">
            Источник: history проб самого ядра mihomo (/proxies). Ноды не исключаются автоматически —
            это информация, а не действие.
          </p>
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
          <p className="mt-1 text-xs text-gray-600">SOCKS5 · фактический mixed listener этого канала.</p>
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
              ) : (
                <>
                  <p>
                    <b>TCP gateway:</b>{" "}
                    {voice.tcp?.ok ? `OK (${voice.tcp?.rtt_ms} мс)` : `FAIL (${voice.tcp?.error ?? "нет ответа"})`}
                    {" · "}
                    <b>STUN:</b> {voice.stun?.received ?? 0}/{voice.stun?.sent ?? 0} ({voice.stun?.verdict ?? "—"})
                  </p>
                  <p>
                    <b>IP Discovery:</b>{" "}
                    {voice.ipd?.status === "probed"
                      ? `${voice.ipd?.received ?? 0}/${voice.ipd?.sent ?? 0} (${voice.ipd?.verdict ?? "—"})`
                      : "пропущено (нет voice_ipd_endpoint в config.json)"}
                  </p>
                </>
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
