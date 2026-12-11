import {
  Globe, KeyRound, Shield, Cloud, Radio, Loader2, CheckCircle2, RotateCcw,
} from "lucide-react";
import TypePanel, { InterceptBlock } from "./Panels";
import { TestStatusIcons } from "./TestIcons";

export type Card = {
  id: string;
  title: string;
  kind: string;
  has_port: boolean;
  needs: string;
  port: number;
  api_port: number;
  enabled: boolean;
  running: boolean;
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

/** Карточка канала: постоянная (тип нельзя создать/удалить), тумблер вкл/выкл,
 *  порт (если прокси), панель своего типа и перехват программ.
 *  Все данные/действия — в одном объекте `p` (см. ChannelTab). */
export default function ChannelCard({ p }: { p: any }) {
  const { card, isLive, isDead, channelBusy, missing, testResult, testRunning, onEnable, onRetest } = p;
  const c: Card = card;
  // §9: платный канал — единственный со подтверждённой стабильностью.
  const experimental = c.kind !== "paid" && c.kind !== "dpi";
  return (
    <div className="bg-white p-5 rounded-xl shadow-sm border border-gray-100">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap">
          <CardIcon kind={c.kind} />
          <h3 className="font-bold text-gray-800">{c.title}</h3>
          <span
            className={
              "inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-bold " +
              (isLive
                ? "bg-green-100 text-green-700"
                : isDead
                  ? "bg-amber-100 text-amber-700"
                  : "bg-gray-100 text-gray-500")
            }
          >
            {isLive && <CheckCircle2 size={12} />}
            {isLive ? "ВКЛЮЧЁН" : isDead ? "ПРОЦЕСС МЁРТВ" : "ВЫКЛЮЧЕН"}
          </span>
          {experimental && (
            <span
              className="text-xs text-amber-600"
              title="Канал ещё не прошёл суточную проверку стабильности (§9) — резерв, не решение"
            >
              ⚠ стабильность не подтверждена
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
            onClick={() => onEnable(c.id, !isLive)}
            disabled={channelBusy || (!isLive && Boolean(missing))}
            title={
              isLive
                ? "Выключить канал"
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
            {isLive ? "Выключить" : "Включить"}
          </button>
        </div>
      </div>

      {!isLive && missing && (
        <p className="mt-2 text-sm text-amber-700">Не готов: {missing}</p>
      )}
      {isLive && p.liveNote && (
        <p className="mt-2 text-sm text-gray-600">{p.liveNote}</p>
      )}

      {c.has_port && (
        <div className="mt-3 flex items-center gap-2 flex-wrap text-sm">
          <span className="text-gray-600">Порт канала:</span>
          <input
            type="number"
            min={1024}
            max={65000}
            value={p.portDraft[c.id] ?? String(c.port)}
            onChange={(e) => p.onPortDraft(c.id, e.target.value)}
            className="border rounded px-2 py-1 w-24"
          />
          <span className="text-gray-400 text-xs">API {c.api_port}</span>
          <button
            onClick={() => p.onSavePort(c.id)}
            className="px-3 py-1 rounded border border-gray-300 text-gray-600 hover:bg-gray-50 text-xs font-semibold"
          >
            Сохранить
          </button>
          {isLive && (
            <span className="text-xs text-gray-500">
              живой порт ядра: <b>{p.livePort ?? "?"}</b>
            </span>
          )}
          <span className="text-xs text-gray-500 basis-full">
            Порт применяется при включении канала: если канал уже включён — выключи и включи
            заново. Порт не должен совпадать с портом другого канала — сохранение это проверит.
          </span>
        </div>
      )}

      <TypePanel p={p} />
      {(c.has_port || c.id === "dpi") && <InterceptBlock p={p} />}
    </div>
  );
}
