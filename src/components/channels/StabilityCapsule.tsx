/// Капсула стабильности канала — единый вид для карточки и списка.
/// Цвет и подпись определяются ТОЛЬКО тиром с бэкенда (`metrics_contract`),
/// локальных порогов здесь нет: 100% за 2ч — это `accumulating_ok` (мягкий
/// синий), а не зелёный «стабилен (24ч)» и не «редкие сбои».
export type StabilityLike = {
  percent?: number;
  label?: string;
  sufficient?: boolean;
  probes?: number;
  ok?: number;
  fail?: number;
  tier?: string;
  min_probes?: number;
  covered_hours?: number;
  window_hours?: number;
  stable_covered_hours?: number;
} | null | undefined;

export function stabilityTierOf(st: StabilityLike): string {
  const tier = String(st?.tier ?? "");
  if (tier) return tier;
  // Совместимость со старым ответом без tier: только по подписи бэкенда.
  const label = String(st?.label ?? "");
  if (label.startsWith("стабилен")) return "stable_24h";
  if (label.startsWith("пока ок")) return "accumulating_ok";
  if (label.startsWith("редкие")) return "minor_issues";
  if (label === "сбои") return "degraded";
  if (label === "нестабилен") return "unstable";
  return "observing";
}

export function stabilityTone(tier: string): { pill: string; dot: string } {
  switch (tier) {
    case "stable_24h":
      return { pill: "border-green-200 bg-green-50 text-green-700", dot: "bg-green-500" };
    case "accumulating_ok":
      return { pill: "border-sky-200 bg-sky-50 text-sky-700", dot: "bg-sky-500" };
    case "minor_issues":
    case "degraded":
      return { pill: "border-amber-200 bg-amber-50 text-amber-700", dot: "bg-amber-500" };
    case "unstable":
      return { pill: "border-red-200 bg-red-50 text-red-700", dot: "bg-red-500" };
    case "observing":
    default:
      return { pill: "border-gray-200 bg-gray-100 text-gray-500", dot: "bg-gray-400" };
  }
}

/// Полный хинт стабильности канала для наведения мыши (данные пробера/гарда).
export function stabilityTitle(st: any, fallbackProbeLabel = "YouTube/204"): string {
  const probes = Number(st?.probes ?? 0);
  const fail = Number(st?.fail ?? 0);
  const sufficient = Boolean(st?.sufficient);
  const probeLabel = String(st?.probe_label || fallbackProbeLabel);
  const probeUrl = String(st?.probe_url || "redirector.googlevideo.com/generate_204");
  const minProbes = Number(st?.min_probes ?? 20);
  if (!(probes > 0)) {
    return "Проб ещё нет: включи канал — стабильность начнёт считаться по пробам 1/мин.";
  }
  return `Проб за ${st?.window_hours ?? 24}ч: ${probes} (успешных ${st?.ok ?? 0}, сбоев ${fail}); ` +
    `покрытие ${st?.covered_hours ?? 0}ч; вердикт: ${st?.label || "наблюдаем"}.` +
    (st?.last_error ? ` Последняя ошибка: ${st.last_error}.` : "") +
    (st?.source === "prober"
      ? ` Источник: собственный пробер канала (1/мин, ${probeLabel}: ${probeUrl}).`
      : " Источник: гард канала.") +
    (sufficient ? "" : ` Для вердикта нужно ≥${minProbes} проб и ≥1ч наблюдения.`);
}

export default function StabilityCapsule({
  st,
  size = "sm",
  showLabel = true,
  title,
}: {
  st: StabilityLike;
  size?: "xs" | "sm";
  showLabel?: boolean;
  title?: string;
}) {
  const probes = Number(st?.probes ?? 0);
  const percent = Number(st?.percent ?? 0);
  const fail = Number(st?.fail ?? 0);
  const minProbes = Number(st?.min_probes ?? 20);
  const tier = stabilityTierOf(st);
  const label = String(st?.label ?? "");
  const tone = stabilityTone(tier);
  const sizeCls = size === "xs" ? "px-2 py-0 text-[11px]" : "px-2.5 py-0.5 text-xs";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-bold tabular-nums ${sizeCls} ${tone.pill}`}
      title={title}
    >
      <span className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${tone.dot}`} />
      {tier === "observing" ? (
        <span>
          наблюдаем{probes > 0 ? `: ${probes}/${minProbes}` : ""}
          {fail > 0 ? `, ошибок ${fail}` : ""}
        </span>
      ) : (
        <>
          <span>{percent}%</span>
          {showLabel && label ? <span className="font-medium opacity-80">{label}</span> : null}
        </>
      )}
    </span>
  );
}
