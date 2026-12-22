/// Капсула стабильности канала — единый вид для карточки, списка и панели:
/// цветная pill с точкой-индикатором (зелёная ≥99.5%, янтарная ≥97%, красная
/// ниже). Пока данных мало (порог ≥20 проб и ≥1ч) — серая «наблюдаем N/20»,
/// без выдуманных процентов.
export type StabilityLike = {
  percent?: number;
  label?: string;
  sufficient?: boolean;
  probes?: number;
  ok?: number;
  fail?: number;
} | null | undefined;

export function stabilityTone(sufficient: boolean, percent: number): { pill: string; dot: string } {
  if (!sufficient) return { pill: "border-gray-200 bg-gray-100 text-gray-500", dot: "bg-gray-400" };
  if (percent >= 99.5) return { pill: "border-green-200 bg-green-50 text-green-700", dot: "bg-green-500" };
  if (percent >= 97) return { pill: "border-amber-200 bg-amber-50 text-amber-700", dot: "bg-amber-500" };
  return { pill: "border-red-200 bg-red-50 text-red-700", dot: "bg-red-500" };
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
  const sufficient = Boolean(st?.sufficient);
  const label = String(st?.label ?? "");
  const fail = Number(st?.fail ?? 0);
  const tone = stabilityTone(sufficient, percent);
  const sizeCls = size === "xs" ? "px-2 py-0 text-[11px]" : "px-2.5 py-0.5 text-xs";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-bold tabular-nums ${sizeCls} ${tone.pill}`}
      title={title}
    >
      <span className={`inline-block h-1.5 w-1.5 shrink-0 rounded-full ${tone.dot}`} />
      {sufficient ? (
        <>
          <span>{percent}%</span>
          {showLabel && label ? <span className="font-medium opacity-80">{label}</span> : null}
        </>
      ) : (
        <span>
          наблюдаем{probes > 0 ? `: ${probes}/20` : ""}
          {fail > 0 ? `, ошибок ${fail}` : ""}
        </span>
      )}
    </span>
  );
}
