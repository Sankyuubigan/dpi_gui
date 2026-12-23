import { useEffect, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, ChevronRight, Loader2, RotateCcw, Search } from "lucide-react";
import { stabilityTierOf, type StabilityLike } from "./StabilityCapsule";

/// Выбор выхода платного канала: «⚡ Авто», группы-страны и отдельные ноды.
/// Источники метрик разведены: `сейчас` — разовая проба `paid_countries_health`
/// (X/Y живых · лучший пинг), `24ч` — пассивная история нод mihomo
/// (`node_stability`). Мёртвые группы не блокируются: клик разрешён, после
/// переключения показывается мягкое предупреждение, без confirm().

type HealthInfo = {
  best_ms?: number | null;
  alive?: boolean | null;
  alive_count?: number | null;
  total_count?: number | null;
  status?: string;
  error?: string | null;
  checked_at?: number | null;
};

function fmtAgo(unixSec?: number | null): string {
  if (!unixSec) return "";
  const sec = Math.max(0, Math.floor(Date.now() / 1000 - unixSec));
  if (sec < 60) return "только что";
  if (sec < 3600) return `${Math.floor(sec / 60)} мин назад`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} ч назад`;
  return `${Math.floor(sec / 86400)} дн назад`;
}

function checkedAtOf(health: Record<string, HealthInfo> | undefined): number {
  let max = 0;
  for (const h of Object.values(health || {})) {
    const ts = Number(h?.checked_at ?? 0);
    if (ts > max) max = ts;
  }
  return max;
}

function groupTone(c: any, h?: HealthInfo): string {
  const tier = stabilityTierOf(c?.stability as StabilityLike);
  if (h) {
    if (h.status === "error" || h.alive === null) return "bg-amber-500";
    if (h.alive === false || h.status === "dead") return "bg-red-500";
    if (tier === "unstable") return "bg-red-500";
    if (tier === "degraded" || tier === "minor_issues") return "bg-amber-500";
    return "bg-green-500";
  }
  if (tier === "unstable") return "bg-red-500";
  if (tier === "degraded" || tier === "minor_issues") return "bg-amber-500";
  if (tier === "stable_24h" || tier === "accumulating_ok") return "bg-green-500";
  return "bg-gray-400";
}

function nodeTone(alive: boolean | null | undefined, stab: any): string {
  if (alive === false) return "bg-red-500";
  if (stab?.unstable) return "bg-red-500";
  if (alive === true) return "bg-green-500";
  return "bg-gray-400";
}

function groupHealthText(h: HealthInfo | undefined, totalFallback: number): string {
  if (!h) return "не проверялась";
  if (h.status === "error" || h.alive === null) {
    return `ошибка проверки${h.error ? ` (${h.error})` : ""}`;
  }
  const aliveN = Number(h.alive_count ?? 0);
  const total = Number(h.total_count ?? totalFallback);
  if (h.alive === false || h.status === "dead" || aliveN === 0) {
    return `${aliveN}/${total} живых`;
  }
  return `${aliveN}/${total} живых · ${h.best_ms ?? "?"} мс`;
}

function groupStabilityText(stab: any): string {
  if (!stab || !stab.total) return "нет данных";
  const tier = String(stab.tier || "no_data");
  const total = Number(stab.total ?? 0);
  const rated = Number(stab.rated ?? 0);
  const healthy = Number(stab.healthy ?? 0);
  const unstable = Number(stab.unstable ?? 0);
  if (tier === "no_data" || rated === 0) return `мало данных (${rated}/${total})`;
  if (unstable > 0) return `⚠ ${unstable} сбоят (${healthy}/${total} ок)`;
  return `стаб: ${healthy}/${total} ок`;
}

function nodeStabilityText(stab: any): string {
  if (!stab) return "история ноды: нет данных";
  const minProbes = Number(stab.min_probes ?? 15);
  const probes = Number(stab.probes ?? 0);
  const fail = Number(stab.fail ?? 0);
  if (probes < minProbes) return `мало данных (${probes}/${minProbes})`;
  if (stab.unstable) return `⚠ ${fail}/${probes} сбоев`;
  return `ок (${fail}/${probes} сбоев)`;
}

function nodeStatusText(alive: boolean | null | undefined, stab: any): string {
  const aliveText = alive === false ? "не отвечает" : alive === true ? "отвечает" : "нет свежего статуса";
  return `${aliveText} · ${nodeStabilityText(stab)}`;
}

function directNodesOf(sel: any): any[] {
  const out = Array.isArray(sel?.direct_nodes) ? sel.direct_nodes.slice() : [];
  return out.sort((a: any, b: any) => {
    const rank = (n: any) => {
      const alive = n?.alive;
      const unstable = n?.stability?.unstable;
      if (alive === true && !unstable) return 0;
      if (alive === true) return 1;
      if (alive === false) return 3;
      return 2;
    };
    return rank(a) - rank(b) || String(a.name).localeCompare(String(b.name));
  });
}

function sortCountries(list: any[], health: Record<string, HealthInfo>): any[] {
  const rank = (c: any) => {
    const h = health[c.name];
    const tier = stabilityTierOf(c?.stability as StabilityLike);
    if (h && (h.status === "error" || h.alive === null)) return 2;
    if (h && (h.alive === false || h.status === "dead")) return 3;
    if (h && h.alive) {
      if (tier === "unstable" || tier === "degraded" || tier === "minor_issues") return 1;
      return 0;
    }
    return 2;
  };
  return list.slice().sort((a: any, b: any) => {
    const ra = rank(a);
    const rb = rank(b);
    if (ra !== rb) return ra - rb;
    const ha = health[a.name];
    const hb = health[b.name];
    if (ra === 0 || ra === 1) {
      const pa = Number(ha?.best_ms ?? 1e9);
      const pb = Number(hb?.best_ms ?? 1e9);
      if (pa !== pb) return pa - pb;
    }
    return String(a.name).localeCompare(String(b.name));
  });
}

function KindBadge({ kind }: { kind: "авто" | "группа" | "нода" }) {
  const cls = kind === "авто"
    ? "bg-sky-100 text-sky-700"
    : kind === "группа"
      ? "bg-violet-100 text-violet-700"
      : "bg-emerald-100 text-emerald-700";
  return <span className={`px-1.5 py-0 rounded text-[10px] font-bold uppercase ${cls}`}>{kind}</span>;
}

export default function ExitPicker({
  sel,
  health,
  busy,
  healthBusy,
  warn,
  onSelect,
  onHealth,
}: {
  sel: any;
  health: Record<string, HealthInfo>;
  busy: boolean;
  healthBusy: boolean;
  warn?: string;
  onSelect: (name: string) => void;
  onHealth: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [directOpen, setDirectOpen] = useState(false);
  const [hideDead, setHideDead] = useState(true);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const selected = String(sel?.selected || "");
  const kind = String(sel?.selected_kind || "empty");
  const kindLabel: "авто" | "группа" | "нода" =
    kind === "auto" ? "авто" : kind === "group" ? "группа" : "нода";
  const selectedHealth = selected ? health[selected] : undefined;
  const checkedAt = checkedAtOf(health);
  const countries = Array.isArray(sel?.countries) ? sel.countries : [];
  const directSorted = directNodesOf(sel);
  const sortedCountries = useMemo(
    () => sortCountries(countries, health),
    [sel?.countries, health],
  );

  const selectedCountry = countries.find((c: any) => c.name === selected);
  const selectedDirect = directSorted.find((n: any) => n.name === selected);
  let selectedStab: any = null;
  if (selectedCountry) selectedStab = selectedCountry.stability;
  else if (selectedDirect) selectedStab = selectedDirect.stability;
  else if (kind === "auto") selectedStab = sel?.auto_info?.stability;

  const selectedTone = selectedCountry
    ? groupTone(selectedCountry, selectedHealth)
    : selectedDirect
      ? nodeTone(selectedDirect.alive, selectedDirect.stability)
      : selectedHealth
        ? groupTone({ stability: selectedStab }, selectedHealth)
        : "bg-gray-400";

  const nodeStability = sel?.node_stability;
  const nodeVerdict = (() => {
    if (!sel?.node) return null;
    if (!nodeStability) return { text: "мало данных", cls: "bg-gray-100 text-gray-600" };
    const minProbes = Number(nodeStability.min_probes ?? 15);
    const probes = Number(nodeStability.probes ?? 0);
    if (nodeStability.unstable) {
      return {
        text: `⚠ ${nodeStability.fail}/${nodeStability.probes} сбоев`,
        cls: "bg-red-100 text-red-700",
      };
    }
    if (probes < minProbes) {
      return { text: "мало данных", cls: "bg-gray-100 text-gray-600" };
    }
    return { text: "жива", cls: "bg-green-100 text-green-700" };
  })();

  const autoNodeUnstable =
    kind === "auto" && Boolean(nodeStability?.unstable) && Boolean(sel?.node);
  const q = query.trim().toLowerCase();
  const filteredCountries = q
    ? sortedCountries.filter((c: any) => String(c.name).toLowerCase().includes(q))
    : sortedCountries;
  const extra = sel?.extra;
  const extraVisible = extra && (!q || String(extra.name || "").toLowerCase().includes(q));
  const filteredDirect = directSorted.filter((n: any) => {
    if (q && !String(n.name).toLowerCase().includes(q)) return false;
    if (hideDead && n.alive === false) return false;
    return true;
  });
  const showDirect = directOpen || Boolean(q);
  const autoName = String(sel?.auto_info?.name || sel?.auto || "");
  const autoInfo = sel?.auto_info;
  const autoHealth = autoName ? health[autoName] : undefined;
  const autoVisible = Boolean(autoName) && (!q || autoName.toLowerCase().includes(q));

  const pick = (name: string) => {
    if (!name || busy) return;
    onSelect(name);
    setOpen(false);
  };

  return (
    <div className="min-w-0 flex-1" ref={wrapRef}>
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative min-w-[240px] max-w-[420px] flex-1">
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            disabled={busy}
            title="Выбрать выход: авто-группа, страна-группа или отдельная нода"
            className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-md border border-sky-300 bg-white text-left text-sm text-gray-800 hover:bg-sky-50 disabled:opacity-60"
          >
            <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${selectedTone}`} />
            <KindBadge kind={kindLabel} />
            <span className="min-w-0 flex-1 truncate font-semibold">
              {selected || "— выбери выход —"}
            </span>
            {selectedHealth?.alive && (
              <span className="shrink-0 text-xs text-gray-500 tabular-nums">
                {selectedHealth.best_ms ?? "?"} мс
              </span>
            )}
            {selectedHealth && selectedHealth.alive !== true && (
              <span className="shrink-0 text-xs text-amber-700">
                {selectedHealth.status === "error" ? "ошибка" : "0 живых"}
              </span>
            )}
            <span className="shrink-0 text-[11px] text-gray-400">
              {checkedAt ? `проверено ${fmtAgo(checkedAt)}` : "не проверялась"}
            </span>
            {open ? <ChevronDown size={14} className="shrink-0 text-gray-500" /> : <ChevronRight size={14} className="shrink-0 text-gray-500" />}
          </button>

          {open && (
            <div className="absolute left-0 right-0 z-30 mt-1 w-[min(460px,calc(100vw-48px))] max-w-[460px] rounded-lg border border-gray-200 bg-white shadow-xl">
              <div className="p-2 border-b border-gray-100">
                <div className="flex items-center gap-1.5 px-2 py-1 rounded border border-gray-200 bg-gray-50">
                  <Search size={13} className="text-gray-400 shrink-0" />
                  <input
                    autoFocus
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Поиск страны или ноды…"
                    className="flex-1 min-w-0 bg-transparent text-xs outline-none"
                  />
                </div>
              </div>
              <div className="max-h-[380px] overflow-y-auto p-1.5 text-xs">
                {autoVisible && (
                  <>
                    <div className="px-1.5 pt-1 pb-1 text-[11px] font-bold uppercase tracking-wide text-gray-400">
                      ⚡ Авто
                    </div>
                    <button
                      type="button"
                      onClick={() => pick(autoName)}
                      className={
                        "w-full text-left px-2 py-1.5 rounded-md hover:bg-sky-50 flex items-start gap-2 " +
                        (selected === autoName ? "bg-sky-50" : "")
                      }
                    >
                      <span className={`mt-1 inline-block h-2 w-2 shrink-0 rounded-full ${groupTone({ stability: autoInfo?.stability }, autoHealth)}`} />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-gray-800">{autoName}</span>
                          <KindBadge kind="авто" />
                          {selected === autoName && <Check size={12} className="text-sky-600" />}
                        </span>
                        <span className="block text-gray-600">
                          сейчас: {groupHealthText(autoHealth, Number(autoInfo?.member_count ?? 0))}
                          {sel?.node ? ` · узел: ${sel.node}` : ""}
                        </span>
                        <span className="block text-gray-500">
                          24ч: {groupStabilityText(autoInfo?.stability)}
                          {autoInfo?.member_count ? ` · членов ${autoInfo.member_count}` : ""}
                        </span>
                      </span>
                    </button>
                  </>
                )}

                <div className="px-1.5 pt-2 pb-1 text-[11px] font-bold uppercase tracking-wide text-gray-400">
                  Страны / группы (авто-резерв внутри)
                </div>
                {extraVisible && (
                  <button
                    type="button"
                    onClick={() => pick(String(extra.name))}
                    className="w-full text-left px-2 py-1.5 rounded-md hover:bg-sky-50 flex items-start gap-2"
                  >
                    <span className="mt-1 inline-block h-2 w-2 shrink-0 rounded-full bg-gray-400" />
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-semibold text-gray-800">{extra.name}</span>
                        <KindBadge kind="нода" />
                      </span>
                      <span className="block text-gray-500">текущий выход вне списка групп</span>
                    </span>
                  </button>
                )}
                {filteredCountries.length === 0 && !extraVisible && (
                  <div className="px-2 py-2 text-gray-400">Ничего не найдено</div>
                )}
                {filteredCountries.map((c: any) => {
                  const h = health[c.name];
                  const isSel = selected === c.name;
                  return (
                    <button
                      key={c.name}
                      type="button"
                      onClick={() => pick(c.name)}
                      className={
                        "w-full text-left px-2 py-1.5 rounded-md hover:bg-sky-50 flex items-start gap-2 " +
                        (isSel ? "bg-sky-50" : "")
                      }
                    >
                      <span className={`mt-1 inline-block h-2 w-2 shrink-0 rounded-full ${groupTone(c, h)}`} />
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-gray-800 break-words">{c.name}</span>
                          <KindBadge kind="группа" />
                          <span className="text-[10px] text-gray-400">{c.type || "группа"}</span>
                          {isSel && <Check size={12} className="text-sky-600" />}
                        </span>
                        <span className="block text-gray-600">
                          сейчас: {groupHealthText(h, Number(c.member_count ?? 0))}
                        </span>
                        <span className="block text-gray-500">
                          24ч: {groupStabilityText(c.stability)}
                        </span>
                      </span>
                    </button>
                  );
                })}

                <div className="mt-2 border-t border-gray-100 pt-1">
                  <button
                    type="button"
                    onClick={() => setDirectOpen((v) => !v)}
                    className="w-full flex items-center gap-1.5 px-1.5 py-1 text-[11px] font-bold uppercase tracking-wide text-gray-500 hover:text-gray-700"
                  >
                    {showDirect ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                    Отдельные ноды ({filteredDirect.length})
                  </button>
                  {showDirect && (
                    <>
                      <label className="flex items-center gap-1.5 px-2 py-1 text-[11px] text-gray-600 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={hideDead}
                          onChange={(e) => setHideDead(e.target.checked)}
                        />
                        скрыть мёртвые
                      </label>
                      {filteredDirect.length === 0 && (
                        <div className="px-2 py-1.5 text-gray-400">
                          {directSorted.length === 0 ? "В профиле нет отдельных нод" : "Ничего не найдено"}
                        </div>
                      )}
                      {filteredDirect.map((n: any) => {
                        const isSel = selected === n.name;
                        const stab = n.stability;
                        return (
                          <button
                            key={n.name}
                            type="button"
                            onClick={() => pick(n.name)}
                            className={
                              "w-full text-left px-2 py-1.5 rounded-md hover:bg-sky-50 flex items-start gap-2 " +
                              (isSel ? "bg-sky-50" : "")
                            }
                          >
                            <span className={`mt-1 inline-block h-2 w-2 shrink-0 rounded-full ${nodeTone(n.alive, stab)}`} />
                            <span className="min-w-0 flex-1">
                              <span className="flex items-center gap-1.5 flex-wrap">
                                <span className="font-semibold text-gray-800 break-words">{n.name}</span>
                                <KindBadge kind="нода" />
                                <span className="text-[10px] text-gray-400">{n.type || "нода"}</span>
                                {isSel && <Check size={12} className="text-sky-600" />}
                              </span>
                              <span className="block text-gray-600">
                                {nodeStatusText(n.alive, stab)}
                                {stab?.consec_fail > stab?.fail
                                  ? ` · подряд: ${stab.consec_fail} (вкл. ранее 24ч)`
                                  : ""}
                              </span>
                            </span>
                          </button>
                        );
                      })}
                    </>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>

        {sel?.node && (
          <div className="flex items-center gap-1.5 text-xs text-gray-700 min-w-0">
            <span className="text-gray-500">сейчас:</span>
            <span className="font-semibold truncate max-w-[260px]" title={String(sel.node)}>
              {sel.node}
            </span>
            {nodeVerdict && (
              <span className={`px-1.5 py-0 rounded font-bold ${nodeVerdict.cls}`}>
                {nodeVerdict.text}
              </span>
            )}
          </div>
        )}

        <button
          type="button"
          onClick={onHealth}
          disabled={healthBusy || busy}
          title="Живые пробы групп: /group/{name}/delay с expected=204 (YouTube/204). Пинг — лучшая нода группы"
          className="ml-auto inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-sky-300 text-sky-800 font-semibold hover:bg-sky-100 disabled:opacity-60"
        >
          {healthBusy ? <Loader2 size={12} className="animate-spin" /> : <RotateCcw size={12} />}
          Проверить
        </button>
      </div>

      {autoNodeUnstable && (
        <p className="mt-1.5 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-xs text-amber-900">
          Авто выбрало нестабильную ноду <b>{sel.node}</b> ({Number(nodeStability?.fail ?? 0)}/{Number(nodeStability?.probes ?? 0)} сбоев за 24ч).
          Если сайты тупят — выбери страну вручную.
        </p>
      )}
      {warn && (
        <p className="mt-1.5 rounded border border-amber-300 bg-amber-50 px-2 py-1 text-xs text-amber-900">
          {warn}
        </p>
      )}
      <p className="mt-1 text-[11px] text-sky-900/70">
        Страна — группа нод; конкретную живую ноду внутри ядра держит fallback/url-test.
        «сейчас» — разовая проба <b>{String(sel?.probe_label || "YouTube/204")}</b> (X/Y живых, лучший пинг группы);
        «24ч» — пассивные проверки нод ядром mihomo. «⚡ Авто» — ядро само меняет страну по скорости.
        Проверено: {checkedAt ? fmtAgo(checkedAt) : "ещё не проверялось"}.
      </p>
    </div>
  );
}
