// Краткая строка живого туннеля. ch=null — нормальное временное состояние
// между независимыми опросами channel_status и channels_state, не исключение.
export function channelLiveNote(id: string, ch: any): string | null {
  if (!ch) return null;
  if (id === "dpi") return ch.dpi_note || "DPI-обход на уровне пакетов";
  if (id === "wg") {
    const parts = ["транспорт WARP MASQUE → Proton WG", `выход ${(ch.reserve?.exit_cc || "?").toUpperCase()}`];
    if (ch.reserve?.guard_on) parts.push("гард 204×3 включён");
    if (typeof ch.reserve?.restarts === "number" && ch.reserve.restarts > 0) parts.push(`рестартов ${ch.reserve.restarts}`);
    if (ch.reserve?.last_error) parts.push(`ошибка: ${ch.reserve.last_error}`);
    return parts.join(" · ");
  }
  if (id === "warp" || id === "awg" || id === "pawg" || id === "psiphon") {
    if (ch.warp?.ok) {
      if (id === "awg") return ch.warp.warp === "on" ? `туннель жив (AWG поверх WARP, выход ${ch.warp.loc || "?"})` : `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
      if (id === "warp") return ch.warp.warp === "on" ? (ch.warp.loc === "RU" ? "туннель жив, но выход RU: варп гео не сменит" : `туннель жив (Cloudflare, выход ${ch.warp.loc || "?"})`) : `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
      if (ch.warp.loc && ch.warp.loc !== "RU") return `туннель жив (выход ${ch.warp.loc})${id === "psiphon" ? " · медленный резерв" : ""}`;
      return `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
    }
    if (ch.warp?.checked_ts) return `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
    return "ждём первую trace-пробу…";
  }
  return null;
}
