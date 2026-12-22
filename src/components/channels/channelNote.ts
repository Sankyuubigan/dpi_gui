// Краткая строка живого туннеля. ch=null — нормальное временное состояние
// между независимыми опросами channel_status и channels_state, не исключение.
function isValidPort(port: unknown): port is number {
  return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}

/** Порт именно этой карточки, а не primary или настроенный порт до рестарта. */
export function channelRuntimePort(ch: any, channelId: string): number | null {
  const instances = Array.isArray(ch?.instances) ? ch.instances : [];
  const instance = instances.find((candidate: any) =>
    candidate?.id === channelId && candidate?.running === true
  );
  return isValidPort(instance?.port) ? instance.port : null;
}

export function localSocksAddress(port: number | null): string | null {
  return isValidPort(port) ? `socks5://127.0.0.1:${port}` : null;
}

// kind — тип канала (v2: у мульти-ячейки id может быть «wg-2», тип отдельно).
export function channelLiveNote(kind: string, ch: any): string | null {
  if (!ch) return null;
  if (kind === "dpi") return ch.dpi_note || "DPI-обход на уровне пакетов";
  if (kind === "wg") {
    const parts = ["транспорт WARP MASQUE → Proton WG", `выход ${(ch.reserve?.exit_cc || "?").toUpperCase()}`];
    if (ch.reserve?.guard_on) parts.push("гард 204×3 включён");
    if (typeof ch.reserve?.restarts === "number" && ch.reserve.restarts > 0) parts.push(`рестартов ${ch.reserve.restarts}`);
    if (ch.reserve?.last_error) parts.push(`ошибка: ${ch.reserve.last_error}`);
    return parts.join(" · ");
  }
  if (kind === "warp" || kind === "awg" || kind === "pawg" || kind === "psiphon") {
    if (ch.warp?.ok) {
      if (kind === "awg") return ch.warp.warp === "on" ? `туннель жив (AWG поверх WARP, выход ${ch.warp.loc || "?"})` : `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
      if (kind === "warp") return ch.warp.warp === "on" ? (ch.warp.loc === "RU" ? "туннель жив, но выход RU: варп гео не сменит" : `туннель жив (Cloudflare, выход ${ch.warp.loc || "?"})`) : `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
      if (ch.warp.loc && ch.warp.loc !== "RU") return `туннель жив (выход ${ch.warp.loc})${kind === "psiphon" ? " · медленный резерв" : ""}`;
      return `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
    }
    if (ch.warp?.checked_ts) return `туннель под вопросом: ${ch.warp.error || "проба не отвечала"}`;
    return "ждём первую trace-пробу…";
  }
  return null;
}
