import {
  Loader2, Plus, Trash2, FileUp, KeyRound, RotateCcw, Cloud, Shield, Radio,
  Link2, RefreshCw,
} from "lucide-react";

/** Панели, специфичные для ТИПА канала (редизайн 08.12.26).
 *  Всё состояние/действия приходят сверху одним объектом `p` (CardCtx):
 *  панель — чистая разметка, решения принимает ChannelTab. */
export default function TypePanel({ p }: { p: any }) {
  const panel = (() => {
    switch (p.card.kind) {
      case "paid": return <PaidPanel p={p} />;
      case "dpi": return <DpiPanel p={p} />;
      case "wg": return <WgPanel p={p} />;
      case "warp": return <WarpPanel p={p} />;
      case "awg": return <AwgPanel p={p} />;
      case "pawg": return <PawgPanel p={p} />;
      case "psiphon": return <PsiphonPanel p={p} />;
      default: return null;
    }
  })();
  return (
    <>
      {panel}
      <StabilityLine p={p} />
    </>
  );
}

/** Строка стабильности (Этап 4): пробы/сбои/последняя ошибка из карточки.
 *  Процент — доля УСПЕШНЫХ ПРОБ через сам канал, не «доля запросов юзера». */
function StabilityLine({ p }: { p: any }) {
  const st = p.card?.stability;
  const probes = Number(st?.probes ?? 0);
  if (probes <= 0) return null;
  const percent = Number(st?.percent ?? 0);
  const sufficient = Boolean(st?.sufficient);
  const cls = !sufficient
    ? "text-gray-600"
    : percent >= 99.5
      ? "text-green-700"
      : percent >= 97
        ? "text-amber-700"
        : "text-red-600";
  const source = st?.source === "prober"
    ? "собственный пробер канала (1/мин)"
    : "гард канала";
  return (
    <p className={"mt-2 text-xs " + cls}>
      Стабильность: <b>{percent}%</b> — проб {probes} (успешных {st?.ok ?? 0}, сбоев {st?.fail ?? 0}) за {st?.window_hours ?? 24}ч,
      покрытие {st?.covered_hours ?? 0}ч; источник: {source}.
      {!sufficient && " Данных мало для вердикта (нужно ≥20 проб и ≥1ч наблюдения)."}
      {st?.last_error ? ` Последняя ошибка: ${st.last_error}.` : ""}
      {p.card?.kind === "dpi" && " DPI: только TCP через SOCKS-порт ячейки; UDP/QUIC-стабильность не измеряется."}
    </p>
  );
}

/** Платный канал: профиль подписки (.yaml), страна выхода, живые пробы стран. */
function PaidPanel({ p }: { p: any }) {
  const {
    card, registry, listBusy, paidSel, paidSelBusy, paidHealth, paidHealthBusy,
    paidCountriesSorted, onPaidProfile, onAddYaml, onDeleteEntry, onPaidCountry, onPaidHealth,
    onAddSubscription, onRefreshSubscription, onRefreshRestartSubscription,
    subUrl, onSubUrl, subBusy, subError,
  } = p;
  // Legacy-записи платного реестра (миграция paid_source) могут не иметь type:
  // платность определяется именем файла, как в paid_names_canonicalize.
  const yaml = ((registry?.profiles || []) as any[]).filter(
    (e) => e.type === "yaml"
      || (typeof e.file === "string" && !e.file.startsWith("__") && /\.ya?ml$/i.test(e.file)),
  );
  const boundProfile = card?.config?.paid_profile || "";
  const selected = yaml.find((e) => e.file === boundProfile);
  return (
    <div className="mt-3 border border-sky-200 bg-sky-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-semibold text-sky-800">Профиль подписки:</span>
        <select
          value={boundProfile}
          onChange={(e) => onPaidProfile(e.target.value)}
          disabled={listBusy}
          title="Какой .yaml-профиль привязан к этой ячейке канала"
          className="border border-sky-300 rounded-md px-2 py-1 bg-white text-gray-800 max-w-[280px]"
        >
          <option value="">— не выбран —</option>
          {yaml.map((e) => (
            <option key={e.file} value={e.file}>{e.name}</option>
          ))}
        </select>
        <button
          onClick={onAddYaml}
          disabled={listBusy}
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-sky-600 hover:bg-sky-700 disabled:bg-gray-300 text-white font-semibold"
        >
          {listBusy ? <Loader2 size={12} className="animate-spin" /> : <Plus size={12} />}
          Добавить .yaml
        </button>
        {selected && (
          <button
            onClick={() => onDeleteEntry(selected)}
            disabled={listBusy}
            title="Удалить профиль и его файл с диска"
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-red-200 text-red-500 hover:bg-red-50 font-semibold"
          >
            <Trash2 size={12} /> Удалить профиль
          </button>
        )}
      </div>

      <div className="mt-2 flex items-center gap-2 flex-wrap">
        <input
          type="text"
          value={subUrl || ""}
          onChange={(e) => onSubUrl(e.target.value)}
          placeholder="https://…, happ://crypt… или vless://… (одиночный URI)"
          disabled={subBusy || listBusy}
          title="Ссылка подписки: https://…, happ://add/…, зашифрованная happ://crypt… (base64-список URI), готовый YAML mihomo или одиночный proxy-URI (vless/vmess/trojan/ss/hysteria2/tuic) — URI принимается без сети"
          className="flex-1 min-w-[240px] border border-sky-300 rounded-md px-2 py-1 bg-white text-gray-800 text-xs disabled:opacity-60"
        />
        <button
          onClick={onAddSubscription}
          disabled={subBusy || listBusy || !(subUrl || "").trim()}
          title="Скачать подписку (happ://crypt… расшифруется автоматически), сконвертировать в профиль mihomo и добавить в список"
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-sky-600 hover:bg-sky-700 disabled:bg-gray-300 text-white font-semibold"
        >
          {subBusy ? <Loader2 size={12} className="animate-spin" /> : <Link2 size={12} />}
          Добавить по ссылке
        </button>
      </div>
      {subError && (
        <p className="mt-1 text-xs text-red-600 break-words">Не удалось: {subError}</p>
      )}

      {selected && (selected.type === "subscription" || selected.type === "uri") && (
        <div className="mt-2 flex items-center gap-2 flex-wrap text-xs text-sky-900/80">
          <span>
            {selected.type === "uri" ? "URI-канал" : "Подписка"}:{" "}
            <b>{selected.source || "ссылка скрыта"}</b>
          </span>
          {typeof selected.nodes === "number" && <span>· узлов: <b>{selected.nodes}</b></span>}
          {selected.updated && <span>· обновлена {selected.updated}</span>}
          {selected.can_refresh && (
            <button
              onClick={() => onRefreshSubscription(selected)}
              disabled={subBusy || listBusy}
              title="Перекачать подписку по сохранённой ссылке и заменить профиль"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-sky-300 text-sky-800 font-semibold hover:bg-sky-100 disabled:opacity-60"
            >
              {subBusy ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
              Обновить
            </button>
          )}
          {selected.can_refresh && (
            <button
              onClick={() => onRefreshRestartSubscription(selected)}
              disabled={subBusy || listBusy || !p.isLive}
              title={p.isLive
                ? "Перекачать подписку и перезапустить этот живой платный канал, чтобы новый список узлов применился сразу"
                : "Доступно для включённого канала: сначала включи этот платный канал"}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-amber-300 text-amber-800 font-semibold hover:bg-amber-50 disabled:opacity-50"
            >
              {subBusy ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
              Обновить и перезапустить канал
            </button>
          )}
          {Array.isArray(selected.warnings) && selected.warnings.length > 0 && (
            <details className="w-full">
              <summary className="cursor-pointer text-amber-700">
                пропущено строк: {selected.warnings.length}
              </summary>
              <ul className="mt-1 list-disc pl-5 text-amber-800 space-y-0.5">
                {selected.warnings.map((w: string, i: number) => <li key={i}>{w}</li>)}
              </ul>
            </details>
          )}
        </div>
      )}

      {paidSel?.available && (
        <div className="mt-3 border-t border-sky-200 pt-3">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-semibold text-sky-800">Страна выхода:</span>
            <select
              value={paidSel.selected || ""}
              onChange={(e) => onPaidCountry(e.target.value)}
              disabled={paidSelBusy}
              title="Выбор страны меняет верхнюю группу канала; конкретную живую ноду внутри страны держит fallback ядра"
              className="border border-sky-300 rounded-md px-2 py-1 bg-white text-gray-800 max-w-[300px] disabled:opacity-60"
            >
              {!paidSel.selected && <option value="">—</option>}
              {paidSel.auto && (
                <option value={paidSel.auto}>
                  {`⚡ Авто (быстрейшая)${
                    paidHealth[paidSel.auto]?.alive ? ` · ${paidHealth[paidSel.auto].best_ms} мс` : ""
                  }`}
                </option>
              )}
              {paidSel.extra && (
                <option value={paidSel.extra.name}>{`${paidSel.extra.name} · текущий узел`}</option>
              )}
              {(paidCountriesSorted || []).map((c: any) => {
                const h = paidHealth[c.name];
                const dead = Boolean(h && h.alive === false);
                const label = dead
                  ? `${c.name} · нет живых`
                  : h && h.alive
                    ? `${c.name} · ${h.best_ms} мс`
                    : c.name;
                return (
                  <option key={c.name} value={c.name} disabled={dead}>{label}</option>
                );
              })}
            </select>
            {paidSelBusy && <Loader2 size={14} className="animate-spin text-gray-500" />}
            {paidSel.node && <span className="text-gray-600">· сейчас <b>{paidSel.node}</b></span>}
            <button
              onClick={onPaidHealth}
              disabled={paidHealthBusy}
              title="Живые пробы по каждой стране: пинг лучшей ноды. Мёртвые страны блокируются в списке"
              className="ml-auto inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-sky-300 text-sky-800 font-semibold hover:bg-sky-100 disabled:opacity-60"
            >
              {paidHealthBusy ? <Loader2 size={12} className="animate-spin" /> : <RotateCcw size={12} />}
              Проверить
            </button>
          </div>
          <p className="mt-1 text-xs text-sky-900/70">
            Страна — группа нод; конкретную живую ноду внутри страны ядро держит само.
            Пинг — задержка лучшей ноды страны (не скорость скачивания).
            «⚡ Авто» = ядро само меняет страну по скорости. Выбор хранится в ядре.
          </p>
        </div>
      )}
      <p className="mt-2 text-xs text-sky-900/70">
        Платный канал — единственный, чья стабильность подтверждена суточным прогоном (§9).
        Остальные каналы в списке — резерв с честной меткой.
      </p>
    </div>
  );
}

/** DPI-канал: профиль winws. Пакетный обход, IP не меняется, геоблоки не обходит. */
function DpiPanel({ p }: { p: any }) {
  const { config, profiles, onSaveDpi } = p;
  return (
    <div className="mt-3 border border-sky-200 bg-sky-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-semibold text-sky-800">DPI-профиль (профиль обхода):</span>
        <select
          value={config?.dpiProfile || ""}
          onChange={(e) => onSaveDpi(e.target.value)}
          disabled={!config || profiles.length === 0}
          className="border border-sky-300 rounded-md px-2 py-1 bg-white text-gray-800"
        >
          <option value="">— не выбран —</option>
          {profiles.map((pr: any) => {
            const name = String(pr?.name || "");
            return <option key={name} value={name}>{name}</option>;
          })}
        </select>
      </div>
      <p className="mt-1 text-xs text-sky-900/80">
        Профиль применяется при включении к исходящим прямым TCP/UDP-сокетам DPI, а не ко всему трафику ПК.
        Хостлисты исключаются, destination-фильтры профиля сохраняются. Система ограничена source-port pool;
        случайный исходящий порт без обработки выбранным профилем не используется.
      </p>
    </div>
  );
}

/** Выбор/импорт WG-кредов, привязанных к конкретной ячейке (v2: у каждой ячейки свои). */
function WgCredsPicker({ p }: { p: any }) {
  const { card, creds, listBusy, onBindWg, onImportWg } = p;
  const list = (creds?.creds || []) as any[];
  const boundId = card?.config?.wg_creds || "";
  const bound = list.find((c: any) => c.id === boundId);
  return (
    <div className="flex items-center gap-2 flex-wrap">
      <select
        value={boundId}
        onChange={(e) => { if (e.target.value) onBindWg(card.id, e.target.value); }}
        disabled={listBusy || list.length === 0}
        title="Какие WireGuard-креды привязаны к этой ячейке"
        className="border border-emerald-300 rounded-md px-2 py-1 bg-white text-gray-800 max-w-[260px] text-xs disabled:opacity-60"
      >
        <option value="">— не привязаны —</option>
        {list.map((c: any) => (
          <option key={c.id} value={c.id}>{c.name}{c.endpoint ? ` · ${c.endpoint}` : ""}</option>
        ))}
      </select>
      <button
        onClick={() => onImportWg(card.id)}
        disabled={listBusy}
        className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 disabled:bg-gray-300 text-white font-semibold"
      >
        <FileUp size={12} /> Импортировать .conf
      </button>
      {bound && (
        <span className="text-gray-700 text-xs">
          адрес <b>{bound.address}</b>{bound.psk ? " · с PSK" : ""}
        </span>
      )}
    </div>
  );
}

/** WireGuard-креды (нужны PMASQUE и PAWG). Личное — только в AppData юзера. */
function WgPanel({ p }: { p: any }) {
  const { card, creds, config } = p;
  const list = (creds?.creds || []) as any[];
  const boundId = card?.config?.wg_creds || "";
  const bound = list.find((c: any) => c.id === boundId);
  return (
    <div className="mt-3 border border-emerald-200 bg-emerald-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <KeyRound size={14} className="text-emerald-600" />
        <span className="font-semibold text-emerald-800">WireGuard-креды ячейки:</span>
        {bound ? (
          <span className="text-gray-700">
            <b>{bound.name}</b> · <b>{bound.endpoint}</b>{bound.psk ? " · с PSK" : ""}
          </span>
        ) : (
          <span className="text-gray-500">не привязаны — канал не включится</span>
        )}
      </div>
      <div className="mt-2">
        <WgCredsPicker p={p} />
      </div>
      <p className="mt-1 text-xs text-emerald-900/70">
        У каждой WG-ячейки свои креды (привязка в списке выше). Где взять: у провайдера
        запасного VPN в личном кабинете (например, Proton VPN → Downloads → WireGuard configuration).
        Ключи хранятся только на этом компьютере.
      </p>
      {config?.wg_creds && !bound && (
        <p className="mt-1 text-xs text-amber-700">
          Привязанные креды «{config.wg_creds}» не найдены — импортируй .conf заново или выбери другие.
        </p>
      )}
    </div>
  );
}

/** WARP Cloudflare (MASQUE): анонимная учётка в 1 клик. */
function WarpPanel({ p }: { p: any }) {
  const { warp, warpBusy, hasWarpAccount, onWarp } = p;
  return (
    <div className="mt-3 border border-indigo-200 bg-indigo-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <Cloud size={14} className="text-indigo-600" />
        <span className="font-semibold text-indigo-800">Учётка Cloudflare:</span>
        {hasWarpAccount ? (
          <span className="text-gray-700">
            готова: <b>{warp.endpoint}</b> · адрес <b>{warp.address}</b> · MASQUE (TCP:443)
          </span>
        ) : (
          <span className="text-gray-500">учётки нет</span>
        )}
        <button
          onClick={() => onWarp(hasWarpAccount ? "reset" : "register")}
          disabled={warpBusy}
          className={
            "ml-auto inline-flex items-center gap-1.5 px-3 py-1 rounded-md font-semibold disabled:bg-gray-300 " +
            (hasWarpAccount
              ? "border border-red-200 text-red-500 hover:bg-red-50"
              : "bg-indigo-600 hover:bg-indigo-700 text-white")
          }
        >
          {warpBusy ? <Loader2 size={12} className="animate-spin" /> : hasWarpAccount ? <RotateCcw size={12} /> : <Cloud size={12} />}
          {hasWarpAccount ? "Сбросить учётку" : "Зарегистрировать"}
        </button>
      </div>
      <p className="mt-1 text-xs text-indigo-900/70">
        Туннель Cloudflare MASQUE поверх TCP:443 (UDP не нужен). Учётка анонимная,
        ключи пишутся локально. Сброс при включённом канале запрещён — сначала выключи.
      </p>
    </div>
  );
}

/** WARP через AmneziaWG (YouTube-only) и общая AWG-учётка для PAWG. */
function AwgPanel({ p }: { p: any }) {
  const { awg, awgBusy, hasAwgAccount, onAwg } = p;
  return (
    <div className="mt-3 border border-violet-200 bg-violet-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <Shield size={14} className="text-violet-600" />
        <span className="font-semibold text-violet-800">AWG-учётка (warpscout):</span>
        {hasAwgAccount ? (
          <span className="text-gray-700">
            готова · <b>{awg?.endpoints_count ?? 0}</b> эндпоинтов ({awg?.endpoints_source === "scan" ? "свежий скан" : "шортлист"})
          </span>
        ) : (
          <span className="text-gray-500">учётки нет</span>
        )}
        <div className="ml-auto flex items-center gap-2">
          {!hasAwgAccount && (
            <button
              onClick={() => onAwg("register")}
              disabled={awgBusy}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-violet-600 hover:bg-violet-700 disabled:bg-gray-300 text-white font-semibold"
            >
              {awgBusy ? <Loader2 size={12} className="animate-spin" /> : <Shield size={12} />}
              Зарегистрировать
            </button>
          )}
          {hasAwgAccount && (
            <>
              <button
                onClick={() => onAwg("rescan")}
                disabled={awgBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-violet-200 text-violet-600 hover:bg-violet-50 font-semibold"
              >
                {awgBusy ? <Loader2 size={12} className="animate-spin" /> : <Radio size={12} />}
                Пересканировать
              </button>
              <button
                onClick={() => onAwg("reset")}
                disabled={awgBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-red-200 text-red-500 hover:bg-red-50 font-semibold"
              >
                <RotateCcw size={12} /> Сбросить
              </button>
            </>
          )}
        </div>
      </div>
      <p className="mt-1 text-xs text-violet-900/70">
        «WARP AWG» — YouTube-only: выход остаётся RU, гео-сайты не открываются (ожидаемо).
        Сброс при включённом канале запрещён — сначала выключи.
      </p>
    </div>
  );
}

/** Proton WG поверх AWG-туннеля: выход NL, гео-обход. Нужны AWG-учётка и WG-креды. */
function PawgPanel({ p }: { p: any }) {
  const { card, hasAwgAccount, creds, awgBusy, onAwg } = p;
  const list = (creds?.creds || []) as any[];
  const boundId = card?.config?.wg_creds || "";
  const bound = list.find((c: any) => c.id === boundId);
  return (
    <div className="mt-3 border border-violet-200 bg-violet-50 rounded-lg p-3 text-sm">
      <div className="text-gray-700 flex items-center gap-2 flex-wrap">
        <Shield size={14} className="text-violet-600" />
        <span><b>AWG-учётка:</b> {hasAwgAccount ? "готова" : "нет"}</span>
        <span className="text-gray-400">·</span>
        <span><b>WG-креды Proton:</b> {bound ? `заданы (${bound.name})` : "нет"}</span>
        <div className="ml-auto flex items-center gap-2">
          {!hasAwgAccount && (
            <button
              onClick={() => onAwg("register")}
              disabled={awgBusy}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-violet-600 hover:bg-violet-700 disabled:bg-gray-300 text-white font-semibold"
            >
              {awgBusy ? <Loader2 size={12} className="animate-spin" /> : <Shield size={12} />}
              Зарегистрировать AWG
            </button>
          )}
        </div>
      </div>
      <div className="mt-2">
        <WgCredsPicker p={p} />
      </div>
      <p className="mt-1 text-xs text-violet-900/70">
        WireGuard-профиль Proton (креды юзера, привязанные к этой ячейке) заворачивается
        в AWG-туннель (dialer-proxy). Выход — NL-IP Proton. AWG-учётка общая для всех
        AWG/PAWG-ячеек: при одновременном запуске нескольких PAWG-ячеек возможна конкуренция
        одного peer-key на стороне WARP (честное ограничение; отдельная AWG-учётка на ячейку —
        отдельная задача).
      </p>
    </div>
  );
}

/** Psiphon через aether: медленный резерв, ходит поверх WARP (не независим). */
function PsiphonPanel({ p }: { p: any }) {
  const { psiphon, hasWarpAccount, warpBusy, onWarp } = p;
  return (
    <div className="mt-3 border border-amber-200 bg-amber-50 rounded-lg p-3 text-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <Radio size={14} className="text-amber-600" />
        <span className="font-semibold text-amber-800">Сайдкар aether:</span>
        <span
          className={
            "px-2 py-0.5 rounded text-xs font-bold " +
            (psiphon?.ready
              ? "bg-green-100 text-green-700"
              : psiphon?.running
                ? "bg-yellow-100 text-yellow-700"
                : "bg-gray-100 text-gray-500")
          }
        >
          {psiphon?.ready ? "ГОТОВ" : psiphon?.running ? "ГРЕЕТСЯ" : psiphon?.installed ? "УСТАНОВЛЕН" : "ВЫКЛЮЧЕН"}
        </span>
        {!hasWarpAccount && (
          <button
            onClick={() => onWarp("register")}
            disabled={warpBusy}
            className="ml-auto inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-indigo-600 hover:bg-indigo-700 disabled:bg-gray-300 text-white font-semibold"
          >
            {warpBusy ? <Loader2 size={12} className="animate-spin" /> : <Cloud size={12} />}
            Зарегистрировать WARP
          </button>
        )}
      </div>
      <p className="mt-1 text-xs text-amber-900/70">
        Сеть Psiphon (обфусцированные туннели под видом HTTPS) — медленный (~0.2 МБ/с)
        аварийный резерв. Работает ПОВЕРХ WARP masque: masque лёг — Psiphon лёг вместе
        с ним, независимым резервом он не является.
      </p>
    </div>
  );
}

/** Перехват программ у ЭТОГО канала: правила свои, остальные процессы идут напрямую. */
export function InterceptBlock({ p }: { p: any }) {
  const { card, isLive, myRules, ruleDrafts, onDraft, onAddRule, onRemoveRule, onToggleRule, onResolveConflict, channelTitle, interceptOn, interceptRunning, captureHealth, captureStats, onInterceptToggle, relayBusy } = p;
  const d = ruleDrafts[card.id] || { kind: "exe", value: "" };
  // 10-ответ Q8: диспетчер мёртв при включённом перехвате — честная ошибка,
  // а не зелёный «релей активен» (инцидент 14.12: UI врал при мёртвом пути).
  const captureDead = Boolean(interceptOn && captureHealth && !captureHealth.alive);
  const capErr = captureDead ? (captureHealth.lastError as string | null) : null;
  return (
    <div className="mt-3 border border-gray-200 rounded-lg p-3">
      <div className="flex items-center gap-2 flex-wrap">
        <label className="flex items-center gap-1.5 font-semibold text-gray-800 text-sm cursor-pointer">
          <input
            type="checkbox"
            checked={Boolean(interceptOn)}
            disabled={!isLive || relayBusy}
            onChange={(e) => onInterceptToggle(card.id, e.target.checked)}
            title={isLive ? "Включить/выключить перехват программ этого канала" : "Сначала включи канал"}
          />
          Перехват программ
        </label>
        <span className="text-xs text-gray-500">
          {myRules.length} правил · остальные программы идут напрямую
        </span>
        {captureDead ? (
          <span className="text-xs font-semibold text-red-700" title={capErr || undefined}>
            ● перехват недоступен — диспетчер не работает
          </span>
        ) : interceptRunning ? (
          <span className="text-xs font-semibold text-green-700">● релей активен</span>
        ) : isLive ? (
          <span className="text-xs text-gray-500">релей выключен — включи чекбокс</span>
        ) : (
          <span className="text-xs text-gray-400">правила начнут работать, когда канал включён</span>
        )}
      </div>
      <p className="mt-1 text-xs text-amber-700">
        Перехват программ работает только пока открыт ProxyHydra; прямые порты mihomo-каналов
        и winws живут и после закрытия окна.
      </p>
      {captureDead && (
        <p className="mt-1 text-xs text-red-700">
          Перехват программ не работает: общий диспетчер пакетов остановлен
          {capErr ? ` (${capErr})` : ""}. Программы идут напрямую, минуя этот канал.
        </p>
      )}
      {interceptRunning && captureStats && (
        <p className="mt-1 text-xs text-gray-600">
          перехват: TCP {captureStats.matched_route_tcp ?? 0} / UDP {captureStats.matched_route_udp ?? 0}
          {" · "}ответов релея TCP {captureStats.relay_reply_tcp ?? 0} / UDP {captureStats.relay_reply_udp ?? 0}
          {" · "}ошибок {captureStats.errors ?? 0}
          {" · "}апстрим-ошибок {captureStats.upstream_errors ?? 0}
          {" · "}midstream passthrough {captureStats.tcp_midstream_passthrough ?? 0}
          {captureHealth ? ` · пакетов в диспетчере: ${captureHealth.packetsSeen}` : ""}
        </p>
      )}
      {interceptRunning && (captureStats?.udp_associate_errors ?? 0) > 0 && (
        <p className="mt-1 text-xs text-amber-700">
          UDP (голос Discord / QUIC) через этот канал не работает — только TCP
          {" "}(отказов UDP ASSOCIATE: {captureStats.udp_associate_errors}).
        </p>
      )}
      {myRules.length > 0 && (
        <ul className="mt-2 divide-y divide-gray-100">
          {myRules.map(({ r, key, conflict }: any) => (
            <li key={key} className="flex items-center gap-2 py-1.5 text-sm flex-wrap">
              <input
                type="checkbox"
                checked={r.enabled}
                onChange={(e) => onToggleRule(r, e.target.checked)}
                title="Включить/выключить правило"
              />
              <span className="px-2 py-0.5 bg-gray-100 rounded text-xs">{r.kind}</span>
              <span className="flex-1 break-all">{r.value}</span>
              <button
                onClick={() => onRemoveRule(r)}
                className="text-red-600 text-xs font-semibold hover:underline"
              >
                Удалить
              </button>
              {conflict && (
                <span className="basis-full text-xs text-amber-700">
                  ⚠ конфликт: это правило есть в каналах{" "}
                  {conflict.channels.map((id: string) => `«${channelTitle(id)}»`).join(", ")} —
                  побеждает первое активное правило.{" "}
                  <button
                    onClick={() => onResolveConflict(conflict, card.id)}
                    className="underline font-semibold"
                  >
                    Оставить только здесь
                  </button>
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      <div className="mt-2 flex items-center gap-2 flex-wrap">
        <select
          value={d.kind}
          onChange={(e) => onDraft(card.id, { kind: e.target.value })}
          className="border rounded px-2 py-1 text-sm"
        >
          <option value="exe">Процесс (.exe)</option>
          <option value="dir">Папка</option>
        </select>
        <input
          className="border rounded px-2 py-1 flex-1 min-w-[220px] text-sm"
          placeholder={d.kind === "exe" ? "C:\\Games\\App.exe" : "C:\\Games"}
          value={d.value}
          onChange={(e) => onDraft(card.id, { value: e.target.value })}
          onKeyDown={(e) => { if (e.key === "Enter") onAddRule(card.id); }}
        />
        <button
          onClick={() => onAddRule(card.id)}
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-sky-600 hover:bg-sky-700 text-white text-sm font-semibold"
        >
          <Plus size={12} /> Добавить
        </button>
      </div>
      <p className="mt-1 text-xs text-gray-400">
        {card.id === "dpi"
          ? "DPI без доменов: TCP и UDP (голос) выбранной программы. Перехват переводит winws в режим только этих программ."
          : "DNS (порт 53) не перехватывается. У каждого канала свой список правил."}
      </p>
      {p.routeErr && (
        <p className="mt-1 text-xs text-red-600 break-words">{p.routeErr}</p>
      )}
    </div>
  );
}
