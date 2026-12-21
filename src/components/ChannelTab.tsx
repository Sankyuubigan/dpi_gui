import { useState, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open, confirm as tauriConfirm } from "@tauri-apps/plugin-dialog";
import { Globe, FlaskConical, Loader2, RotateCcw } from "lucide-react";
import ChannelCard, { CardIcon, type Card } from "./channels/ChannelCard";
import ProfilesSection from "./ProfilesSection";
import { testCache, testCacheSet, useTestTick, TestStatusIcons } from "./channels/TestIcons";
import { channelLiveNote, channelRuntimePort } from "./channels/channelNote";

/// Вкладка «Каналы» (редизайн 08.12.26): фиксированный набор типов карточками.
///  Канал нельзя создать/удалить — только включить. Перехват программ живёт
///  внутри карточки и имеет СВОЙ список у каждого канала. PAC — выпадающий
///  список «выключен | канал…» в шапке. Личное (профили, ключи) — только AppData.
///  «Профили обхода» (21.12.26) — футер карточки DPI-канала, а не «Настройки».
export default function ChannelTab({ appReady, logMsg, url, setUrl, isTesting, setIsTesting, activeOp, setActiveOp }: {
  /// init_app() завершён: только тогда можно читать config/profiles (гонка
  /// холодного старта создавала провал get_config до миграции).
  appReady: boolean;
  logMsg: (msg: string) => void;
  url: string;
  setUrl: Dispatch<SetStateAction<string>>;
  isTesting: boolean;
  setIsTesting: Dispatch<SetStateAction<boolean>>;
  activeOp: string | null;
  setActiveOp: Dispatch<SetStateAction<string | null>>;
}) {
  // Реестр каналов (`channels.json`): 7 фиксированных карточек, выбор PAC,
  // выбранный платный профиль, живой id.
  const [chState, setChState] = useState<any>(null);
  // Реестр профилей (paid_profiles.json) + выбранные профили winws.
  const [registry, setRegistry] = useState<any>({ profiles: [], active: "" });
  const [config, setConfig] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  // Живой статус ядра: опрос 3с — мёртвый процесс ≠ зелёный бейдж (§2.2).
  const [ch, setCh] = useState<any>(null);
  const [channelBusy, setChannelBusy] = useState(false);
  const [fixBusy, setFixBusy] = useState(false);
  const [listBusy, setListBusy] = useState(false);
  // Подписка по ссылке (HAPP/URI/YAML): ввод URL, занятость, честная ошибка.
  const [subUrl, setSubUrl] = useState("");
  const [subBusy, setSubBusy] = useState(false);
  const [subError, setSubError] = useState("");
  // Правила перехвата (общий файл, у каждого правила свой channel) + релей.
  const [rules, setRules] = useState<any[]>([]);
  const [relay, setRelay] = useState<any>(null);
  const [relayBusy, setRelayBusy] = useState(false);
  const [ruleDrafts, setRuleDrafts] = useState<Record<string, { kind: string; value: string }>>({});
  const [portDraft, setPortDraft] = useState<Record<string, string>>({});
  const [dpiProbeBusy, setDpiProbeBusy] = useState(false);
  const [dpiProbeTarget, setDpiProbeTarget] = useState({ host: "example.com", port: "80" });
  const [dpiProbe, setDpiProbe] = useState<{
    result?: string;
    error?: string;
    endpoint?: string;
    target?: string;
    scope?: string;
    source_port?: number;
    duration_ms?: number;
  } | null>(null);
  // Master-detail (11.12.26): слева список каналов-индикаторов, справа выбранный.
  const [selectedId, setSelectedId] = useState<string>(() => {
    try { return localStorage.getItem("dpi_channel_selected") || ""; } catch { return ""; }
  });
  const pickChannel = (id: string) => {
    setSelectedId(id);
    try { localStorage.setItem("dpi_channel_selected", id); } catch { /* noop */ }
  };
  // Учётки (статусы без приватных полей).
  const [creds, setCreds] = useState<any>({ present: false });
  const [warp, setWarp] = useState<any>({ present: false });
  const [warpBusy, setWarpBusy] = useState(false);
  const [awg, setAwg] = useState<any>({ has_account: false, pawg_available: false });
  const [awgBusy, setAwgBusy] = useState(false);
  const [psiphon, setPsiphon] = useState<any>({ installed: false, running: false, ready: false });
  // Страна выхода платного канала: SSOT — живой REST mihomo.
  const [paidSel, setPaidSel] = useState<any>(null);
  const [paidSelBusy, setPaidSelBusy] = useState(false);
  const [paidHealth, setPaidHealth] = useState<Record<string, any>>({});
  const [paidHealthBusy, setPaidHealthBusy] = useState(false);
  const paidHealthKeyRef = useRef("");
  // Честные catch поллингов: одно сообщение на переход в ошибку, не каждые 3с.
  const statusErrRef = useRef(false);
  const routesErrRef = useRef(false);
  useTestTick();

  useEffect(() => {
    let stop = false;
    const poll = () => {
      invoke("channel_status")
        .then((s) => {
          if (!stop) {
            setCh(s);
            if (statusErrRef.current) statusErrRef.current = false;
          }
        })
        .catch((e: any) => {
          if (!stop) {
            setCh(null);
            if (!statusErrRef.current) {
              statusErrRef.current = true;
              logMsg(`Канал: статус недоступен: ${e}`);
            }
          }
        });
    };
    poll();
    const t = setInterval(poll, 3000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let stop = false;
    const poll = () => {
      invoke("channels_state")
        .then((s: any) => { if (!stop) setChState(s); })
        .catch(() => {});
    };
    poll();
    const t = setInterval(poll, 3000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let stop = false;
    const poll = () => {
      invoke("app_routes_list")
        .then((r: any) => {
          if (!stop) {
            setRules(Array.isArray(r?.rules) ? r.rules : []);
            if (routesErrRef.current) routesErrRef.current = false;
          }
        })
        .catch((e: any) => {
          if (!stop && !routesErrRef.current) {
            routesErrRef.current = true;
            logMsg(`Перехват: правила недоступны: ${e}`);
          }
        });
      invoke("app_routing_status")
        .then((s: any) => { if (!stop) setRelay(s); })
        .catch(() => {});
    };
    poll();
    const t = setInterval(poll, 3000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Список стран платного канала: раз в 5с, пока платный канал включён.
  useEffect(() => {
    if (chState?.live_id !== "paid") {
      setPaidSel(null);
      return;
    }
    let stop = false;
    const refresh = () => {
      invoke("paid_countries_list")
        .then((s) => { if (!stop) setPaidSel(s); })
        .catch((e: any) => { if (!stop) setPaidSel({ available: false, reason: String(e) }); });
    };
    refresh();
    const t = setInterval(refresh, 5000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [chState?.live_id]);

  // Живость стран — живые пробы, поэтому один раз на «канал включён».
  useEffect(() => {
    if (!paidSel?.available) {
      setPaidHealth({});
      paidHealthKeyRef.current = "";
      return;
    }
    const key = `${chState?.live_id || ""}:${ch?.running ? "up" : "down"}`;
    if (paidHealthKeyRef.current === key) return;
    paidHealthKeyRef.current = key;
    void checkPaidHealth();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paidSel?.available, chState?.live_id, ch?.running]);

  async function safeConfirm(msg: string): Promise<boolean> {
    try { return await tauriConfirm(msg); }
    catch { logMsg(`Диалог подтверждения недоступен: ${msg}`); return false; }
  }

  function refreshRegistry() {
    invoke("paid_profiles_list").then(setRegistry).catch((e: any) => logMsg(`Канал: список профилей недоступен: ${e}`));
    invoke("wg_creds_status").then(setCreds).catch((e: any) => logMsg(`Канал: статус WG-кредов недоступен: ${e}`));
    invoke("warp_status").then(setWarp).catch((e: any) => logMsg(`Канал: статус WARP недоступен: ${e}`));
    invoke("awg_status").then(setAwg).catch((e: any) => logMsg(`Канал: статус AWG недоступен: ${e}`));
    invoke("psiphon_status").then(setPsiphon).catch((e: any) => logMsg(`Канал: статус Psiphon недоступен: ${e}`));
    invoke("get_config").then(setConfig).catch((e: any) => logMsg(`Канал: конфиг недоступен: ${e}`));
    invoke("get_profiles").then((p: any) => setProfiles(Array.isArray(p) ? p : [])).catch((e: any) => logMsg(`Канал: профили недоступны: ${e}`));
    invoke("channels_state").then(setChState).catch(() => {});
  }
  useEffect(() => {
    // config.json и profiles.json готовит init_app(); до appReady чтение
    // вернуло бы провал миграции (см. App.tsx).
    if (appReady) refreshRegistry();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [appReady]);

  const hasCreds = Boolean(creds?.present);
  const hasWarpAccount = Boolean(warp?.present);
  const hasAwgAccount = Boolean(awg?.has_account);
  const mode = ch?.mode || "off";
  const liveId: string = chState?.live_id || "";
  const liveCard: Card | undefined = (chState?.channels || []).find((c: Card) => c.id === liveId);

  const titleFor = (id: string): string => {
    if (!id || id === "off") return "Выкл";
    return ((chState?.channels || []) as Card[]).find((c) => c.id === id)?.title || id;
  };

  // Что мешает включению (честная подсказка вместо серой кнопки без причины).
  const missingFor = (id: string): string => {
    switch (id) {
      case "paid": return chState?.paid_profile ? "" : "выбери профиль подписки в карточке";
      case "dpi": return (config?.dpiProfile || "").trim() ? "" : "выбери DPI-профиль в карточке";
      case "wg": return hasCreds ? (hasWarpAccount ? "" : "нужна WARP-учётка (карточка WARP)") : "импортируй WireGuard .conf в карточке";
      case "warp": return hasWarpAccount ? "" : "нажми «Зарегистрировать» в карточке";
      case "awg": return hasAwgAccount ? "" : "нажми «Зарегистрировать» в карточке";
      case "pawg": return hasAwgAccount ? (awg?.pawg_available ? "" : "нужны WG-креды Proton") : "нужна AWG-учётка";
      case "psiphon": return hasWarpAccount ? (psiphon?.installed ? "" : "aether.exe не найден в бандле") : "нужна WARP-учётка";
      default: return "";
    }
  };

  const testKeyFor = (id: string): string =>
    id === "paid" ? (chState?.paid_profile || "") : `__${id}__`;

  // Страны платного канала: живые — по пингу, непроверенные — ниже, мёртвые — в конце.
  const paidCountriesSorted = ((paidSel?.countries || []) as any[])
    .slice()
    .sort((a: any, b: any) => {
      const ra = paidHealth[a.name];
      const rb = paidHealth[b.name];
      const pa = ra ? (ra.alive ? ra.best_ms ?? 1e9 : 1e9 + 1) : 1e9 - 1;
      const pb = rb ? (rb.alive ? rb.best_ms ?? 1e9 : 1e9 + 1) : 1e9 - 1;
      return pa - pb;
    });

  // ==== Действия ====
  const enableChannel = async (id: string, on: boolean) => {
    if (channelBusy) return;
    setChannelBusy(true);
    logMsg(on ? `Канал: включаю «${titleFor(id)}»…` : `Канал: выключаю «${titleFor(id)}»…`);
    try {
      const st: any = await invoke("channel_enable", { id, on });
      if (st?.error) throw st.error;
      setChState(st);
      logMsg(on ? `Канал: «${titleFor(id)}» включён.` : "Канал: выключен.");
    } catch (e: any) {
      logMsg(on ? `Канал: включение не удалось — ${e}` : `Канал: выключение не удалось — ${e}`);
    } finally {
      setChannelBusy(false);
      invoke("channel_status").then(setCh).catch(() => {});
    }
  };

  const onPortDraft = (id: string, v: string) =>
    setPortDraft((d) => ({ ...d, [id]: v }));

  const probeDpi = async () => {
    if (dpiProbeBusy) return;
    const host = dpiProbeTarget.host.trim();
    const port = Number(dpiProbeTarget.port);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      setDpiProbe({ error: "Укажите hostname или IPv4 и TCP-порт 1–65535." });
      return;
    }
    setDpiProbeBusy(true);
    setDpiProbe(null);
    try {
      const result: any = await invoke("dpi_probe_tcp", { host, port });
      if (!result?.ok || result?.scope !== "socks5_tcp_connect_only") {
        throw "DPI TCP probe вернул неподтверждённый результат";
      }
      setDpiProbe(result);
      logMsg(`DPI TCP probe: CONNECT ${result.target} успешен; source port ${result.source_port}.`);
    } catch (e: any) {
      const error = String(e);
      setDpiProbe({ error });
      logMsg(`DPI TCP probe не удался: ${error}`);
    } finally {
      setDpiProbeBusy(false);
      invoke("channels_state").then(setChState).catch(() => {});
    }
  };

  const savePort = async (id: string) => {
    const card = ((chState?.channels || []) as Card[]).find((c) => c.id === id);
    const raw = portDraft[id] ?? String(card?.port ?? "");
    const port = Number(raw);
    if (!Number.isInteger(port) || port <= 0) {
      logMsg("Канал: порт должен быть числом");
      return;
    }
    try {
      const st: any = await invoke("channel_set_port", { id, port });
      if (st?.error) throw st.error;
      setChState(st);
      setPortDraft((d) => { const n = { ...d }; delete n[id]; return n; });
      logMsg(`Канал: «${titleFor(id)}» — порт ${port} сохранён.`);
    } catch (e: any) {
      logMsg(`Канал: порт не сохранён — ${e}`);
    }
  };

  const selectPac = async (id: string) => {
    try {
      const st: any = await invoke("channel_set_pac", { id });
      if (st?.error) throw st.error;
      setChState(st);
      await invoke("pac_set", { enabled: Boolean(id) });
      invoke("channel_status").then(setCh).catch(() => {});
      logMsg(
        id
          ? `Канал: браузеры через PAC → «${titleFor(id)}» (порт ${st?.channels?.find((c: Card) => c.id === id)?.port ?? "?"}).`
          : "Канал: PAC-подхват браузеров выключен.",
      );
    } catch (e: any) {
      logMsg(`Канал: PAC не переключить — ${e}`);
    }
  };

  const selectPaidProfile = async (file: string) => {
    try {
      const st: any = await invoke("channel_select_paid_profile", { profile: file });
      if (st?.error) throw st.error;
      setChState(st);
      logMsg(file ? `Канал: платный профиль → «${file}».` : "Канал: платный профиль не выбран.");
    } catch (e: any) {
      logMsg(`Канал: профиль не выбран — ${e}`);
    }
  };

  const selectPaidCountry = async (name: string) => {
    if (!name) return;
    setPaidSelBusy(true);
    try {
      const st: any = await invoke("paid_country_select", { name });
      setPaidSel(st);
      logMsg(`Канал: страна выхода → ${st?.node || name}`);
    } catch (e: any) {
      logMsg(`Канал: не удалось сменить страну — ${e}`);
    } finally {
      setPaidSelBusy(false);
    }
  };

  const checkPaidHealth = async () => {
    setPaidHealthBusy(true);
    try {
      const r: any = await invoke("paid_countries_health");
      setPaidHealth(r?.delays || {});
      const vals = Object.values(r?.delays || {}) as any[];
      const alive = vals.filter((v) => v?.alive).length;
      logMsg(`Канал: страны проверены — живых ${alive} из ${vals.length}`);
    } catch (e: any) {
      logMsg(`Канал: проверка стран не удалась — ${e}`);
    } finally {
      setPaidHealthBusy(false);
    }
  };

  const runChannelTest = async () => {
    if (testCache.running) return;
    testCacheSet({ running: true });
    testCacheSet({ results: {} });
    logMsg("Канал: тестирую каналы живьём (ютуб/гео/страна/скорость, ~2–3 мин)...");
    try {
      const results: any[] = await invoke("channel_test_all");
      const map: Record<string, any> = {};
      for (const r of results) map[r.id] = r;
      testCacheSet({ results: map });
      const okCount = results.filter((r) => r.status === "ok").length;
      const notRunCount = results.filter((r) => r.status === "not_running").length;
      const testedCount = results.length - notRunCount;
      logMsg(
        `Канал: тест завершён — РАБОТАЕТ: ${okCount} из ${testedCount}` +
          (notRunCount ? ` (не запущено: ${notRunCount})` : "") + ".",
      );
    } catch (e: any) {
      logMsg(`Канал: ошибка теста: ${e}`);
    } finally {
      testCacheSet({ running: false });
    }
  };

  const retestOne = async (cardId: string) => {
    if (testCache.running) return;
    const key = testKeyFor(cardId);
    if (!key) {
      logMsg("Канал: сначала выбери профиль платного канала.");
      return;
    }
    testCacheSet({ results: { ...testCache.results, [key]: { running: true } } });
    logMsg("Канал: перетест одного канала...");
    try {
      const r: any = await invoke("channel_test_one", { id: key });
      testCacheSet({ results: { ...testCache.results, [key]: r } });
    } catch (e: any) {
      testCacheSet({ results: { ...testCache.results, [key]: { status: "dead", error: String(e) } } });
    }
  };

  const saveDpiProfile = async (name: string) => {
    if (!config) return;
    const next = { ...config, dpiProfile: name };
    setConfig(next);
    try {
      await invoke("save_config", { config: next });
      logMsg(`Канал: DPI-профиль «${name || "не выбран"}» сохранён.`);
      if (liveId === "dpi" && name.trim()) {
        logMsg("Канал: DPI-профиль изменён на активном канале — перезапускаю обход...");
        await enableChannel("dpi", true);
      }
    } catch (e: any) {
      logMsg(`Канал: не удалось сохранить DPI-профиль: ${e}`);
    }
  };

  const fixSystem = async () => {
    if (fixBusy) return;
    setFixBusy(true);
    logMsg("Канал: чиню систему (чужой fake-ip-перехват)...");
    try {
      const report: string[] = await invoke("channel_fix_system");
      for (const line of report) logMsg(`Канал: ${line}`);
    } catch (e: any) {
      logMsg(`Канал: ошибка починки: ${e}`);
    } finally {
      setFixBusy(false);
      invoke("channel_status").then(setCh).catch(() => {});
    }
  };

  const addChannelPick = async () => {
    if (listBusy) return;
    const path = await open({
      multiple: false,
      filters: [{ name: "Профиль mihomo/clash (YAML)", extensions: ["yaml", "yml"] }],
    });
    if (!path) return;
    setListBusy(true);
    logMsg("Канал: добавляю профиль (имя — канон метода)...");
    try {
      const reg: any = await invoke("paid_profile_add", { path: String(path) });
      setRegistry(reg);
      refreshRegistry();
      logMsg("Канал: профиль добавлен — выбери его в карточке «Платный».");
    } catch (e: any) {
      logMsg(`Канал: не добавить профиль: ${e}`);
    } finally {
      setListBusy(false);
    }
  };

  const addSubscription = async () => {
    const url = subUrl.trim();
    if (!url || subBusy) return;
    setSubBusy(true);
    setSubError("");
    logMsg("Канал: скачиваю подписку по ссылке…");
    try {
      const reg: any = await invoke("paid_subscription_add", { url });
      setRegistry(reg);
      setSubUrl("");
      refreshRegistry();
      logMsg("Канал: подписка добавлена — выбери её в карточке «Платный».");
    } catch (e: any) {
      const msg = String(e);
      setSubError(msg);
      logMsg(`Канал: не добавить подписку: ${msg}`);
    } finally {
      setSubBusy(false);
    }
  };

  const refreshSubscription = async (entry: any) => {
    if (!entry || subBusy) return;
    setSubBusy(true);
    setSubError("");
    logMsg(`Канал: обновляю подписку «${entry.name}»…`);
    try {
      const reg: any = await invoke("paid_subscription_refresh", { fileId: entry.file });
      setRegistry(reg);
      refreshRegistry();
      logMsg(`Канал: подписка «${entry.name}» обновлена. Если канал уже включён — перезапусти его, чтобы применить новый список узлов.`);
    } catch (e: any) {
      const msg = String(e);
      setSubError(msg);
      logMsg(`Канал: не обновить подписку «${entry.name}»: ${msg}`);
    } finally {
      setSubBusy(false);
    }
  };

  const importWgPick = async () => {
    if (listBusy) return;
    const path = await open({
      multiple: false,
      filters: [{ name: "WireGuard конфигурация", extensions: ["conf"] }],
    });
    if (!path) return;
    setListBusy(true);
    logMsg("Канал: импортирую WireGuard .conf...");
    try {
      const s: any = await invoke("wg_creds_import", { path: String(path) });
      setCreds(s);
      refreshRegistry();
      logMsg(`Канал: креды импортированы (${s.endpoint}).`);
    } catch (e: any) {
      logMsg(`Канал: не импортировать .conf: ${e}`);
    } finally {
      setListBusy(false);
    }
  };

  const wgReset = async () => {
    if (listBusy) return;
    if (!await safeConfirm("Сбросить WireGuard-креды? Каналы PMASQUE и PAWG перестанут работать до нового импорта .conf.")) return;
    setListBusy(true);
    try {
      await invoke("wg_creds_reset");
      setCreds({ present: false });
      refreshRegistry();
      logMsg("Канал: WG-креды сброшены.");
    } catch (e: any) {
      logMsg(`Канал: не сбросить креды: ${e}`);
    } finally {
      setListBusy(false);
    }
  };

  const warpAction = async (action: "register" | "reset") => {
    if (warpBusy) return;
    if (action === "reset") {
      if (liveId === "warp" || liveId === "psiphon") {
        logMsg("WARP: сначала выключи канал — сброс учётки при активном туннеле запрещён.");
        return;
      }
      if (!await safeConfirm("Сбросить WARP-учётку? Туннель перестанет работать, пока не зарегистрируешься заново.")) return;
    }
    setWarpBusy(true);
    logMsg(action === "register" ? "WARP: регистрирую анонимную учётку Cloudflare..." : "WARP: сбрасываю учётку...");
    try {
      const s: any = await invoke("warp_setup", { action });
      setWarp(s);
      refreshRegistry();
      logMsg(action === "register" ? `WARP: учётка готова (${s.endpoint}).` : "WARP: учётка сброшена.");
    } catch (e: any) {
      logMsg(`WARP: ошибка: ${e}`);
    } finally {
      setWarpBusy(false);
    }
  };

  const awgAction = async (action: "register" | "rescan" | "reset") => {
    if (awgBusy) return;
    if (action === "reset") {
      if (liveId === "awg" || liveId === "pawg") {
        logMsg("AWG: сначала выключи канал — сброс учётки при активном туннеле запрещён.");
        return;
      }
      if (!await safeConfirm("Сбросить AWG-учётку? Каналы «WARP AWG» и «AWG Proton WARP» перестанут работать до новой регистрации.")) return;
    }
    setAwgBusy(true);
    logMsg(
      action === "register"
        ? "AWG: регистрирую учётку (warpscout: прямая → релея → резервный путь)..."
        : action === "rescan"
          ? "AWG: пересканирую живые эндпоинты (до 5 мин)..."
          : "AWG: сбрасываю учётку...",
    );
    try {
      const s: any = await invoke("awg_setup", { action });
      setAwg(s);
      refreshRegistry();
      if (action === "rescan") logMsg(`AWG: эндпоинтов: ${s.endpoints_count} (${s.endpoints_source === "scan" ? "свежий скан" : "шортлист"}).`);
      else logMsg(action === "register" ? "AWG: учётка готова." : "AWG: учётка сброшена.");
    } catch (e: any) {
      logMsg(`AWG: ошибка: ${e}`);
    } finally {
      setAwgBusy(false);
    }
  };

  const deleteEntry = async (p: any) => {
    if (!p || listBusy) return;
    if (p.type === "warp" || p.file === "__warp__") { void warpAction("reset"); return; }
    if (p.type === "wg" || p.file === "__wg__") { void wgReset(); return; }
    if (p.type === "awg" || p.type === "pawg" || p.file === "__awg__" || p.file === "__pawg__") { void awgAction("reset"); return; }
    if (p.type === "psiphon" || p.file === "__psiphon__") return;
    if (!await safeConfirm(`Удалить профиль «${p.name}» из списка? Файл профиля будет удалён с диска.`)) return;
    setListBusy(true);
    try {
      const reg: any = await invoke("paid_profile_delete", { fileId: p.file });
      setRegistry(reg);
      refreshRegistry();
      logMsg(`Канал: профиль «${p.name}» удалён.`);
    } catch (e: any) {
      logMsg(`Канал: не удалить профиль: ${e}`);
    } finally {
      setListBusy(false);
    }
  };

  // ==== Перехват программ ====
  const applyRoutes = (res: any) => {
    if (Array.isArray(res?.rules)) setRules(res.rules);
  };

  const onDraft = (channel: string, patch: { kind?: string; value?: string }) =>
    setRuleDrafts((d) => ({
      ...d,
      [channel]: { ...(d[channel] || { kind: "exe", value: "" }), ...patch },
    }));

  const addRule = async (channel: string) => {
    const d = ruleDrafts[channel] || { kind: "exe", value: "" };
    if (!d.value.trim()) {
      logMsg("Перехват: укажи путь к exe или папке");
      return;
    }
    try {
      const res = await invoke("app_route_add", {
        kind: d.kind,
        value: d.value.trim(),
        target: "active",
        channel,
      });
      applyRoutes(res);
      onDraft(channel, { value: "" });
      logMsg(`Перехват: правило для «${titleFor(channel)}» добавлено.`);
    } catch (e: any) {
      logMsg(`Перехват: не добавить правило — ${e}`);
    }
  };

  const removeRule = async (index: number) => {
    try {
      const res = await invoke("app_route_remove", { index });
      applyRoutes(res);
      logMsg("Перехват: правило удалено.");
    } catch (e: any) {
      logMsg(`Перехват: не удалить правило — ${e}`);
    }
  };

  const toggleRule = async (index: number, enabled: boolean) => {
    try {
      const res = await invoke("app_route_set_enabled", { index, enabled });
      applyRoutes(res);
    } catch (e: any) {
      logMsg(`Перехват: не переключить правило — ${e}`);
    }
  };

  // Per-channel перехват (11.12.26): чекбокс у карточки канала стартует/гасит
  // ТОЛЬКО релей этого канала; общий NETWORK-диспетчер поднимается сам.
  const toggleChannelIntercept = async (id: string, on: boolean) => {
    if (relayBusy) return;
    setRelayBusy(true);
    try {
      await invoke("channel_set_intercept", { id, on });
      const r: any = await invoke(on ? "app_routing_start" : "app_routing_stop", { channel: id });
      setRelay(r?.status ?? r ?? null);
      logMsg(on ? `Перехват: релей канала «${titleFor(id)}» запущен.` : `Перехват: релей канала «${titleFor(id)}» остановлен.`);
    } catch (e: any) {
      logMsg(`Перехват: канал «${titleFor(id)}» — ${e}`);
      try { await invoke("channel_set_intercept", { id, on: !on }); } catch { /* откат флага */ }
    } finally {
      setRelayBusy(false);
    }
  };

  const stopRelay = async () => {
    if (relayBusy) return;
    setRelayBusy(true);
    try {
      const r: any = await invoke("app_routing_stop", { channel: "" });
      setRelay(r ?? null);
      logMsg("Перехват: все релеи остановлены.");
    } catch (e: any) {
      logMsg(`Перехват: не остановить релеи — ${e}`);
    } finally {
      setRelayBusy(false);
    }
  };

  const cardCtx = (c: Card) => {
    const isLive = Boolean(c.running);
    const isDead = !isLive && (
      (liveId === c.id && mode !== "off" && !ch?.running)
      || (c.kind === "dpi" && c.enabled)
    );
    const myRules = rules
      .map((r: any, index: number) => ({ r, index }))
      .filter(({ r }) => (r.channel || "") === c.id);
    // chState и ch опрашиваются НЕЗАВИСИМО: при ошибке channel_status ch=null,
    // а свежий chState ещё может говорить running=true. Функция обязана пережить null.
    const liveNote = channelLiveNote(c.id, isLive && liveCard?.id === c.id ? ch : null);
    return {
      card: c, isLive, isDead, channelBusy, missing: missingFor(c.id), liveNote,
      interceptOn: Boolean((c as any).intercept),
      interceptRunning: Boolean((relay?.channels ?? []).find((x: any) => x.id === c.id)?.running),
      // Здоровье общего NETWORK-диспетчера (10-ответ Q8): флаг канала ≠ живой
      // перехват. При interceptOn и мёртвом диспетчере UI не рисует зелёный.
      captureHealth: relay ? {
        alive: Boolean(relay?.dispatcher_alive),
        generation: relay?.dispatcher_generation ?? 0,
        packetsSeen: relay?.packets_seen ?? 0,
        lastError: relay?.last_error ?? null,
      } : null,
      captureStats: (relay?.channels ?? []).find((x: any) => x.id === c.id) ?? null,
      onInterceptToggle: toggleChannelIntercept, relayBusy,
      testResult: testCache.results[testKeyFor(c.id)], testRunning: testCache.running,
      portDraft, livePort: c.kind === "dpi" ? c.dpi?.bound_port ?? null : channelRuntimePort(ch, c.id),
      dpiProbe, dpiProbeBusy, dpiProbeTarget, onProbeDpi: probeDpi,
      onDpiProbeTarget: (field: "host" | "port", value: string) =>
        setDpiProbeTarget((target) => ({ ...target, [field]: value })),
      myRules, ruleDrafts,

      onEnable: enableChannel, onRetest: retestOne, onPortDraft, onSavePort: savePort,
      onPaidProfile: selectPaidProfile, onAddYaml: addChannelPick, onDeleteEntry: deleteEntry,
      onAddSubscription: addSubscription, onRefreshSubscription: refreshSubscription,
      subUrl, onSubUrl: setSubUrl, subBusy, subError,
      onImportWg: importWgPick, onWgReset: wgReset, onWarp: warpAction, onAwg: awgAction,
      onPaidCountry: selectPaidCountry, onPaidHealth: checkPaidHealth, onSaveDpi: saveDpiProfile,
      onDraft, onAddRule: addRule, onRemoveRule: removeRule, onToggleRule: toggleRule,
      chState, registry, config, profiles, creds, hasCreds, warp, hasWarpAccount, awg, awgBusy,
      hasAwgAccount, psiphon, listBusy, paidSel, paidSelBusy, paidHealth, paidHealthBusy,
      paidCountriesSorted,
    };
  };

  const cards: Card[] = chState?.channels || [];
  const selectedCard = cards.find((c) => c.id === selectedId)
    || cards.find((c) => c.id === liveId)
    || cards[0];
  const liveCards = cards.filter((c) => c.running);
  const pacCard = cards.find((c) => c.id === chState?.pac_channel);
  const relayActiveCh = (relay?.channels ?? []).filter((x: any) => x.running);

  const testResults = testCache.results;
  const testRunning = testCache.running;
  const legacyRules = rules.filter((r: any) => !r.channel).length;

  return (
    <div className="flex flex-col gap-4">
      {/* Тонкий статус: Pac находится ниже списка каналов, тест здесь не нужен. */}
      <div className="bg-white px-4 py-2.5 rounded-xl border border-gray-100">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2 flex-wrap">
            <Globe size={18} className="text-sky-500" />
            <h3 className="font-bold text-gray-800">Интернет-каналы</h3>
          </div>
        </div>

        {chState?.error && (
          <p className="mt-2 text-sm text-red-600">Состояние каналов недоступно: {chState.error}</p>
        )}

        {/* Сводка одной строкой (детали — слева в списке и справа в карточке канала). */}
        <div className="mt-3 text-sm flex items-center gap-2 flex-wrap">
          {channelBusy ? (
            <>
              <Loader2 size={14} className="animate-spin text-gray-500" />
              <span className="text-gray-500">переключаю…</span>
            </>
          ) : !ch ? (
            <>
              <span className="w-2.5 h-2.5 rounded-full bg-gray-400 inline-block" />
              <span className="text-gray-500">статус недоступен (смотри лог)</span>
            </>
          ) : (
            <>
              <span className={"w-2.5 h-2.5 rounded-full inline-block " + (liveCards.length > 0 ? "bg-green-500" : "bg-red-500")} />
              <span className={liveCards.length > 0 ? "text-green-700 font-semibold" : "text-red-600 font-semibold"}>
                {liveCards.length > 0
                  ? `включено каналов: ${liveCards.length} — ${liveCards.map((c) => c.title).join(", ")}`
                  : "ни один канал не включён"}
              </span>
              {pacCard && <span className="text-gray-500">· PAC → «{pacCard.title}»:{pacCard.port}</span>}
              {relayActiveCh.length > 0 && (
                <span className="text-green-700">· перехват: {relayActiveCh.map((x: any) => titleFor(x.id)).join(", ")}</span>
              )}
            </>
          )}
        </div>

        {/* Перехват per-channel: чекбокс у карточки канала; здесь только кнопка остановки релеев. */}
        {relay?.running && (
          <div className="mt-2 text-sm flex items-center gap-2 flex-wrap">
            <button
              onClick={stopRelay}
              disabled={relayBusy}
              className="px-3 py-1 rounded border border-gray-300 text-gray-600 hover:bg-gray-50 text-xs font-semibold"
            >
              Выключить все релеи
            </button>
          </div>
        )}

        {chState?.pac_channel && (
          <p className="mt-1 text-xs text-gray-500">
            PAC указывает на порт канала «{titleFor(chState.pac_channel)}». Пока канал не включён,
            браузеры через PAC не пойдут — это честное состояние, а не ошибка.
          </p>
        )}
        {legacyRules > 0 && (
          <p className="mt-1 text-xs text-amber-700">
            {legacyRules} старых правил без канала не показаны — они применяются к любому
            включённому каналу. Добавь их заново в нужной карточке и удали старые.
          </p>
        )}

        {Object.keys(testResults).length > 0 && !testRunning && (() => {
          const vals = Object.values(testResults) as any[];
          const ok = vals.filter((r: any) => r.status === "ok").length;
          const partial = vals.filter((r: any) => r.status === "partial").length;
          const dead = vals.filter((r: any) => r.status === "dead" || r.status === "error").length;
          const notRun = vals.filter((r: any) => r.status === "not_running").length;
          const tested = vals.length - notRun;
          return (
            <p className={
              "mt-2 text-sm font-bold " +
              (tested === 0 ? "text-gray-500" : ok === tested ? "text-green-700" : ok > 0 ? "text-amber-700" : "text-red-600")
            }>
              Тест: РАБОТАЕТ {ok} из {tested}
              {partial > 0 ? ` · ⚠ ЧАСТИЧНО ${partial}` : ""}
              {dead > 0 ? ` · ❌ МЁРТВ ${dead}` : ""}
              {notRun > 0 ? ` · ⚪ НЕ ЗАПУЩЕН ${notRun}` : ""}
              {tested === 0 ? " — ни один канал не был запущен" : ""}
              {ok === 0 && tested > 0 ? " — ни один канал не прошёл пробы" : ""}
            </p>
          );
        })()}

        {ch?.hijack && (
          <div className="mt-3 border border-red-300 bg-red-50 rounded-lg p-3 flex items-center gap-3 flex-wrap">
            <span className="w-2.5 h-2.5 rounded-full bg-red-600 inline-block" />
            <span className="text-red-700 font-bold text-sm">
              ВЕСЬ СИСТЕМНЫЙ ТРАФИК ПЕРЕХВАЧЕН (чужой fake-ip/TUN — виноват не канал)
            </span>
            <span className="text-red-600 text-sm flex-1 min-w-[240px]">
              {ch.hijack_detail || "следы 198.18.x в системе"} — программы и сайты напрямую работать не будут.
            </span>
            <button
              onClick={fixSystem}
              disabled={fixBusy}
              title="Погасить чужие перехватчики, снять их fake-ip маршруты (198.18.0.0/15), сбросить DNS-кэш"
              className="flex items-center gap-2 bg-red-600 hover:bg-red-700 disabled:bg-red-300 text-white px-4 py-2 rounded-md font-bold text-sm transition-colors"
            >
              {fixBusy ? <Loader2 size={14} className="animate-spin" /> : <RotateCcw size={14} />}
              Починить систему
            </button>
          </div>
        )}
      </div>

      {cards.length === 0 ? (
        <div className="bg-white p-6 rounded-xl shadow-sm border border-gray-100 text-sm text-gray-500">
          <Loader2 size={14} className="animate-spin inline mr-2" />
          Загружаю список каналов…
        </div>
      ) : (
        <div className="flex gap-4 items-start">
          {/* СЛЕВА: зелёная = канал жив, жёлтая = процесс мёртв, красная = выключен. */}
          <div className="w-64 shrink-0 flex flex-col gap-1.5">
            {cards.map((c) => {
              const p = cardCtx(c);
              const sel = selectedCard?.id === c.id;
              const tr = testCache.results[testKeyFor(c.id)];
              const dot = p.isLive ? "bg-green-500" : p.isDead ? "bg-amber-500" : "bg-red-500";
              return (
                <button
                  key={c.id}
                  onClick={() => pickChannel(c.id)}
                  title={p.missing ? `Не готов: ${p.missing}` : c.title}
                  className={
                    "text-left rounded-lg border px-3 py-2 transition-colors " +
                    (sel
                      ? "bg-sky-50 border-sky-300 shadow-sm"
                      : "bg-white border-gray-100 hover:bg-gray-50")
                  }
                >
                  <span className="flex items-center gap-2">
                    <CardIcon kind={c.kind} />
                    <span className="font-semibold text-gray-800 text-sm flex-1 truncate">{c.title}</span>
                    <TestStatusIcons r={tr} />
                  </span>
                  <span className="mt-1 flex items-center gap-1.5 text-xs flex-wrap">
                    <span className={"w-2.5 h-2.5 rounded-full inline-block " + dot} />
                    {p.isLive ? (
                      <span className="text-green-700 font-semibold">
                        {c.has_socks_port ? `вкл · порт ${p.livePort ?? c.port}` : "вкл · DPI-обход"}
                      </span>
                    ) : p.isDead ? (
                      <span className="text-amber-700 font-semibold">
                        {c.kind === "dpi" && c.enabled
                          ? "включён, но не запущен"
                          : "процесс мёртв"}
                      </span>
                    ) : (
                      <span className="text-gray-500">
                        выключен{c.has_socks_port ? ` · порт ${portDraft[c.id] ?? c.port}` : ""}
                      </span>
                    )}
                    {c.has_socks_port && p.interceptRunning && (
                      <span className="px-1.5 py-0 rounded bg-green-100 text-green-700 font-bold">перехват</span>
                    )}
                    {c.has_socks_port && !p.interceptRunning && p.interceptOn && (
                      <span className="px-1.5 py-0 rounded bg-gray-100 text-gray-500">перехват: чекбокс вкл, релей выкл</span>
                    )}
                    {chState?.pac_channel === c.id && (
                      <span className="px-1.5 py-0 rounded bg-sky-100 text-sky-700 font-bold">PAC</span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>

          {/* СПРАВА: выбранный канал — настройки, включение, порт, панель типа, перехват. */}
          <div className="flex-1 min-w-0">
            {selectedCard && (
              <ChannelCard
                key={selectedCard.id}
                p={{
                  ...cardCtx(selectedCard),
                  footer: selectedCard.kind === "dpi" ? (
                    <ProfilesSection
                      embedded
                      profiles={profiles}
                      setProfiles={setProfiles}
                      config={config}
                      url={url}
                      setUrl={setUrl}
                      isTesting={isTesting}
                      setIsTesting={setIsTesting}
                      activeOp={activeOp}
                      setActiveOp={setActiveOp}
                    />
                  ) : undefined,
                }}
              />
            )}
          </div>
        </div>
      )}

      <div className="bg-white px-4 py-3 rounded-xl border border-gray-100">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm text-gray-600">Браузеры (PAC):</span>
          <select
            value={chState?.pac_channel || ""}
            onChange={(e) => selectPac(e.target.value)}
            title="Браузеры без расширения получают выбранный живой канал через proxy.pac, без фильтрации по доменам. Это не VPN: остальные программы выбираются правилами перехвата."
            className="border rounded-md px-2 py-1 bg-white text-gray-800 text-sm"
          >
            <option value="">выключен</option>
            {cards.filter((c) => c.supports_pac).map((c) => (
              <option key={c.id} value={c.id}>{c.title}</option>
            ))}
          </select>
        </div>
        <p className="mt-1 text-xs text-gray-500">
          PAC влияет только на браузеры и не включает канал сам. Это не VPN и не гарантия UDP/геоблока.
          {chState?.pac_channel
            ? ` Пока канал «${titleFor(chState.pac_channel)}» не включён, браузеры через PAC не пойдут.`
            : ""}
        </p>
        <p className="mt-1 text-xs text-amber-700">
          PAC-сервер (127.0.0.1:7896) работает только пока открыт ProxyHydra; прямые порты
          mihomo-каналов и winws живут и после закрытия окна.
        </p>
      </div>

      <div className="flex justify-end">
        <button
          onClick={runChannelTest}
          disabled={testRunning}
          title="Каждый канал поднимается живьём и проверяется реальными HTTP-пробами"
          className="flex items-center gap-2 bg-purple-600 hover:bg-purple-700 disabled:bg-gray-300 text-white px-4 py-2 rounded-md font-bold text-sm transition-colors"
        >
          {testRunning ? <Loader2 size={14} className="animate-spin" /> : <FlaskConical size={14} />}
          Тест каналов
        </button>
      </div>
    </div>
  );
}
