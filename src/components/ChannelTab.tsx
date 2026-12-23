import { useState, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open, confirm as tauriConfirm } from "@tauri-apps/plugin-dialog";
import { Globe, FlaskConical, Loader2, RotateCcw, Plus, MoreVertical, Pencil, Trash2, X, FileUp } from "lucide-react";
import ChannelCard, { CardIcon, type Card } from "./channels/ChannelCard";
import ProfilesSection from "./ProfilesSection";
import { testCache, testCacheSet, useTestTick, TestStatusIcons } from "./channels/TestIcons";
import { channelLiveNote, channelRuntimePort } from "./channels/channelNote";
import StabilityCapsule from "./channels/StabilityCapsule";
import PaidProfilePicker, { paidYamlProfiles } from "./channels/PaidProfilePicker";
import { useBackdropClose } from "@my-tauri-plugins/web-ui-utils/react";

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
  // Старые файлы до SSOT J2: одно правило в нескольких каналах (WARN + бейдж в UI).
  const [routeConflicts, setRouteConflicts] = useState<any[]>([]);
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
  // v2: список видимых ячеек — одиночные всегда (иначе не зарегистрировать WARP/AWG),
  // мульти-ячейка видна, если настроена/включена/работает. Незнакомый id → live/первая.
  const cards: Card[] = chState?.channels || [];
  const visibleCards = cards.filter((c) => !c.multi || Boolean(c.configured || c.enabled || c.running || c.ready));
  const liveId: string = chState?.live_id || "";
  const liveCard: Card | undefined = cards.find((c) => c.id === liveId);
  const selectedCard = visibleCards.find((c) => c.id === selectedId)
    || visibleCards.find((c) => c.id === liveId)
    || visibleCards[0];
  const pacInstance: string = chState?.pac_instance ?? chState?.pac_channel ?? "";
  // Учётки (статусы без приватных полей).
  const [creds, setCreds] = useState<any>({ present: false });
  const [warp, setWarp] = useState<any>({ present: false });
  const [warpBusy, setWarpBusy] = useState(false);
  const [awg, setAwg] = useState<any>({ has_account: false, pawg_available: false });
  const [awgBusy, setAwgBusy] = useState(false);
  const [psiphon, setPsiphon] = useState<any>({ installed: false, running: false, ready: false });
  // Страна выхода платной ячейки: SSOT — живой REST mihomo; состояние на каждую ячейку.
  const [paidBy, setPaidBy] = useState<Record<string, any>>({});
  const [paidSelBusy, setPaidSelBusy] = useState(false);
  const [paidHealthBy, setPaidHealthBy] = useState<Record<string, Record<string, any>>>({});
  const [paidHealthBusy, setPaidHealthBusy] = useState(false);
  const paidHealthKeyRef = useRef("");
  // Мульти-ячейки: мастер «+ Добавить канал», переименование и меню ячейки.
  const [wizard, setWizard] = useState<null | {
    kind: string;
    name: string;
    paidFile: string;
    credsId: string;
    busy: boolean;
    error: string;
    /// Янтарное замечание частичного успеха (креды сохранены, конфиг не собран).
    notice?: string;
  }>(null);
  // Фон мастера: закрытие только при клике, начавшемся на фоне (выделение
  // текста в input и отпускание мыши снаружи не закрывает окно).
  const wizardBackdropRef = useBackdropClose<HTMLDivElement>(() => setWizard(null), Boolean(wizard));
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState("");
  const [menuId, setMenuId] = useState<string | null>(null);
  // Инлайн-ошибки операций (22-ответ): отказ ACL/гейта обязан быть виден у
  // контрола, а не только в логе — иначе «нажал и ничего не произошло».
  const [cellErr, setCellErr] = useState<Record<string, string>>({});
  // Янтарные замечания частичного успеха (C, 22-ответ): креды сохранены, но
  // канал не включится без предпосылки (например, WARP-учётка для PMASQUE).
  const [cellNotice, setCellNotice] = useState<Record<string, string>>({});
  const setCellNoticeMsg = (id: string, msg: string) =>
    setCellNotice((m) => ({ ...m, [id]: msg }));
  const clearCellNotice = (id: string) =>
    setCellNotice((m) => {
      if (!(id in m)) return m;
      const n = { ...m };
      delete n[id];
      return n;
    });
  const [routeErr, setRouteErr] = useState<Record<string, string>>({});
  const [portErr, setPortErr] = useState<Record<string, string>>({});
  const setCellError = (id: string, msg: string) =>
    setCellErr((m) => ({ ...m, [id]: msg }));
  const clearCellError = (id: string) =>
    setCellErr((m) => {
      if (!(id in m)) return m;
      const n = { ...m };
      delete n[id];
      return n;
    });
  // Честные catch поллингов: одно сообщение на переход в ошибку, не каждые 3с.
  const statusErrRef = useRef(false);
  const routesErrRef = useRef(false);
  const stateErrRef = useRef(false);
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
        .then((s: any) => {
          if (!stop) {
            setChState(s);
            if (stateErrRef.current) stateErrRef.current = false;
          }
        })
        .catch((e: any) => {
          if (!stop && !stateErrRef.current) {
            stateErrRef.current = true;
            logMsg(`Канал: состояние ячеек недоступно: ${e}`);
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
      invoke("app_routes_list")
        .then((r: any) => {
          if (!stop) {
            setRules(Array.isArray(r?.rules) ? r.rules : []);
            setRouteConflicts(Array.isArray(r?.conflicts) ? r.conflicts : []);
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

  // Список стран платной ячейки: раз в 5с, пока ВЫБРАННАЯ платная ячейка включена.
  useEffect(() => {
    const sc = selectedCard;
    if (!sc || sc.kind !== "paid") return;
    const id = sc.id;
    if (!sc.running) {
      setPaidBy((m) => (m[id] ? { ...m, [id]: null } : m));
      return;
    }
    let stop = false;
    const refresh = () => {
      invoke("paid_countries_list", { channelId: id })
        .then((s) => { if (!stop) setPaidBy((m) => ({ ...m, [id]: s })); })
        .catch((e: any) => { if (!stop) setPaidBy((m) => ({ ...m, [id]: { available: false, reason: String(e) } })); });
    };
    refresh();
    const t = setInterval(refresh, 5000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedCard?.id, selectedCard?.kind, selectedCard?.running]);

  // Живость стран — живые пробы, поэтому один раз на «ячейка включена».
  useEffect(() => {
    const sc = selectedCard;
    if (!sc || sc.kind !== "paid") return;
    const sel = paidBy[sc.id];
    if (!sel?.available) {
      paidHealthKeyRef.current = "";
      return;
    }
    const key = `${sc.id}:${sc.running ? "up" : "down"}`;
    if (paidHealthKeyRef.current === key) return;
    paidHealthKeyRef.current = key;
    void checkPaidHealth(sc.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedCard?.id, selectedCard?.kind, selectedCard?.running, paidBy[selectedCard?.id || ""]?.available]);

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
    invoke("channels_state")
      .then((st: any) => {
        setChState(st);
        if (stateErrRef.current) stateErrRef.current = false;
      })
      .catch((e: any) => {
        // Молчаливый catch скрывал отказ ACL/бэкенда (22-ответ): одно
        // сообщение на переход в ошибку, не на каждый вызов.
        if (!stateErrRef.current) {
          stateErrRef.current = true;
          logMsg(`Канал: состояние ячеек недоступно: ${e}`);
        }
      });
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

  const titleFor = (id: string): string => {
    if (!id || id === "off") return "Выкл";
    return cards.find((c) => c.id === id)?.title || id;
  };

  // Что мешает включению — SSOT бэкенда (channels::readiness): карточка несёт ready/ready_error.
  const missingFor = (c: Card): string =>
    c.ready === false ? (c.ready_error || "канал не готов") : "";

  // Бэкенд channel_test_one/all принимает id ячейки (и легаси-токены для совместимости).
  const testKeyFor = (id: string): string => id;

  // Страны платной ячейки: живые — по пингу, непроверенные — ниже, мёртвые — в конце.
  const sortedCountries = (sel: any, health: Record<string, any>) =>
    ((sel?.countries || []) as any[])
      .slice()
      .sort((a: any, b: any) => {
        const ra = health[a.name];
        const rb = health[b.name];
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
      invoke("channels_state")
        .then((st: any) => {
          setChState(st);
          if (stateErrRef.current) stateErrRef.current = false;
        })
        .catch((e: any) => {
          if (!stateErrRef.current) {
            stateErrRef.current = true;
            logMsg(`Канал: состояние ячеек недоступно: ${e}`);
          }
        });
    }
  };

  const savePort = async (id: string) => {
    const card = ((chState?.channels || []) as Card[]).find((c) => c.id === id);
    const raw = portDraft[id] ?? String(card?.port ?? "");
    const port = Number(raw);
    if (!Number.isInteger(port) || port <= 0) {
      setPortErr((m) => ({ ...m, [id]: "порт должен быть положительным числом" }));
      logMsg("Канал: порт должен быть числом");
      return;
    }
    try {
      const st: any = await invoke("channel_set_port", { id, port });
      if (st?.error) throw st.error;
      setChState(st);
      setPortErr((m) => { const n = { ...m }; delete n[id]; return n; });
      setPortDraft((d) => { const n = { ...d }; delete n[id]; return n; });
      logMsg(`Канал: «${titleFor(id)}» — порт ${port} сохранён.`);
    } catch (e: any) {
      setPortErr((m) => ({ ...m, [id]: String(e) }));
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

  // Привязка конфига ячейки (v2): paid_profile / wg_creds. Применяется при следующем включении.
  const bindCellConfig = async (id: string, key: string, value: string, okMsg: string) => {
    try {
      const st: any = await invoke("channel_bind_config", { id, key, value });
      if (st?.error) throw st.error;
      setChState(st);
      logMsg(okMsg);
    } catch (e: any) {
      logMsg(`Канал: конфиг не привязан — ${e}`);
    }
  };

  const bindPaidProfile = async (id: string, file: string) => {
    if (!file) {
      logMsg("Канал: пустой профиль ячейке не подходит — выбери .yaml или подписку.");
      return;
    }
    await bindCellConfig(
      id, "paid_profile", file,
      `Канал: «${titleFor(id)}» → профиль «${file}». Применится при следующем включении.`,
    );
  };

  const bindWgCreds = async (id: string, credsId: string) => {
    if (!credsId) return;
    await bindCellConfig(
      id, "wg_creds", credsId,
      `Канал: «${titleFor(id)}» → WG-креды «${credsId}». Применится при следующем включении.`,
    );
  };

  const selectPaidCountry = async (channelId: string, name: string) => {
    if (!channelId || !name) return;
    setPaidSelBusy(true);
    try {
      const st: any = await invoke("paid_country_select", { channelId, name });
      setPaidBy((m) => ({ ...m, [channelId]: st }));
      logMsg(`Канал: страна выхода → ${st?.node || name}`);
    } catch (e: any) {
      logMsg(`Канал: не удалось сменить страну — ${e}`);
    } finally {
      setPaidSelBusy(false);
    }
  };

  const checkPaidHealth = async (channelId: string) => {
    setPaidHealthBusy(true);
    try {
      const r: any = await invoke("paid_countries_health", { channelId });
      setPaidHealthBy((m) => ({ ...m, [channelId]: r?.delays || {} }));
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

  // B2 UX (22-ответ): добавление профиля/подписки из карточки paid без
  // привязанного профиля — сразу привязываем новый (иначе «добавлено» и пустая
  // карточка). Привязка идёт через SSOT-команду channel_bind_config.
  const autoBindNewProfile = async (prevFiles: Set<string>, reg: any) => {
    const sc = selectedCard;
    if (!sc || sc.kind !== "paid" || String(sc.config?.paid_profile || "").trim()) return;
    const added = ((reg?.profiles || []) as any[]).find(
      (p) => typeof p.file === "string" && !p.file.startsWith("__") && !prevFiles.has(p.file),
    );
    if (!added) return;
    try {
      const st: any = await invoke("channel_bind_config", { id: sc.id, key: "paid_profile", value: added.file });
      if (st?.error) throw st.error;
      setChState(st);
      logMsg(`Канал: «${titleFor(sc.id)}» → профиль «${added.name || added.file}».`);
    } catch (e: any) {
      logMsg(`Канал: профиль добавлен, но привязать к «${titleFor(sc.id)}» не удалось: ${e}`);
    }
  };

  const addChannelPick = async (): Promise<{ file: string; error?: string }> => {
    if (listBusy) return { file: "", error: "идёт другая операция — повтори позже" };
    const path = await open({
      multiple: false,
      filters: [{ name: "Профиль mihomo/clash (YAML)", extensions: ["yaml", "yml"] }],
    });
    if (!path) return { file: "" };
    setListBusy(true);
    logMsg("Канал: добавляю профиль (имя — канон метода)...");
    const prevFiles = new Set(((registry?.profiles || []) as any[]).map((p) => String(p.file || "")));
    try {
      const reg: any = await invoke("paid_profile_add", { path: String(path) });
      setRegistry(reg);
      refreshRegistry();
      const added = ((reg?.profiles || []) as any[]).find(
        (e) => typeof e.file === "string" && !e.file.startsWith("__") && !prevFiles.has(e.file),
      );
      logMsg("Канал: профиль добавлен — выбери его в карточке «Платный».");
      await autoBindNewProfile(prevFiles, reg);
      return { file: added ? String(added.file) : "" };
    } catch (e: any) {
      logMsg(`Канал: не добавить профиль: ${e}`);
      return { file: "", error: String(e) };
    } finally {
      setListBusy(false);
    }
  };

  const addSubscription = async (): Promise<{ file: string; error?: string }> => {
    const url = subUrl.trim();
    if (!url) return { file: "" };
    if (subBusy) return { file: "", error: "идёт другая операция — повтори позже" };
    setSubBusy(true);
    setSubError("");
    logMsg("Канал: скачиваю подписку по ссылке…");
    const prevFiles = new Set(((registry?.profiles || []) as any[]).map((p) => String(p.file || "")));
    try {
      const reg: any = await invoke("paid_subscription_add", { url });
      setRegistry(reg);
      setSubUrl("");
      refreshRegistry();
      const added = ((reg?.profiles || []) as any[]).find(
        (e) => typeof e.file === "string" && !e.file.startsWith("__") && !prevFiles.has(e.file),
      );
      logMsg("Канал: подписка добавлена — выбери её в карточке «Платный».");
      await autoBindNewProfile(prevFiles, reg);
      return { file: added ? String(added.file) : "" };
    } catch (e: any) {
      const msg = String(e);
      setSubError(msg);
      logMsg(`Канал: не добавить подписку: ${msg}`);
      return { file: "", error: msg };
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

  // P18 (02-ответ): «Обновить и перезапустить канал» — строго по явному клику:
  // перекачиваем подписку и перезапускаем живой платный канал с той же
  // привязкой, чтобы новый список узлов применился сразу.
  const refreshSubscriptionAndRestart = async (entry: any) => {
    if (!entry || subBusy) return;
    const target = cards.find(
      (c) => c.kind === "paid" && c.config?.paid_profile === entry.file && c.running,
    );
    if (!target) {
      logMsg("Канал: живой платный канал с этой подпиской не найден — обнови подписку кнопкой «Обновить».");
      return;
    }
    setSubBusy(true);
    setSubError("");
    try {
      const reg: any = await invoke("paid_subscription_refresh", { fileId: entry.file });
      setRegistry(reg);
      refreshRegistry();
      logMsg(`Канал: подписка «${entry.name}» обновлена; перезапускаю «${target.title}»…`);
      try {
        await invoke("channel_enable", { id: target.id, on: false });
        await invoke("channel_enable", { id: target.id, on: true });
        logMsg(`Канал: «${target.title}» перезапущен с новым списком узлов.`);
      } catch (e: any) {
        const msg = String(e);
        setSubError(msg);
        logMsg(`Канал: подписка обновлена, но перезапустить «${target.title}» не удалось: ${msg}`);
      }
      const st: any = await invoke("channels_state");
      setChState(st);
    } catch (e: any) {
      const msg = String(e);
      setSubError(msg);
      logMsg(`Канал: не обновить подписку «${entry.name}»: ${msg}`);
    } finally {
      setSubBusy(false);
    }
  };

  // Импорт .conf: без cellId — просто в реестр кредов; с cellId — сразу привязать к ячейке.
  // Ошибка возвращается вызывающему (мастер покажет wizard.error, панель — cellErr).
  const importWgPick = async (
    cellId?: string,
    explicitName?: string,
  ): Promise<{ id: string; error: string; notice?: string }> => {
    if (listBusy) return { id: "", error: "идёт другая операция — повтори" };
    const path = await open({
      multiple: false,
      filters: [{ name: "WireGuard конфигурация", extensions: ["conf"] }],
    });
    if (!path) return { id: "", error: "" };
    setListBusy(true);
    logMsg("Канал: импортирую WireGuard .conf...");
    try {
      const args: any = { path: String(path) };
      if (explicitName && explicitName.trim()) args.name = explicitName.trim();
      const s: any = await invoke("wg_creds_import", args);
      setCreds(s);
      refreshRegistry();
      // C (22-ответ): поля created_* — SSOT ответа импорта; s.endpoint/s.name
      // относятся к первой записи и врут при мульти-кредах.
      const endpoint = String(s?.created_endpoint || s?.endpoint || "");
      const createdName = String(s?.created_name || s?.name || "");
      logMsg(`Канал: креды импортированы (${endpoint}).`);
      const createdId = s?.created_id ? String(s.created_id) : "";
      const notice = s?.prerequisite_missing
        ? `Креды сохранены (${endpoint}), но канал пока не включится: ${s.prerequisite_missing}`
        : "";
      if (notice) logMsg(`Канал: ${notice}`);
      if (cellId) {
        if (notice) setCellNoticeMsg(cellId, notice);
        else clearCellNotice(cellId);
      }
      if (cellId && createdId) {
        const st: any = await invoke("channel_bind_config", { id: cellId, key: "wg_creds", value: createdId });
        if (st?.error) throw st.error;
        setChState(st);
        clearCellError(cellId);
        logMsg(`Канал: «${titleFor(cellId)}» → WG-креды «${createdName || createdId}». Применится при следующем включении.`);
      }
      return { id: createdId, error: "", notice };
    } catch (e: any) {
      const msg = `не импортировать .conf: ${e}`;
      logMsg(`Канал: ${msg}`);
      if (cellId) setCellError(cellId, msg);
      return { id: "", error: msg };
    } finally {
      setListBusy(false);
    }
  };

  // Сброс кредов — по id записи (22-ответ): без id сбрасывается только
  // легаси-запись «wg», а не все импортированные конфиги юзера.
  const wgReset = async (credsId?: string) => {
    if (listBusy) return;
    if (!await safeConfirm(
      credsId
        ? "Сбросить эти WireGuard-креды? Ячейки, привязанные к ним, перестанут работать до нового импорта .conf."
        : "Сбросить WireGuard-креды? Каналы PMASQUE и PAWG перестанут работать до нового импорта .conf.",
    )) return;
    setListBusy(true);
    try {
      await invoke("wg_creds_reset", credsId ? { id: credsId } : {});
      setCreds({ present: false });
      refreshRegistry();
      logMsg(credsId ? `Канал: WG-креды «${credsId}» сброшены.` : "Канал: WG-креды сброшены.");
    } catch (e: any) {
      logMsg(`Канал: не сбросить креды: ${e}`);
    } finally {
      setListBusy(false);
    }
  };

  const warpAction = async (action: "register" | "reset") => {
    if (warpBusy) return;
    if (action === "reset") {
      if (liveCard?.kind === "warp" || liveCard?.kind === "psiphon") {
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
      if (liveCard?.kind === "awg" || liveCard?.kind === "pawg") {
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
    if (Array.isArray(res?.conflicts)) setRouteConflicts(res.conflicts);
  };

  // Ошибка бэкенда приходит либо строкой, либо структурой (route_conflict).
  const errText = (e: any): string =>
    typeof e === "string" ? e : (e?.message ?? String(e));

  // Нормализация пути для сверки с бэкендом (SSOT — normalize_path в Rust).
  const normPath = (v: string) =>
    v.trim().replace(/^"+|"+$/g, "").replace(/\//g, "\\").toLowerCase();
  const conflictFor = (r: any) =>
    routeConflicts.find((c: any) => c.kind === r.kind && c.value === normPath(r.value));

  const onDraft = (channel: string, patch: { kind?: string; value?: string }) =>
    setRuleDrafts((d) => ({
      ...d,
      [channel]: { ...(d[channel] || { kind: "exe", value: "" }), ...patch },
    }));

  const addRule = async (channel: string) => {
    const d = ruleDrafts[channel] || { kind: "exe", value: "" };
    if (!d.value.trim()) {
      setRouteErr((m) => ({ ...m, [channel]: "укажи путь к exe или папке" }));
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
      setRouteErr((m) => { const n = { ...m }; delete n[channel]; return n; });
      onDraft(channel, { value: "" });
      logMsg(`Перехват: правило для «${titleFor(channel)}» добавлено.`);
    } catch (e: any) {
      // SSOT J2: тот же exe/папка уже в другом канале — предложить перенос.
      if (e?.code === "route_conflict") {
        const ok = await safeConfirm(String(e.message));
        if (!ok) {
          setRouteErr((m) => ({
            ...m,
            [channel]: `правило осталось в канале «${e.existing_channel_title}»`,
          }));
          return;
        }
        try {
          const res = await invoke("app_route_move", {
            channel: e.existing_channel,
            kind: d.kind,
            value: d.value.trim(),
            toChannel: channel,
          });
          applyRoutes(res);
          setRouteErr((m) => { const n = { ...m }; delete n[channel]; return n; });
          onDraft(channel, { value: "" });
          logMsg(`Перехват: правило перенесено в «${titleFor(channel)}».`);
        } catch (e2: any) {
          const msg = errText(e2);
          setRouteErr((m) => ({ ...m, [channel]: msg }));
          logMsg(`Перехват: не перенести правило — ${msg}`);
        }
        return;
      }
      const msg = errText(e);
      setRouteErr((m) => ({ ...m, [channel]: msg }));
      logMsg(`Перехват: не добавить правило — ${msg}`);
    }
  };

  const removeRule = async (r: any) => {
    try {
      const res = await invoke("app_route_remove", {
        channel: r.channel,
        kind: r.kind,
        value: r.value,
      });
      applyRoutes(res);
      logMsg("Перехват: правило удалено.");
    } catch (e: any) {
      const msg = errText(e);
      setRouteErr((m) => ({ ...m, [r.channel]: msg }));
      logMsg(`Перехват: не удалить правило — ${msg}`);
    }
  };

  const toggleRule = async (r: any, enabled: boolean) => {
    try {
      const res = await invoke("app_route_set_enabled", {
        channel: r.channel,
        kind: r.kind,
        value: r.value,
        enabled,
      });
      applyRoutes(res);
    } catch (e: any) {
      const msg = errText(e);
      setRouteErr((m) => ({ ...m, [r.channel]: msg }));
      logMsg(`Перехват: не переключить правило — ${msg}`);
    }
  };

  // Старый конфликт (одно правило в нескольких каналах): оставить только здесь.
  const resolveConflict = async (conflict: any, keepChannel: string) => {
    try {
      const res = await invoke("app_route_resolve", {
        kind: conflict.kind,
        value: conflict.value,
        keepChannel,
      });
      applyRoutes(res);
      logMsg(`Перехват: конфликт разрешён — правило оставлено в «${titleFor(keepChannel)}».`);
    } catch (e: any) {
      const msg = errText(e);
      setRouteErr((m) => ({ ...m, [keepChannel]: msg }));
      logMsg(`Перехват: не разрешить конфликт — ${msg}`);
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

  // ==== Мульти-ячейки: мастер, переименование, удаление ====
  const startRename = (c: Card) => {
    setMenuId(null);
    setRenamingId(c.id);
    setRenameDraft(c.title);
  };

  const saveRename = async (id: string) => {
    const name = renameDraft.trim();
    if (!name) {
      setCellError(id, "имя ячейки не может быть пустым");
      logMsg("Канал: имя ячейки не может быть пустым.");
      return;
    }
    try {
      const st: any = await invoke("channel_rename", { id, name });
      if (st?.error) throw st.error;
      setChState(st);
      clearCellError(id);
      setRenamingId(null);
      logMsg(`Канал: ячейка переименована → «${name}».`);
    } catch (e: any) {
      setCellError(id, String(e));
      logMsg(`Канал: не переименовать ячейку — ${e}`);
    }
  };

  const deleteCell = async (c: Card) => {
    setMenuId(null);
    if (!await safeConfirm(`Удалить ячейку «${c.title}»? Настройки и привязка ячейки удалятся; файлы профиля и кредов останутся.`)) return;
    try {
      const st: any = await invoke("channel_delete", { id: c.id });
      if (st?.error) throw st.error;
      setChState(st);
      clearCellError(c.id);
      if (selectedId === c.id) pickChannel(st?.live_id || "");
      logMsg(`Канал: ячейка «${c.title}» удалена.`);
    } catch (e: any) {
      setCellError(c.id, String(e));
      logMsg(`Канал: не удалить ячейку — ${e}`);
    }
  };

  const openWizard = () =>
    setWizard({ kind: "", name: "", paidFile: "", credsId: "", busy: false, error: "" });

  // Этап 5 (спец): добавление профиля/подписки прямо из мастера шага 3/3 —
  // раньше без единого .yaml это был тупик. Новый файл авто-выбирается
  // в wizard.paidFile, ошибка — в wizard.error.
  const wizardAddYaml = async () => {
    const r = await addChannelPick();
    if (r.error) {
      setWizard((w) => w ? { ...w, error: r.error! } : w);
    } else if (r.file) {
      setWizard((w) => w ? { ...w, paidFile: r.file, error: "" } : w);
    }
  };

  const wizardAddSubscription = async () => {
    const r = await addSubscription();
    if (r.error) {
      setWizard((w) => w ? { ...w, error: r.error! } : w);
    } else if (r.file) {
      setWizard((w) => w ? { ...w, paidFile: r.file, error: "" } : w);
    }
  };

  const wizardImportWg = async () => {
    if (!wizard || listBusy) return;
    const res = await importWgPick(undefined, wizard.name);
    if (res.id) {
      setWizard((w) => w ? { ...w, credsId: res.id, error: "", notice: res.notice } : w);
    } else if (res.error) {
      setWizard((w) => w ? { ...w, error: res.error } : w);
    }
  };

  const createFromWizard = async () => {
    if (!wizard) return;
    const kind = wizard.kind;
    const name = wizard.name.trim();
    if (!kind || !name) {
      setWizard((w) => w ? { ...w, error: "Укажи тип и имя ячейки." } : w);
      return;
    }
    if (kind === "paid" && !wizard.paidFile) {
      setWizard((w) => w ? { ...w, error: "Выбери профиль .yaml или подписку." } : w);
      return;
    }
    if (kind !== "paid" && !wizard.credsId) {
      setWizard((w) => w ? { ...w, error: "Импортируй .conf или выбери креды." } : w);
      return;
    }
    const config = kind === "paid"
      ? { paid_profile: wizard.paidFile }
      : { wg_creds: wizard.credsId };
    setWizard((w) => w ? { ...w, busy: true, error: "" } : w);
    try {
      const id: string = await invoke("channel_add", { kind, name, config });
      setWizard(null);
      pickChannel(id);
      refreshRegistry();
      const st: any = await invoke("channels_state");
      setChState(st);
      logMsg(`Канал: ячейка «${name}» добавлена.`);
    } catch (e: any) {
      setWizard((w) => w ? { ...w, busy: false, error: String(e) } : w);
    }
  };

  const cardCtx = (c: Card) => {
    const isLive = Boolean(c.running);
    const isDead = !isLive && (
      (liveId === c.id && mode !== "off" && !ch?.running)
      || (c.kind === "dpi" && c.enabled)
    );
    const myRules = rules
      .map((r: any, index: number) => ({
        r,
        index,
        // Стабильный ключ: индекс в общем массиве сдвигается поллингом.
        key: `${r.channel}\u0000${r.kind}\u0000${r.value}`,
        conflict: conflictFor(r),
      }))
      .filter(({ r }) => (r.channel || "") === c.id);
    // chState и ch опрашиваются НЕЗАВИСИМО: при ошибке channel_status ch=null,
    // а свежий chState ещё может говорить running=true. Функция обязана пережить null.
    const liveNote = channelLiveNote(c.kind, isLive && liveCard?.id === c.id ? ch : null);
    const paidSelFor = c.kind === "paid" ? (paidBy[c.id] ?? null) : null;
    const paidHealthFor = paidHealthBy[c.id] || {};
    return {
      card: c, isLive, isDead, channelBusy, missing: missingFor(c), liveNote,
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
      portErr: portErr[c.id] ?? "",
      routeErr: routeErr[c.id] ?? "",
      dpiProbe, dpiProbeBusy, dpiProbeTarget, onProbeDpi: probeDpi,
      onDpiProbeTarget: (field: "host" | "port", value: string) =>
        setDpiProbeTarget((target) => ({ ...target, [field]: value })),
      myRules, ruleDrafts,

      onEnable: enableChannel, onRetest: retestOne, onPortDraft, onSavePort: savePort,
      onPaidProfile: bindPaidProfile, onAddYaml: addChannelPick, onDeleteEntry: deleteEntry,
      onAddSubscription: addSubscription, onRefreshSubscription: refreshSubscription,
      onRefreshRestartSubscription: refreshSubscriptionAndRestart,
      subUrl, onSubUrl: setSubUrl, subBusy, subError,
      onImportWg: importWgPick, onBindWg: bindWgCreds, onWgReset: wgReset, onWarp: warpAction, onAwg: awgAction,
      onPaidCountry: selectPaidCountry, onPaidHealth: checkPaidHealth, onSaveDpi: saveDpiProfile,
      onDraft, onAddRule: addRule, onRemoveRule: removeRule, onToggleRule: toggleRule,
      onResolveConflict: resolveConflict, channelTitle: titleFor,
      chState, registry, config, profiles, creds, hasCreds, warp, hasWarpAccount, awg, awgBusy,
      hasAwgAccount, psiphon, listBusy, paidSel: paidSelFor, paidSelBusy, paidHealth: paidHealthFor, paidHealthBusy,
      paidCountriesSorted: sortedCountries(paidSelFor, paidHealthFor),
    };
  };

  const liveCards = cards.filter((c) => c.running);
  const pacCard = cards.find((c) => c.id === pacInstance);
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

        {pacInstance && (
          <p className="mt-1 text-xs text-gray-500">
            PAC указывает на порт канала «{titleFor(pacInstance)}». Пока канал не включён,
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
            <button
              onClick={openWizard}
              className="flex items-center justify-center gap-1.5 w-full rounded-lg border border-dashed border-sky-300 px-3 py-2 text-sky-700 hover:bg-sky-50 text-sm font-semibold"
            >
              <Plus size={14} /> Добавить канал
            </button>
            {visibleCards.map((c) => {
              const p = cardCtx(c);
              const sel = selectedCard?.id === c.id;
              const tr = testCache.results[testKeyFor(c.id)];
              const dot = p.isLive ? "bg-green-500" : p.isDead ? "bg-amber-500" : "bg-red-500";
              // Стабильность (Этап 4): капсула рядом со статусом, только когда
              // пробы уже есть (иначе не рисуем фиктивные цифры).
              const st = (c as any).stability;
              const stProbes = Number(st?.probes ?? 0);
              const stPercent = Number(st?.percent ?? 0);
              const stSufficient = Boolean(st?.sufficient);
              const openMenu = menuId === c.id;
              return (
                <div
                  key={c.id}
                  className={
                    "relative rounded-lg border transition-colors " +
                    (sel
                      ? "bg-sky-50 border-sky-300 shadow-sm"
                      : "bg-white border-gray-100 hover:bg-gray-50")
                  }
                >
                  {renamingId === c.id ? (
                    <div className="p-2">
                      <div className="flex items-center gap-1">
                        <input
                          autoFocus
                          value={renameDraft}
                          onChange={(e) => setRenameDraft(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") void saveRename(c.id);
                            if (e.key === "Escape") setRenamingId(null);
                          }}
                          className="border rounded px-2 py-1 text-sm flex-1 min-w-0"
                        />
                        <button
                          onClick={() => void saveRename(c.id)}
                          className="px-2 py-1 rounded bg-sky-600 text-white text-xs font-semibold"
                        >
                          OK
                        </button>
                        <button
                          onClick={() => setRenamingId(null)}
                          title="Отменить"
                          className="px-2 py-1 rounded border text-xs"
                        >
                          ×
                        </button>
                      </div>
                      {cellErr[c.id] && (
                        <p className="mt-1 text-xs text-red-600 break-words">{cellErr[c.id]}</p>
                      )}
                      {cellNotice[c.id] && (
                        <p className="mt-1 text-xs text-amber-700 break-words">{cellNotice[c.id]}</p>
                      )}
                    </div>
                  ) : (
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() => pickChannel(c.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") pickChannel(c.id);
                      }}
                      title={p.missing ? `Не готов: ${p.missing}` : c.title}
                      className="text-left px-3 py-2 cursor-pointer"
                    >
                      <span className="flex items-center gap-2">
                        <CardIcon kind={c.kind} />
                        <span className="min-w-0 flex-1">
                          <span className="block font-semibold text-gray-800 text-sm truncate">{c.title}</span>
                          {c.multi && c.type_title && (
                            <span className="block text-[11px] text-gray-500 truncate">{c.type_title}</span>
                          )}
                        </span>
                        <TestStatusIcons r={tr} />
                        {c.multi && (
                          <button
                            onClick={(e) => { e.stopPropagation(); setMenuId(openMenu ? null : c.id); }}
                            title="Переименовать или удалить ячейку"
                            className="p-1 rounded text-gray-400 hover:text-gray-700 hover:bg-gray-100"
                          >
                            <MoreVertical size={14} />
                          </button>
                        )}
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
                        {stProbes > 0 && (
                          <StabilityCapsule
                            st={st}
                            size="xs"
                            showLabel={false}
                            title={`Стабильность: ${stPercent}% (успешных ${st?.ok ?? 0} из ${stProbes} проб за ${st?.window_hours ?? 24}ч, покрытие ${st?.covered_hours ?? 0}ч)${stSufficient ? "" : " — данных мало для вердикта"}`}
                          />
                        )}
                        {c.has_socks_port && !p.interceptRunning && p.interceptOn && (
                          <span className="px-1.5 py-0 rounded bg-gray-100 text-gray-500">перехват: чекбокс вкл, релей выкл</span>
                        )}
                        {pacInstance === c.id && (
                          <span className="px-1.5 py-0 rounded bg-sky-100 text-sky-700 font-bold">PAC</span>
                        )}
                      </span>
                    </div>
                  )}
                  {openMenu && renamingId !== c.id && (
                    <div className="absolute right-1 top-8 z-20 bg-white border border-gray-200 rounded-md shadow-lg py-1 text-xs min-w-[160px]">
                      <button
                        onClick={(e) => { e.stopPropagation(); startRename(c); }}
                        className="w-full text-left px-3 py-1.5 hover:bg-gray-50 flex items-center gap-1.5"
                      >
                        <Pencil size={12} /> Переименовать
                      </button>
                      <button
                        onClick={(e) => { e.stopPropagation(); void deleteCell(c); }}
                        className="w-full text-left px-3 py-1.5 hover:bg-red-50 text-red-600 flex items-center gap-1.5"
                      >
                        <Trash2 size={12} /> Удалить ячейку
                      </button>
                    </div>
                  )}
                  {renamingId !== c.id && cellErr[c.id] && (
                    <p className="px-3 pb-2 text-xs text-red-600 break-words">{cellErr[c.id]}</p>
                  )}
                  {renamingId !== c.id && cellNotice[c.id] && (
                    <p className="px-3 pb-2 text-xs text-amber-700 break-words">{cellNotice[c.id]}</p>
                  )}
                </div>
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
                      dpiActive={cards.some((c) => c.kind === "dpi" && c.running)}
                      activeInterceptChannels={relayActiveCh
                        .filter((x: any) => x.id !== "dpi")
                        .map((x: any) => titleFor(x.id))}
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
            value={pacInstance}
            onChange={(e) => selectPac(e.target.value)}
            title="Браузеры без расширения получают выбранный живой канал через proxy.pac, без фильтрации по доменам. Это не VPN: остальные программы выбираются правилами перехвата."
            className="border rounded-md px-2 py-1 bg-white text-gray-800 text-sm"
          >
            <option value="">выключен</option>
            {visibleCards.filter((c) => c.supports_pac).map((c) => (
              <option key={c.id} value={c.id}>
                {c.title}{c.multi && c.type_title ? ` (${c.type_title})` : ""}
              </option>
            ))}
          </select>
        </div>
        <p className="mt-1 text-xs text-gray-500">
          PAC влияет только на браузеры и не включает канал сам. Это не VPN и не гарантия UDP/геоблока.
          {pacInstance
            ? ` Пока канал «${titleFor(pacInstance)}» не включён, браузеры через PAC не пойдут.`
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

      {wizard && (() => {
        const yaml = paidYamlProfiles(registry);
        const wgList = (creds?.creds || []) as any[];
        const types = [
          { kind: "paid", title: "Платный", hint: "профиль .yaml или подписка" },
          { kind: "wg", title: "WG через WARP MASQUE", hint: "WireGuard .conf + WARP-учётка" },
          { kind: "pawg", title: "AWG Proton WARP", hint: "WireGuard .conf + AWG-учётка" },
        ];
        return (
          <div
            ref={wizardBackdropRef}
            className="fixed inset-0 z-50 bg-black/30 flex items-center justify-center p-4"
          >
            <div className="bg-white rounded-xl shadow-xl w-full max-w-lg p-4 max-h-[90vh] overflow-y-auto">
              <div className="flex items-center justify-between gap-2">
                <h4 className="font-bold text-gray-800">Новый канал</h4>
                <button
                  onClick={() => setWizard(null)}
                  title="Закрыть"
                  className="p-1 rounded hover:bg-gray-100 text-gray-500"
                >
                  <X size={16} />
                </button>
              </div>

              <div className="mt-3">
                <label className="text-xs text-gray-600 font-semibold">Тип канала</label>
                <div className="mt-1 grid grid-cols-1 gap-2">
                  {types.map((t) => {
                    const active = wizard.kind === t.kind;
                    return (
                      <button
                        key={t.kind}
                        onClick={() => setWizard((w) => w ? { ...w, kind: t.kind, error: "" } : w)}
                        className={`text-left rounded-lg border px-3 py-2 transition-colors ${
                          active
                            ? "border-sky-500 bg-sky-50 ring-1 ring-sky-400"
                            : "border-gray-200 hover:border-sky-300 hover:bg-sky-50"
                        }`}
                      >
                        <span className="block font-semibold text-gray-800 text-sm">
                          {t.title}
                        </span>
                        <span className="block text-xs text-gray-500">{t.hint}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="mt-3 flex flex-col gap-1">
                <label className="text-xs text-gray-600 font-semibold">
                  Имя ячейки (видно в списке слева; должно быть уникальным)
                </label>
                <input
                  value={wizard.name}
                  onChange={(e) => setWizard((w) => w ? { ...w, name: e.target.value, error: "" } : w)}
                  placeholder="Например: Proton NL"
                  className="border rounded px-2 py-1.5 text-sm"
                />
              </div>

              <div className="mt-3">
                {!wizard.kind ? (
                  <p className="text-xs text-gray-500">
                    Выбери тип канала — ниже появится его конфигурация.
                  </p>
                ) : wizard.kind === "paid" ? (
                  <PaidProfilePicker
                    yaml={yaml}
                    value={wizard.paidFile}
                    onChange={(file) => setWizard((w) => w ? { ...w, paidFile: file, error: "" } : w)}
                    onAddYaml={() => void wizardAddYaml()}
                    listBusy={listBusy}
                    subUrl={subUrl}
                    onSubUrl={setSubUrl}
                    onAddSubscription={() => void wizardAddSubscription()}
                    subBusy={subBusy}
                    subError={""}
                  />
                ) : (
                  <div className="flex flex-col gap-2 text-sm border border-sky-200 bg-sky-50 rounded-lg p-3">
                    <label className="text-xs text-gray-600 font-semibold">
                      WireGuard-креды для этой ячейки:
                    </label>
                    <select
                      value={wizard.credsId}
                      onChange={(e) => setWizard((w) => w ? { ...w, credsId: e.target.value, error: "" } : w)}
                      className="border rounded px-2 py-1.5"
                    >
                      <option value="">— выбери или импортируй —</option>
                      {wgList.map((c: any) => (
                        <option key={c.id} value={c.id}>{c.name} · {c.endpoint}</option>
                      ))}
                    </select>
                    <button
                      onClick={() => void wizardImportWg()}
                      disabled={listBusy}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-600 hover:bg-emerald-700 disabled:bg-gray-300 text-white font-semibold text-sm self-start"
                    >
                      <FileUp size={12} /> Импортировать .conf
                    </button>
                  </div>
                )}
              </div>

              {wizard.error && <p className="mt-2 text-xs text-red-600 break-words">{wizard.error}</p>}
              {wizard.notice && (
                <p className="mt-1 text-xs text-amber-700 break-words">{wizard.notice}</p>
              )}

              <div className="mt-4 flex justify-end gap-2">
                <button
                  onClick={() => setWizard(null)}
                  className="px-3 py-1 rounded border text-sm"
                >
                  Отмена
                </button>
                <button
                  onClick={() => void createFromWizard()}
                  disabled={wizard.busy}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-sky-600 hover:bg-sky-700 disabled:bg-gray-300 text-white text-sm font-semibold"
                >
                  {wizard.busy && <Loader2 size={12} className="animate-spin" />} Создать
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
