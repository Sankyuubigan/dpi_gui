import { useState, useEffect, useRef, type Dispatch, type SetStateAction } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open, confirm as tauriConfirm } from "@tauri-apps/plugin-dialog";
import { Globe, FlaskConical, Loader2, RotateCcw, Plus, MoreVertical, Pencil, Trash2, X, FileUp } from "lucide-react";
import ChannelCard, { CardIcon, type Card } from "./channels/ChannelCard";
import ProfilesSection from "./ProfilesSection";
import { testCache, testCacheSet, useTestTick, TestStatusIcons } from "./channels/TestIcons";
import { channelLiveNote, channelRuntimePort } from "./channels/channelNote";
import StabilityCapsule, { stabilityTitle } from "./channels/StabilityCapsule";
import PaidSubscriptionFields from "./channels/PaidProfilePicker";
import ComboMembersEditor, { type ComboMemberOption } from "./channels/ComboMembersEditor";
import { useBackdropClose } from "@my-tauri-plugins/web-ui-utils/react";

/// Мягкое предупреждение после выбора выхода (без confirm): группа без живых
/// нод или с нестабильными нодами / не отвечающая прямая нода. Пустая строка —
/// всё в порядке.
function paidSelectionWarning(st: any, health: Record<string, any>): string {
  const kind = String(st?.selected_kind || "");
  const selected = String(st?.selected || "");
  if (kind === "group") {
    const c = ((st?.countries || []) as any[]).find((x: any) => x.name === selected);
    const h = health[selected];
    if (h && (h.alive === false || h.status === "dead")) {
      return `В группе «${selected}» сейчас нет живых нод — проверь ещё раз или выбери другую.`;
    }
    const unst = Number(c?.stability?.unstable ?? 0);
    const rated = Number(c?.stability?.rated ?? 0);
    if (unst > 0) {
      return `В группе «${selected}» нестабильных нод: ${unst} из ${rated} проверенных — если сайты тупят, выбери другую.`;
    }
  } else if (kind === "node") {
    const n = ((st?.direct_nodes || []) as any[]).find((x: any) => x.name === selected);
    if (n && n.alive === false) {
      return `Нода «${selected}» не отвечает по последним данным ядра.`;
    }
    if (st?.node_stability?.unstable) {
      return `Нода «${selected}» нестабильна: ${Number(st.node_stability.fail ?? 0)}/${Number(st.node_stability.probes ?? 0)} сбоев за 24ч.`;
    }
  }
  return "";
}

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
  const [config, setConfig] = useState<any>(null);
  const [profiles, setProfiles] = useState<any[]>([]);
  // Живой статус ядра: опрос 3с — мёртвый процесс ≠ зелёный бейдж (§2.2).
  const [ch, setCh] = useState<any>(null);
  const [channelBusy, setChannelBusy] = useState(false);
  const [fixBusy, setFixBusy] = useState(false);
  const [listBusy, setListBusy] = useState(false);
  // Правила перехвата (общий файл, у каждого правила свой channel) + релей.
  const [rules, setRules] = useState<any[]>([]);
  // Старые файлы до SSOT J2: одно правило в нескольких каналах (WARN + бейдж в UI).
  const [routeConflicts, setRouteConflicts] = useState<any[]>([]);
  const [relay, setRelay] = useState<any>(null);
  const [relayBusy, setRelayBusy] = useState(false);
  const [ruleDrafts, setRuleDrafts] = useState<Record<string, { kind: string; value: string }>>({});
  const [portDraft, setPortDraft] = useState<Record<string, string>>({});
  const [dpiProbeBusy, setDpiProbeBusy] = useState(false);
  const [dpiPreflightWarning, setDpiPreflightWarning] = useState("");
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
  // Универсальные туннельные каналы — кандидаты в участники комбо (валидация
  // в channels::validate_combo_config_in: без DPI/комбо; здесь только список).
  const comboAvailable: ComboMemberOption[] = cards
    .filter((c) => c.kind !== "combo" && c.egress_scope === "tunnel")
    .map((c) => ({ id: c.id, title: c.title, kind: c.kind, port: c.port, running: c.running }));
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
  const [paidSelBusy, setPaidSelBusy] = useState<Record<string, boolean>>({});
  const [paidHealthBy, setPaidHealthBy] = useState<Record<string, Record<string, any>>>({});
  const [paidHealthBusy, setPaidHealthBusy] = useState<Record<string, boolean>>({});
  const [paidWarnBy, setPaidWarnBy] = useState<Record<string, string>>({});
  // Время последнего авто-чека health по id (мс): не чаще раза в 5 минут.
  const paidHealthKeyRef = useRef<Record<string, number>>({});
  // Мульти-ячейки: мастер «+ Добавить канал», переименование и меню ячейки.
  const [wizard, setWizard] = useState<null | {
    kind: string;
    name: string;
    paidInput: string;
    paidYamlPath: string;
    paidYamlName: string;
    credsId: string;
    members: string[];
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
  const testRunning = testCache.running;
  const testProgress = testCache.progress;
  const [testNow, setTestNow] = useState(() => Date.now());

  // Живой таймер прогресса «Тест каналов»: прошедшее время/оценка остатка
  // обновляются раз в секунду, не дожидаясь следующего события бэкенда.
  useEffect(() => {
    if (!testRunning) return;
    setTestNow(Date.now());
    const t = setInterval(() => setTestNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [testRunning]);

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
      setPaidHealthBy((m) => {
        if (!(id in m)) return m;
        const n = { ...m };
        delete n[id];
        return n;
      });
      setPaidWarnBy((m) => {
        if (!(id in m)) return m;
        const n = { ...m };
        delete n[id];
        return n;
      });
      delete paidHealthKeyRef.current[id];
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

  // Живость стран — разовая живая проба; повторный авто-чек не чаще 5 мин
  // на ячейку (переключение между карточками не спамит TLS-пробами).
  useEffect(() => {
    const sc = selectedCard;
    if (!sc || sc.kind !== "paid" || !sc.running) return;
    const sel = paidBy[sc.id];
    if (!sel?.available) return;
    const now = Date.now();
    const last = paidHealthKeyRef.current[sc.id] ?? 0;
    if (last && now - last < 5 * 60 * 1000) return;
    paidHealthKeyRef.current[sc.id] = now;
    void checkPaidHealth(sc.id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedCard?.id, selectedCard?.kind, selectedCard?.running, paidBy[selectedCard?.id || ""]?.available]);

  async function safeConfirm(msg: string): Promise<boolean> {
    try { return await tauriConfirm(msg); }
    catch { logMsg(`Диалог подтверждения недоступен: ${msg}`); return false; }
  }

  function refreshRegistry() {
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

  // Состав/приоритет участников комбо (25.12.26): порядок = приоритет
  // sticky-failover. Бэкенд валидирует и hot-update'ит живой listener без
  // рестарта и разрыва сессий (channels::set_combo_members).
  const saveComboMembers = async (id: string, members: string[]): Promise<string | null> => {
    if (listBusy) return "идёт другая операция — повтори";
    setListBusy(true);
    try {
      const st: any = await invoke("channel_set_combo_members", { id, members });
      if (st?.error) throw st.error;
      setChState(st);
      clearCellError(id);
      setCellNoticeMsg(id, `Состав комбо сохранён: ${members.map((m) => titleFor(m)).join(" → ")}.`);
      invoke("channel_status").then(setCh).catch(() => {});
      logMsg(`Канал: комбо «${titleFor(id)}» — приоритет участников обновлён (${members.length}).`);
      return null;
    } catch (e: any) {
      setCellError(id, String(e));
      logMsg(`Канал: состав комбо не сохранён — ${e}`);
      return String(e);
    } finally {
      setListBusy(false);
    }
  };

  const bindWgCreds = async (id: string, credsId: string) => {    if (!credsId) return;
    await bindCellConfig(
      id, "wg_creds", credsId,
      `Канал: «${titleFor(id)}» → WG-креды «${credsId}». Применится при следующем включении.`,
    );
  };

  const selectPaidCountry = async (channelId: string, name: string) => {
    if (!channelId || !name) return;
    setPaidSelBusy((m) => ({ ...m, [channelId]: true }));
    setPaidWarnBy((m) => {
      if (!(channelId in m)) return m;
      const n = { ...m };
      delete n[channelId];
      return n;
    });
    try {
      const st: any = await invoke("paid_country_select", { channelId, name });
      setPaidBy((m) => ({ ...m, [channelId]: st }));
      const warning = paidSelectionWarning(st, paidHealthBy[channelId] || {});
      if (warning) {
        setPaidWarnBy((m) => ({ ...m, [channelId]: warning }));
      }
      logMsg(`Канал: выход → ${st?.node || name}${warning ? ` (${warning})` : ""}`);
    } catch (e: any) {
      logMsg(`Канал: не удалось сменить выход — ${e}`);
    } finally {
      setPaidSelBusy((m) => ({ ...m, [channelId]: false }));
    }
  };

  const checkPaidHealth = async (channelId: string) => {
    setPaidHealthBusy((m) => ({ ...m, [channelId]: true }));
    try {
      const r: any = await invoke("paid_countries_health", { channelId });
      setPaidHealthBy((m) => ({ ...m, [channelId]: r?.delays || {} }));
      paidHealthKeyRef.current[channelId] = Date.now();
      const vals = Object.values(r?.delays || {}) as any[];
      const alive = vals.filter((v) => v?.alive).length;
      const errors = vals.filter((v) => v?.status === "error").length;
      logMsg(`Канал: группы проверены — живых ${alive} из ${vals.length}${errors ? `, ошибок проверки ${errors}` : ""}`);
    } catch (e: any) {
      logMsg(`Канал: проверка групп не удалась — ${e}`);
    } finally {
      setPaidHealthBusy((m) => ({ ...m, [channelId]: false }));
    }
  };

  // Сброс кэша живых проб и замечаний канала (после замены/обновления подписки
  // и при остановке): старые X/Y и предупреждения больше не актуальны.
  const resetPaidHealth = (id: string) => {
    setPaidHealthBy((m) => {
      if (!(id in m)) return m;
      const n = { ...m };
      delete n[id];
      return n;
    });
    setPaidWarnBy((m) => {
      if (!(id in m)) return m;
      const n = { ...m };
      delete n[id];
      return n;
    });
    delete paidHealthKeyRef.current[id];
  };

  const runChannelTest = async () => {
    if (testCache.running) return;
    const now = Date.now();
    testCacheSet({
      running: true,
      results: {},
      progress: {
        index: 0, total: 0, name: "", stage: "подготовка",
        startedAt: now, stageStartedAt: now, channelStartedAt: now,
        done: 0, durations: [],
      },
    });
    logMsg("Канал: тестирую каналы живьём (ютуб/гео/страна/скорость; мёртвые каналы ждут таймауты — обычно 1–6 мин)...");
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
      testCacheSet({ running: false, progress: null });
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
    const previous = String(config.dpiProfile || "");
    const next = { ...config, dpiProfile: name };
    setConfig(next);
    try {
      await invoke("save_config", { config: next });
      logMsg(`Канал: DPI-профиль «${name || "не выбран"}» сохранён.`);
      if (liveId === "dpi" && name.trim()) {
        setDpiPreflightWarning("");
        // Этап 4.2 ответа спеца 05: при подтверждённом test_stand_parallel
        // проверяем кандидата на тест-стенде ДО перезапуска живого канала.
        try {
          const cand: any = await invoke("dpi_profile_preflight", {
            profileName: name,
            previousProfile: previous || null,
            candidate: true,
          });
          if (cand?.skipped) {
            logMsg(`Канал: preflight кандидата пропущен — ${cand?.note ?? cand?.reason ?? "нет test_stand_parallel"}`);
          } else if (cand?.report) {
            const overall = String(cand.report.overall ?? "unknown");
            logMsg(`Канал: preflight кандидата «${name}» — overall=${overall}.`);
            if (cand.warning) {
              setDpiPreflightWarning(String(cand.warning));
              logMsg(`Канал: ВНИМАНИЕ: ${cand.warning}`);
            }
          }
        } catch (e: any) {
          logMsg(`Канал: preflight кандидата не выполнен — ${e}`);
        }
        logMsg("Канал: DPI-профиль изменён на активном канале — перезапускаю обход...");
        await enableChannel("dpi", true);
        // После запуска нового winws/winws2 всегда проверяем живой DPI-пул:
        // сломанный профиль не должен молча оставлять Discord без TLS.
        try {
          const live: any = await invoke("dpi_profile_preflight", {
            profileName: name,
            previousProfile: previous || null,
            candidate: false,
          });
          if (live?.warning) {
            setDpiPreflightWarning(String(live.warning));
            logMsg(`Канал: ВНИМАНИЕ: ${live.warning}`);
          } else if (live?.report) {
            logMsg(`Канал: preflight профиля «${name}» — overall=${live.report.overall ?? "unknown"}.`);
          }
        } catch (e: any) {
          logMsg(`Канал: preflight профиля не выполнен — ${e}`);
        }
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

  // Подписка принадлежит конкретному платному каналу (paid_channels/<id>).
  // Возвращают "" при успехе или текст ошибки (панель показывает его inline).
  const paidRefresh = async (id: string, name: string): Promise<string> => {
    try {
      const res: any = await invoke("paid_channel_refresh", { id });
      if (res?.state) setChState(res.state);
      resetPaidHealth(id);
      logMsg(`Канал: подписка «${name}» обновлена. Если канал включён — перезапусти его, чтобы применить новый список узлов.`);
      return "";
    } catch (e: any) {
      const msg = String(e);
      logMsg(`Канал: не обновить подписку «${name}»: ${msg}`);
      return msg;
    }
  };

  const paidRefreshAndRestart = async (c: Card, name: string): Promise<string> => {
    const err = await paidRefresh(c.id, name);
    if (err) return err;
    if (!c.running) {
      logMsg(`Канал: «${name}» не включён — новый список узлов применится при следующем включении.`);
      return "";
    }
    try {
      logMsg(`Канал: перезапускаю «${name}» с новым списком узлов…`);
      await invoke("channel_enable", { id: c.id, on: false });
      await invoke("channel_enable", { id: c.id, on: true });
      logMsg(`Канал: «${name}» перезапущен.`);
      return "";
    } catch (e: any) {
      const msg = String(e);
      logMsg(`Канал: подписка обновлена, но перезапустить «${name}» не удалось: ${msg}`);
      return msg;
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

  // Выключить все включённые каналы: каждый channel_enable(off) гасит свой
  // процесс/транспорт и его перехват. Ошибки по одному каналу не прерывают
  // остальные — в лог уходит список невыключенных.
  const disableAllChannels = async () => {
    if (channelBusy) return;
    const targets = cards.filter((c) => c.enabled || c.running);
    if (targets.length === 0) {
      logMsg("Канал: включённых каналов нет.");
      return;
    }
    setChannelBusy(true);
    logMsg(`Канал: выключаю все каналы (${targets.map((c) => c.title).join(", ")})…`);
    const failed: string[] = [];
    for (const c of targets) {
      try {
        const st: any = await invoke("channel_enable", { id: c.id, on: false });
        if (st?.error) throw st.error;
        setChState(st);
      } catch (e: any) {
        failed.push(`«${c.title}»: ${String(e)}`);
      }
    }
    try {
      const st: any = await invoke("channels_state");
      if (!st?.error) setChState(st);
      const live: any = await invoke("channel_status");
      setCh(live);
    } catch { /* штатный опрос через 3с */ }
    logMsg(failed.length === 0
      ? "Канал: все каналы выключены."
      : `Канал: не все каналы выключены — ${failed.join("; ")}`);
    setChannelBusy(false);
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
    const tail = c.kind === "paid"
      ? "подписка и её файлы удалятся"
      : "файлы профиля и кредов останутся";
    if (!await safeConfirm(`Удалить ячейку «${c.title}»? Настройки и привязка ячейки удалятся; ${tail}.`)) return;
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
    setWizard({
      kind: "", name: "", paidInput: "", paidYamlPath: "", paidYamlName: "",
      credsId: "", members: [], busy: false, error: "",
    });

  const wizardPickYaml = async () => {
    if (!wizard || wizard.busy) return;
    const path = await open({
      multiple: false,
      filters: [{ name: "Профиль mihomo/clash (YAML)", extensions: ["yaml", "yml"] }],
    });
    if (!path) return;
    const full = String(path);
    const base = full.split(/[\\/]/).pop() || full;
    setWizard((w) => w ? { ...w, paidYamlPath: full, paidYamlName: base, error: "" } : w);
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
      setWizard((w) => w ? { ...w, error: "Укажи тип и имя канала." } : w);
      return;
    }
    if (kind === "combo") {
      if (wizard.members.length === 0) {
        setWizard((w) => w ? { ...w, error: "Выбери хотя бы один универсальный канал-участник." } : w);
        return;
      }
      setWizard((w) => w ? { ...w, busy: true, error: "" } : w);
      try {
        const id: string = await invoke("channel_add", {
          kind,
          name,
          config: { members: wizard.members },
        });
        setWizard(null);
        pickChannel(id);
        refreshRegistry();
        const st: any = await invoke("channels_state");
        setChState(st);
        logMsg(`Канал: комбо «${name}» создано (${wizard.members.length} уч.).`);
      } catch (e: any) {
        setWizard((w) => w ? { ...w, busy: false, error: String(e) } : w);
      }
      return;
    }
    if (kind === "paid") {
      if (!wizard.paidInput.trim() && !wizard.paidYamlPath) {
        setWizard((w) => w ? { ...w, error: "Вставь ссылку/содержимое подписки или выбери .yaml-файл." } : w);
        return;
      }
      setWizard((w) => w ? { ...w, busy: true, error: "" } : w);
      try {
        const res: any = await invoke("paid_channel_create", {
          name,
          input: wizard.paidInput.trim() || null,
          path: wizard.paidYamlPath || null,
        });
        const id = String(res?.id || "");
        if (!id) throw "бэкенд не вернул id канала";
        if (res?.state) setChState(res.state);
        setWizard(null);
        pickChannel(id);
        refreshRegistry();
        logMsg(`Канал: платный канал «${name}» создан с подпиской.`);
      } catch (e: any) {
        setWizard((w) => w ? { ...w, busy: false, error: String(e) } : w);
      }
      return;
    }
    if (!wizard.credsId) {
      setWizard((w) => w ? { ...w, error: "Импортируй .conf или выбери креды." } : w);
      return;
    }
    setWizard((w) => w ? { ...w, busy: true, error: "" } : w);
    try {
      const id: string = await invoke("channel_add", {
        kind,
        name,
        config: { wg_creds: wizard.credsId },
      });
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

      // Комбо (25.12.26): список карточек для выбора участников + сохранение
      // приоритета. Доступные участники фильтрует ComboMembersEditor/ChannelCard.
      cards, onComboMembers: saveComboMembers,
      onEnable: enableChannel, onRetest: retestOne, onPortDraft, onSavePort: savePort,
      onRefreshSubscription: paidRefresh,
      onRefreshRestartSubscription: paidRefreshAndRestart,
      confirm: safeConfirm,
      onImportWg: importWgPick, onBindWg: bindWgCreds, onWgReset: wgReset, onWarp: warpAction, onAwg: awgAction,
      onPaidCountry: selectPaidCountry, onPaidHealth: checkPaidHealth, onSaveDpi: saveDpiProfile,
      onDraft, onAddRule: addRule, onRemoveRule: removeRule, onToggleRule: toggleRule,
      onResolveConflict: resolveConflict, channelTitle: titleFor,
      chState, config, profiles, creds, hasCreds, warp, hasWarpAccount, awg, awgBusy,
      hasAwgAccount, psiphon, listBusy, paidSel: paidSelFor,
      paidSelBusy: Boolean(paidSelBusy[c.id]),
      paidHealth: paidHealthFor,
      paidHealthBusy: Boolean(paidHealthBusy[c.id]),
      paidWarn: paidWarnBy[c.id] ?? "",
    };
  };

  const liveCards = cards.filter((c) => c.running);
  const enabledOrRunningCards = cards.filter((c) => c.enabled || c.running);
  const pacCard = cards.find((c) => c.id === pacInstance);
  const relayActiveCh = (relay?.channels ?? []).filter((x: any) => x.running);

  const testResults = testCache.results;
  const legacyRules = rules.filter((r: any) => !r.channel).length;

  return (
    <div className="flex flex-col gap-4">
      {dpiPreflightWarning && (
        <div className="rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-sm text-amber-800">
          <b>Проверка DPI-профиля:</b> {dpiPreflightWarning}
        </div>
      )}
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

        {/* Глобальное выключение каналов: гасит все включённые каналы и их перехват. */}
        {enabledOrRunningCards.length > 0 && (
          <div className="mt-2 text-sm flex items-center gap-2 flex-wrap">
            <button
              onClick={disableAllChannels}
              disabled={channelBusy}
              className="px-3 py-1 rounded border border-gray-300 text-gray-600 hover:bg-gray-50 text-xs font-semibold disabled:opacity-50"
            >
              {channelBusy ? "Выключаю каналы…" : "Выключить все каналы"}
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
                            title={stabilityTitle(st)}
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

      <div className="flex flex-col items-end gap-2">
        {testRunning && (() => {
          const p = testProgress;
          const total = p?.total || 0;
          const done = p?.done || 0;
          const idx = p ? Math.max(1, p.index || done + 1) : 0;
          const stage = p?.stage || "подготовка";
          const weights: Record<string, number> = {
            "подготовка": 0.01,
            "старт": 0.03,
            "подготовка стенда": 0.08,
            "прогрев": 0.22,
            "страна выхода": 0.38,
            "ютуб/медиа": 0.58,
            "гео": 0.78,
            "скорость": 0.92,
            "вердикт": 0.98,
            "готово": 1,
            "не запущен": 1,
          };
          const processed = Math.min(total || 0, done + (weights[stage] ?? 0.05));
          const pct = total > 0 ? Math.max(4, Math.min(100, (processed / total) * 100)) : 0;
          const elapsedSec = p ? Math.max(0, Math.floor((testNow - p.startedAt) / 1000)) : 0;
          const avg = p && p.durations.length > 0
            ? p.durations.reduce((a, b) => a + b, 0) / p.durations.length
            : 45;
          const curElapsed = p ? Math.max(0, (testNow - p.channelStartedAt) / 1000) : 0;
          const remainChannels = p && total > 0 ? Math.max(0, total - idx) : 0;
          const eta = p && total > 0
            ? Math.max(1, Math.round(Math.max(0, avg - curElapsed) + remainChannels * avg))
            : 0;
          const fmt = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
          return (
            <div className="w-full max-w-2xl rounded-lg border border-purple-200 bg-purple-50 px-3 py-2">
              <div className="flex items-center gap-2 flex-wrap text-sm text-purple-900">
                <Loader2 size={14} className="animate-spin text-purple-600" />
                <span className="font-semibold">
                  {total > 0 ? `Тест каналов: ${idx} из ${total}` : "Тест каналов: подготовка…"}
                </span>
                {p?.name && <span className="truncate max-w-[240px]">· «{p.name}»</span>}
                {p?.stage && <span className="text-purple-700">· {p.stage}</span>}
                <span className="ml-auto text-xs text-purple-800/80">
                  прошло {fmt(elapsedSec)}
                  {total > 0 ? ` · осталось ~${fmt(eta)}` : ""}
                </span>
              </div>
              <div className="mt-1.5 h-2 rounded-full bg-purple-100 overflow-hidden">
                <div
                  className="h-full bg-purple-600 transition-all duration-500"
                  style={{ width: `${pct}%` }}
                />
              </div>
              <p className="mt-1 text-[11px] text-purple-800/70">
                Каналы идут по очереди. Мёртвые каналы ждут таймауты проб — оценка остатка грубая.
              </p>
            </div>
          );
        })()}
        <button
          onClick={runChannelTest}
          disabled={testRunning}
          title="Каждый канал поднимается живьём и проверяется реальными HTTP-пробами"
          className="flex items-center gap-2 bg-purple-600 hover:bg-purple-700 disabled:bg-gray-300 text-white px-4 py-2 rounded-md font-bold text-sm transition-colors"
        >
          {testRunning ? <Loader2 size={14} className="animate-spin" /> : <FlaskConical size={14} />}
          {testRunning ? "Тест идёт…" : "Тест каналов"}
        </button>
      </div>

      {wizard && (() => {
        const wgList = (creds?.creds || []) as any[];
        const types = [
          { kind: "paid", title: "Платный", hint: "профиль .yaml или подписка" },
          { kind: "combo", title: "Комбо", hint: "sticky-failover по универсальным каналам" },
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
                  {wizard.kind === "paid"
                    ? "Имя платного канала (оно же имя подписки; должно быть уникальным)"
                    : "Имя ячейки (видно в списке слева; должно быть уникальным)"}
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
                  <PaidSubscriptionFields
                    input={wizard.paidInput}
                    onInput={(v) => setWizard((w) => w ? { ...w, paidInput: v, error: "" } : w)}
                    yamlPath={wizard.paidYamlPath}
                    yamlName={wizard.paidYamlName}
                    onPickYaml={() => void wizardPickYaml()}
                    onClearYaml={() => setWizard((w) => w ? { ...w, paidYamlPath: "", paidYamlName: "", error: "" } : w)}
                    busy={wizard.busy}
                  />
                ) : wizard.kind === "combo" ? (
                  <div className="flex flex-col gap-2 text-sm border border-sky-200 bg-sky-50 rounded-lg p-3">
                    <label className="text-xs text-gray-600 font-semibold">
                      Участники комбо (порядок = приоритет failover, тащи за ⠿):
                    </label>
                    {comboAvailable.length === 0 ? (
                      <p className="text-xs text-amber-700">
                        Нет универсальных каналов. Сначала создай платный/WG/AWG-канал.
                      </p>
                    ) : (
                      <ComboMembersEditor
                        members={wizard.members}
                        available={comboAvailable}
                        onChange={(next) => setWizard((w) => w ? { ...w, members: next, error: "" } : w)}
                        disabled={wizard.busy}
                      />
                    )}
                  </div>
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
                  {wizard.busy && <Loader2 size={12} className="animate-spin" />}
                  {wizard.kind === "paid" || wizard.kind === "combo" ? "Создать канал" : "Создать"}
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
