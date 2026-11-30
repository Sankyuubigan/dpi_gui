import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";

type Rule = {
  kind: "exe" | "dir";
  value: string;
  target: "direct" | "active";
  enabled: boolean;
};

type Status = {
  running: boolean;
  relay_port: number;
  flows: number;
  redirected: number;
  reinjected: number;
  direct: number;
  errors: number;
  mihomo_pid: number;
  rules: number;
};

type Props = {
  logMsg: (msg: string) => void;
};

/** Вкладка «Программы» (29.11.26, Путь А): процесс или папка → Direct /
 * Текущий активный канал. Остальной трафик не трогается. */
export default function AppRoutingTab({ logMsg }: Props) {
  const [rules, setRules] = useState<Rule[]>([]);
  const [status, setStatus] = useState<Status | null>(null);
  const [kind, setKind] = useState<"exe" | "dir">("exe");
  const [value, setValue] = useState("");
  const [target, setTarget] = useState<"direct" | "active">("active");

  const refresh = async () => {
    try {
      const list: any = await invoke("app_routes_list");
      setRules(Array.isArray(list?.rules) ? list.rules : []);
    } catch (e) {
      logMsg(`Программы: не прочитать правила: ${e}`);
    }
    try {
      const st: any = await invoke("app_routing_status");
      setStatus(st as Status);
    } catch (e) {
      logMsg(`Программы: не прочитать статус: ${e}`);
    }
  };

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 3000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyResult = (res: any, action: string) => {
    if (Array.isArray(res?.rules)) {
      setRules(res.rules);
      logMsg(`Программы: ${action} — ok`);
    }
  };

  const add = async () => {
    if (!value.trim()) {
      logMsg("Программы: укажите путь к exe или папке");
      return;
    }
    try {
      const res = await invoke("app_route_add", { kind, value: value.trim(), target });
      applyResult(res, "правило добавлено");
      setValue("");
    } catch (e) {
      logMsg(`Программы: не добавить правило: ${e}`);
    }
  };

  const remove = async (index: number) => {
    try {
      const res = await invoke("app_route_remove", { index });
      applyResult(res, "правило удалено");
    } catch (e) {
      logMsg(`Программы: не удалить правило: ${e}`);
    }
  };

  const toggle = async (index: number, enabled: boolean) => {
    try {
      const res = await invoke("app_route_set_enabled", { index, enabled });
      applyResult(res, enabled ? "правило включено" : "правило выключено");
    } catch (e) {
      logMsg(`Программы: не переключить правило: ${e}`);
    }
  };

  const start = async () => {
    try {
      const res: any = await invoke("app_routing_start");
      logMsg(res?.started ? "Программы: перехватчик запущен" : "Программы: перехватчик уже работает / нет активных правил");
      await refresh();
    } catch (e) {
      logMsg(`Программы: не запустить перехватчик: ${e}`);
    }
  };

  const stop = async () => {
    try {
      await invoke("app_routing_stop");
      logMsg("Программы: перехватчик остановлен");
      await refresh();
    } catch (e) {
      logMsg(`Программы: не остановить перехватчик: ${e}`);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="bg-white rounded shadow p-4">
        <div className="font-semibold mb-2">Перехват программ</div>
        <div className="text-sm text-gray-600 mb-3">
          Правило направляет трафик выбранной программы в <b>текущий активный канал</b> либо оставляет
          его напрямую (<b>Direct</b>). Остальные программы не затрагиваются. DNS (порт 53) не трогается.
        </div>
        <div className="flex items-center gap-2 mb-3">
          <select
            className="border rounded px-2 py-1"
            value={kind}
            onChange={(e) => setKind(e.target.value as "exe" | "dir")}
          >
            <option value="exe">Процесс (.exe)</option>
            <option value="dir">Папка</option>
          </select>
          <input
            className="border rounded px-2 py-1 flex-1"
            placeholder={kind === "exe" ? "C:\\Games\\App.exe" : "C:\\Games"}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <select
            className="border rounded px-2 py-1"
            value={target}
            onChange={(e) => setTarget(e.target.value as "direct" | "active")}
          >
            <option value="active">Текущий активный канал</option>
            <option value="direct">Direct</option>
          </select>
          <button className="bg-blue-600 text-white px-3 py-1 rounded" onClick={add}>
            Добавить
          </button>
        </div>
        <div className="flex items-center gap-2">
          <button className="bg-green-600 text-white px-3 py-1 rounded" onClick={start}>
            Включить перехват
          </button>
          <button className="bg-gray-500 text-white px-3 py-1 rounded" onClick={stop}>
            Выключить
          </button>
          {status && (
            <span className="text-sm text-gray-600">
              {status.running ? "● активен" : "○ выключен"} · релей :{status.relay_port} ·
              редирект {status.redirected} · reinject {status.reinjected} · ошибок {status.errors}
            </span>
          )}
        </div>
      </div>

      <div className="bg-white rounded shadow p-4">
        <div className="font-semibold mb-2">Правила</div>
        {rules.length === 0 && <div className="text-sm text-gray-500">Правил пока нет.</div>}
        {rules.map((r, i) => (
          <div key={i} className="flex items-center gap-2 border-b py-2 text-sm">
            <input
              type="checkbox"
              checked={r.enabled}
              onChange={(e) => toggle(i, e.target.checked)}
            />
            <span className="px-2 py-0.5 bg-gray-100 rounded">{r.kind}</span>
            <span className="flex-1 break-all">{r.value}</span>
            <span className={r.target === "active" ? "text-green-700" : "text-gray-600"}>
              {r.target === "active" ? "активный канал" : "Direct"}
            </span>
            <button className="text-red-600" onClick={() => remove(i)}>
              Удалить
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
