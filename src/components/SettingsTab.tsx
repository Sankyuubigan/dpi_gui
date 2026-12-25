import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Edit3, Eye, FileText, ListFilter } from "lucide-react";
import AboutSection from "./AboutSection";
import { HOSTS_MARKER } from "../brand";

/// Вкладка «Настройки»: секция «О программе» сверху, ниже — управление
/// файлами списков (General / Exclude / DoH / hosts) и режимом наблюдения.
export default function SettingsTab() {
  const [config, setConfig] = useState<any>(null);
  // Автозапуск: SSOT — задача планировщика Windows. Состояние читаем live с
  // бэкенда (не из config.json), после toggle показываем ФАКТИЧЕСКОЕ состояние.
  const [autostart, setAutostart] = useState<any>(null);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [autostartError, setAutostartError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const cfg: any = await invoke("get_config");
        setConfig(cfg);
      } catch (e) {
        console.error("get_config:", e);
      }
    })();
    (async () => {
      try {
        setAutostart(await invoke("autostart_get"));
      } catch (e) {
        console.error("autostart_get:", e);
        setAutostartError(String(e));
      }
    })();
  }, []);

  const toggleAutostart = async (enabled: boolean) => {
    setAutostartBusy(true);
    setAutostartError(null);
    try {
      setAutostart(await invoke("autostart_set", { enabled }));
    } catch (e) {
      console.error("autostart_set:", e);
      setAutostartError(String(e));
      // Перечитываем фактическое состояние задачи (SSOT), а не оптимистичное.
      try {
        setAutostart(await invoke("autostart_get"));
      } catch (e2) {
        console.error("autostart_get:", e2);
      }
    } finally {
      setAutostartBusy(false);
    }
  };

  const saveMode = async (mode: string) => {
    if (!config) return;
    const next = { ...config, domain_monitor_mode: mode };
    setConfig(next);
    try {
      await invoke("save_config", { config: next });
    } catch (e) {
      console.error("save_config:", e);
    }
  };

  const saveReanim = async (enabled: boolean) => {
    if (!config) return;
    const next = { ...config, media_reanim_mode: enabled ? "on" : "off" };
    setConfig(next);
    try {
      await invoke("save_config", { config: next });
    } catch (e) {
      console.error("save_config:", e);
    }
  };

  const openFile = async (type: string) => {
    try { await invoke("open_file", { fileType: type }); }
    catch (e) { console.error(e); }
  };

  return (
    <div className="flex flex-col gap-4">
      <AboutSection />

      <div className="bg-white p-6 rounded-xl shadow-sm border border-gray-100">
        <h2 className="text-xl font-bold text-gray-800 mb-4">Управление списками</h2>
        <p className="text-gray-500 mb-6 text-sm">
          Списки сохраняются в защищенной директории AppData и используются активными профилями обхода.
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="flex items-center justify-between p-4 border rounded-lg bg-gray-50 hover:bg-gray-100 transition">
            <div>
              <h3 className="font-bold text-gray-700">General List</h3>
              <p className="text-xs text-gray-500">Основной список доменов для обхода.</p>
            </div>
            <button onClick={() => openFile("list_general")} className="flex items-center gap-2 bg-blue-100 text-blue-700 px-4 py-2 rounded-md font-semibold hover:bg-blue-200">
              <Edit3 size={18} />
            </button>
          </div>

          <div className="flex items-center justify-between p-4 border rounded-lg bg-gray-50 hover:bg-gray-100 transition">
            <div>
              <h3 className="font-bold text-gray-700">Exclude List</h3>
              <p className="text-xs text-gray-500">Домены-исключения (не пускать через обход).</p>
            </div>
            <button onClick={() => openFile("list_exclude")} className="flex items-center gap-2 bg-blue-100 text-blue-700 px-4 py-2 rounded-md font-semibold hover:bg-blue-200">
              <Edit3 size={18} />
            </button>
          </div>

          <div className="flex items-center justify-between p-4 border rounded-lg bg-gray-50 hover:bg-gray-100 transition">
            <div>
              <h3 className="font-bold text-gray-700">DoH-серверы</h3>
              <p className="text-xs text-gray-500">Список сервисов подмены DNS для «Теста подмены DNS».</p>
            </div>
            <button onClick={() => openFile("doh_services")} className="flex items-center gap-2 bg-blue-100 text-blue-700 px-4 py-2 rounded-md font-semibold hover:bg-blue-200">
              <ListFilter size={18} />
            </button>
          </div>

          <div className="flex items-center justify-between p-4 border rounded-lg bg-gray-50 hover:bg-gray-100 transition">
            <div>
              <h3 className="font-bold text-gray-700">Файл hosts</h3>
              <p className="text-xs text-gray-500">C:\Windows\System32\drivers\etc\hosts (записи приложения помечены {HOSTS_MARKER}; старые с # DPI_GUI тоже распознаются).</p>
            </div>
            <button onClick={() => openFile("hosts")} className="flex items-center gap-2 bg-blue-100 text-blue-700 px-4 py-2 rounded-md font-semibold hover:bg-blue-200">
              <FileText size={18} />
            </button>
          </div>
        </div>
      </div>

      <div className="bg-white p-6 rounded-xl shadow-sm border border-gray-100">
        <div className="flex items-center gap-2 mb-4">
          <Eye size={18} className="text-blue-600" />
          <h2 className="text-xl font-bold text-gray-800">Наблюдение за блокировками</h2>
        </div>
        <p className="text-gray-500 mb-4 text-sm">
          Фоновый детектор ловит «сломанные» домены (входящий RST от сервера или
          повторные отправки данных на TLS:443) во время работы обхода. Списки при
          этом не изменяются — события только в лог. Режим применяется после
          перезапуска обхода.
        </p>
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">Режим детектора</label>
          <select
            value={config?.domain_monitor_mode || "observe"}
            onChange={(e) => saveMode(e.target.value)}
            disabled={!config}
            className="w-full border-gray-300 rounded-md shadow-sm p-2 border focus:border-blue-500 focus:ring-blue-500"
          >
            <option value="observe">Наблюдение (только лог)</option>
            <option value="off">Выключено</option>
          </select>
        </div>

        <label className="flex items-start gap-3 mt-4 cursor-pointer">
          <input
            type="checkbox"
            checked={config ? config.media_reanim_mode !== "off" : false}
            onChange={(e) => saveReanim(e.target.checked)}
            disabled={!config}
            className="mt-0.5 h-4 w-4 text-blue-600 border-gray-300 rounded focus:ring-blue-500"
          />
          <span>
            <span className="block text-sm font-medium text-gray-700">
              Реаниматор видео YouTube
            </span>
            <span className="block text-xs text-gray-500">
              Когда поток к видео-CDN googlevideo зависает (рукопожатие без ответа
              или тишина посреди стрима), сбрасывает его серверным RST — плеер
              сам переподключается, видео продолжает грузиться без обновления
              страницы. Изменение применяется после перезапуска обхода.
            </span>
          </span>
        </label>
      </div>

      <div className="bg-white p-6 rounded-xl shadow-sm border border-gray-100">
        <h2 className="text-xl font-bold text-gray-800 mb-4">Автозапуск</h2>
        <label className="flex items-start gap-3 cursor-pointer">
          <input
            type="checkbox"
            checked={!!autostart?.enabled}
            onChange={(e) => toggleAutostart(e.target.checked)}
            disabled={!autostart || autostartBusy}
            className="mt-0.5 h-4 w-4 text-blue-600 border-gray-300 rounded focus:ring-blue-500"
          />
          <span>
            <span className="block text-sm font-medium text-gray-700">
              Запускать {autostart?.app_name || "ProxyHydra"} при входе в систему
            </span>
            <span className="block text-xs text-gray-500">
              Создаёт задачу планировщика Windows «{autostart?.task_name || "ProxyHydra Autostart"}»
              с полными правами (без запроса UAC при входе в систему). Путь к программе
              фиксируется на момент включения; установка в Program Files переживает обновления.
              При удалении приложения задача удаляется автоматически.
            </span>
          </span>
        </label>
        {autostartError && (
          <p className="mt-3 text-sm text-red-600">Не удалось изменить автозапуск: {autostartError}</p>
        )}
      </div>
    </div>
  );
}
