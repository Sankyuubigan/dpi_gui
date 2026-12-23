import { Link2, Loader2, Plus, Trash2 } from "lucide-react";

/** Список платных .yaml-профилей (включая подписки/URI, которые хранят
 *  YAML-файл на диске). SSOT-хелпер для PaidPanel и шага 3/3 мастера канала:
 *  legacy-записи могут не иметь type — платность определяется по .yaml имени. */
export function paidYamlProfiles(registry: any): any[] {
  return ((registry?.profiles || []) as any[]).filter(
    (e) => e.type === "yaml"
      || (typeof e.file === "string" && !e.file.startsWith("__") && /\.ya?ml$/i.test(e.file)),
  );
}

/** Общий блок «Профиль подписки + Добавить .yaml + ссылка + Добавить по
 *  ссылке» (спец 22.12.26, Этап 5). Один и тот же контрол в панели
 *  существующей платной ячейки и в мастере «+ Добавить канал» шаг 3/3 —
 *  раньше в мастере был только select и тупиковое предупреждение «добавь
 *  в панели существующей ячейки» при нуле профилей. */
export default function PaidProfilePicker({
  yaml,
  value,
  onChange,
  onAddYaml,
  onDeleteEntry,
  showDelete,
  listBusy,
  subUrl,
  onSubUrl,
  onAddSubscription,
  subBusy,
  subError,
  framed = true,
}: {
  yaml: any[];
  value: string;
  onChange: (file: string) => void;
  onAddYaml: () => void;
  onDeleteEntry?: (entry: any) => void;
  showDelete?: boolean;
  listBusy: boolean;
  subUrl: string;
  onSubUrl: (v: string) => void;
  onAddSubscription: () => void;
  subBusy: boolean;
  subError: string;
  /// Внутри уже оформленной sky-панели (PaidPanel) — без второй рамки.
  framed?: boolean;
}) {
  const selected = yaml.find((e) => e.file === value);
  return (
    <div className={framed ? "mt-3 border border-sky-200 bg-sky-50 rounded-lg p-3 text-sm" : "text-sm"}>
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-semibold text-sky-800">Профиль подписки:</span>
        <select
          value={value}
          onChange={(e) => onChange(e.target.value)}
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
        {showDelete && selected && onDeleteEntry && (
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
    </div>
  );
}
