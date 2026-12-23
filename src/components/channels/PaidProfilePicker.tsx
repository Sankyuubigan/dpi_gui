import { FileUp, Link2, Loader2, X } from "lucide-react";

/** Поля подписки платного канала (ссылка/оффлайн-содержимое или .yaml).
 *  Без select «профиль подписки»: платный канал и есть подписка. */
export default function PaidSubscriptionFields({
  input,
  onInput,
  yamlPath,
  yamlName,
  onPickYaml,
  onClearYaml,
  busy = false,
  error = "",
  rows = 4,
}: {
  input: string;
  onInput: (v: string) => void;
  yamlPath?: string;
  yamlName?: string;
  onPickYaml: () => void;
  onClearYaml?: () => void;
  busy?: boolean;
  error?: string;
  rows?: number;
}) {
  return (
    <div className="mt-2 text-sm">
      <label className="text-xs text-gray-600 font-semibold">
        Ссылка подписки или оффлайн-содержимое
      </label>
      <textarea
        rows={rows}
        value={input}
        onChange={(e) => onInput(e.target.value)}
        disabled={busy || Boolean(yamlPath)}
        placeholder="https://… / happ://crypt…, либо YAML mihomo, base64 или список vless://…"
        title="Ссылка подписки (https://…, happ://add/…, happ://crypt…) либо готовое содержимое без сети: YAML mihomo, base64-тело подписки или список proxy-URI"
        className="mt-1 w-full border border-sky-300 rounded-md px-2 py-1.5 bg-white text-gray-800 text-xs font-mono resize-y disabled:opacity-60"
      />
      <div className="mt-2 flex items-center gap-2 flex-wrap">
        <button
          type="button"
          onClick={onPickYaml}
          disabled={busy || Boolean(yamlPath)}
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md border border-sky-300 text-sky-800 hover:bg-sky-100 disabled:opacity-50 font-semibold text-xs"
        >
          <FileUp size={12} /> Выбрать .yaml
        </button>
        {yamlPath && (
          <span className="inline-flex items-center gap-1 text-xs text-gray-700 bg-white border border-sky-200 rounded px-2 py-1">
            <Link2 size={11} /> {yamlName || yamlPath}
            {onClearYaml && !busy && (
              <button
                type="button"
                onClick={onClearYaml}
                title="Убрать выбранный файл"
                className="ml-1 text-gray-400 hover:text-red-600"
              >
                <X size={11} />
              </button>
            )}
          </span>
        )}
        {busy && <Loader2 size={13} className="animate-spin text-sky-600" />}
      </div>
      {error && (
        <p className="mt-1.5 text-xs text-red-600 break-words whitespace-pre-wrap">{error}</p>
      )}
    </div>
  );
}
