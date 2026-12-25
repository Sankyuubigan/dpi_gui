import { useState } from "react";
import { ChevronDown, ChevronUp, GripVertical, Plus, X } from "lucide-react";

/// Участник комбо в списке редактора: только универсальные туннельные каналы.
export type ComboMemberOption = {
  id: string;
  title: string;
  kind: string;
  port: number;
  running?: boolean;
};

/**
 * Редактор состава/приоритета участников комбо (25.12.26, по образцу цепочки
 * связок в гатевее): порядок массива = приоритет sticky-failover. Ряды
 * перетаскиваются за хэндл ⠿ (HTML5 DnD), плюс стрелки ↑/↓ и ✕ у каждого ряда;
 * невыбранные каналы добавляются кнопкой «+».
 */
export default function ComboMembersEditor({
  members,
  available,
  onChange,
  disabled,
}: {
  members: string[];
  available: ComboMemberOption[];
  onChange: (next: string[]) => void;
  disabled?: boolean;
}) {
  const [dragIndex, setDragIndex] = useState<number | null>(null);
  const [overIndex, setOverIndex] = useState<number | null>(null);

  const optionOf = (id: string) => available.find((o) => o.id === id);
  const titleOf = (id: string) => optionOf(id)?.title ?? id;
  const move = (from: number, to: number) => {
    if (from === to || to < 0 || to >= members.length) return;
    const next = [...members];
    const [moved] = next.splice(from, 1);
    next.splice(to, 0, moved);
    onChange(next);
  };
  const resetDrag = () => {
    setDragIndex(null);
    setOverIndex(null);
  };
  const rest = available.filter((o) => !members.includes(o.id));

  return (
    <div className="flex flex-col gap-2">
      {members.length === 0 ? (
        <p className="text-xs text-amber-700">
          Участники не выбраны — добавь их ниже. Комбо без участников не создать.
        </p>
      ) : (
        <ol className="flex flex-col gap-1">
          {members.map((id, i) => {
            const opt = optionOf(id);
            const dragging = dragIndex === i;
            const over = overIndex === i && dragIndex !== null && dragIndex !== i;
            return (
              <li
                key={id}
                draggable={!disabled}
                onDragStart={() => setDragIndex(i)}
                onDragEnter={() => setOverIndex(i)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  if (dragIndex !== null) move(dragIndex, i);
                  resetDrag();
                }}
                onDragEnd={resetDrag}
                className={
                  "flex items-center gap-2 text-sm border rounded px-2 py-1 " +
                  (dragging
                    ? "opacity-50 border-sky-400 bg-sky-100"
                    : over
                      ? "border-sky-400 bg-sky-100"
                      : "border-sky-200 bg-white")
                }
              >
                <GripVertical
                  size={14}
                  className="text-gray-400 flex-none"
                  aria-label="Потяни, чтобы изменить приоритет участника"
                />
                <span className="text-xs text-gray-500 w-4 text-right flex-none">{i + 1}</span>
                <span className="truncate">{titleOf(id)}</span>
                <span className="text-xs text-gray-500 truncate">
                  {opt ? `${opt.kind} · :${opt.port}${opt.running ? " · живой" : ""}` : "канал не найден"}
                </span>
                <span className="ml-auto flex items-center gap-1 flex-none">
                  <button
                    type="button"
                    onClick={() => move(i, i - 1)}
                    disabled={disabled || i === 0}
                    title="Выше по приоритету"
                    className="p-1 rounded border border-gray-300 text-gray-500 hover:bg-gray-100 disabled:text-gray-400"
                  >
                    <ChevronUp size={12} />
                  </button>
                  <button
                    type="button"
                    onClick={() => move(i, i + 1)}
                    disabled={disabled || i === members.length - 1}
                    title="Ниже по приоритету"
                    className="p-1 rounded border border-gray-300 text-gray-500 hover:bg-gray-100 disabled:text-gray-400"
                  >
                    <ChevronDown size={12} />
                  </button>
                  <button
                    type="button"
                    onClick={() => onChange(members.filter((x) => x !== id))}
                    disabled={disabled}
                    title="Убрать из комбо"
                    className="p-1 rounded border border-gray-300 text-red-600 hover:bg-red-50 disabled:text-gray-400"
                  >
                    <X size={12} />
                  </button>
                </span>
              </li>
            );
          })}
        </ol>
      )}

      {rest.length > 0 && (
        <div className="flex flex-col gap-1 border-t border-sky-200 pt-2">
          <label className="text-xs text-gray-500">Добавить участника (добавляется в конец):</label>
          <div className="flex flex-col gap-1">
            {rest.map((o) => (
              <button
                key={o.id}
                type="button"
                onClick={() => onChange([...members, o.id])}
                disabled={disabled}
                className="flex items-center gap-2 text-sm border border-gray-200 rounded px-2 py-1 hover:bg-gray-100 disabled:text-gray-400"
              >
                <Plus size={12} className="flex-none" />
                <span className="truncate">{o.title}</span>
                <span className="text-xs text-gray-500 truncate">
                  {o.kind} · :{o.port}{o.running ? " · живой" : ""}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
