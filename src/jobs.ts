import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

// Тонкая проекция бэкенд-реестра долгих заданий (src-tauri/src/job_registry.rs,
// спец 22.12.26 Этап 3). Фикс бага из логов jura-: циклы тестов жили в
// размонтируемом ChannelTab — смена вкладки теряла стейт, задание висело в
// фоне, повторный клик плодил второй цикл. Теперь циклы в Rust, а UI —
// снапшот реестра: `job_get_state` при mount + событие "job_event".

export type JobKind = "profile_test_all" | "voice_all" | "voice_soak" | "diagnostics";
export type JobStatus = "running" | "completed" | "cancelled" | "failed";

export interface JobProgress {
  done: number;
  total: number;
  current: string;
  /// Только voice_soak (N/30 замера):
  sent: number | null;
  received: number | null;
}

export interface JobError {
  code: string;
  message: string;
  owner?: string;
  pid?: number;
}

export interface JobSnapshot {
  id: number;
  kind: JobKind;
  status: JobStatus;
  progress: JobProgress;
  started_at_ms: number;
  finished_at_ms: number | null;
  elapsed_secs: number;
  error: JobError | null;
  summary: any | null;
}

export interface JobRegistryView {
  active: JobSnapshot | null;
  last: Partial<Record<JobKind, JobSnapshot>>;
}

export interface JobRegistryApi {
  view: JobRegistryView;
  /// Мгновение между кликом и первым job_event (синхронный guard от
  /// двойного клика/двойного запуска).
  starting: boolean;
  /// null = клик проигнорирован (задание уже запускается); бросает
  /// типизированный AppError-объект при отказе бэкенда (см. errCode/errText).
  startJob: (kind: JobKind, params: Record<string, unknown>) => Promise<JobSnapshot | null>;
  cancelJob: () => Promise<void>;
}

export function useJobRegistry(onFinished?: (snap: JobSnapshot) => void): JobRegistryApi {
  const [view, setView] = useState<JobRegistryView>({ active: null, last: {} });
  const [starting, setStarting] = useState(false);
  const startingRef = useRef(false);
  const onFinishedRef = useRef(onFinished);
  onFinishedRef.current = onFinished;

  const applySnapshot = useCallback((snap: JobSnapshot) => {
    if (snap.status !== "running") onFinishedRef.current?.(snap);
    setView((prev) =>
      snap.status === "running"
        ? { active: snap, last: prev.last }
        : { active: null, last: { ...prev.last, [snap.kind]: snap } },
    );
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    // Ремаунт вкладки безопасен: задание живёт в бэкенде, снапшот
    // восстанавливает прогресс/итог (главный фикс «тест исчез, но висит»).
    void invoke<JobRegistryView>("job_get_state")
      .then((v) => setView(v ?? { active: null, last: {} }))
      .catch(() => { /* реестр недоступен — просто нет активных заданий */ });
    void listen<JobSnapshot>("job_event", (ev) => {
      if (ev.payload) applySnapshot(ev.payload);
    }).then((fn) => { unlisten = fn; });
    return () => { unlisten?.(); };
  }, [applySnapshot]);

  const startJob = useCallback(
    async (kind: JobKind, params: Record<string, unknown>) => {
      // Синхронный guard: до прихода job_event(Running) повторный клик не
      // должен запустить второе задание (JobAlreadyRunning на бэкенде —
      // вторая линия обороны).
      if (startingRef.current) return null;
      startingRef.current = true;
      setStarting(true);
      try {
        const snap = await invoke<JobSnapshot>("job_start", { kind, params });
        applySnapshot(snap);
        return snap;
      } finally {
        startingRef.current = false;
        setStarting(false);
      }
    },
    [applySnapshot],
  );

  const cancelJob = useCallback(async () => {
    try {
      await invoke("job_cancel", { kind: null });
    } catch { /* сигнал отмены не важнее операции: ошибку игнорируем */ }
  }, []);

  return { view, starting, startJob, cancelJob };
}
