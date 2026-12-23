import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Globe, Skull, Youtube } from "lucide-react";

// ==== «Тест каналов»: стейт на уровне МОДУЛЯ (21.11.26) ====
// Вкладку размонтирует при смене — useState умирал и стирал все результаты.
// Кеш живёт вне компонента: события бэкенда пишутся в него, даже когда юзер
// на другой вкладке; компонент при монтировании подписывается на перерисовку.
export type TestProgress = {
  index: number;
  total: number;
  name: string;
  stage: string;
  startedAt: number;
  stageStartedAt: number;
  channelStartedAt: number;
  done: number;
  durations: number[];
};
export const testCache: {
  results: Record<string, any>;
  running: boolean;
  progress: TestProgress | null;
} = {
  results: {},
  running: false,
  progress: null,
};
const testCacheSubs = new Set<() => void>();
export const testCacheSet = (patch: Partial<typeof testCache>) => {
  Object.assign(testCache, patch);
  testCacheSubs.forEach((f) => f());
};
// Слушатель один на модуль и живёт до конца приложения: не рвётся на unmount,
// поэтому прогресс не теряется при переключении вкладок посреди теста.
let testListenerBound = false;
export const bindTestListener = async () => {
  if (testListenerBound) return;
  testListenerBound = true;
  await listen("channel-test-progress", (ev: any) => {
    const {
      id, state, result, index, total, name, stage, elapsed, started_at_ms,
    } = ev.payload || {};
    const now = Date.now();
    if (state === "start") {
      testCacheSet({
        running: true,
        progress: {
          index: 0,
          total: Number(total) || 0,
          name: "",
          stage: "подготовка",
          startedAt: Number(started_at_ms) || now,
          stageStartedAt: now,
          channelStartedAt: now,
          done: 0,
          durations: [],
        },
      });
      return;
    }
    if (state === "finished") {
      return;
    }
    if (state === "running" || state === "stage") {
      const prev = testCache.progress;
      const nextIdx = Number(index) || prev?.index || 0;
      const nextTotal = Number(total) || prev?.total || 0;
      const newChannel = state === "running" || !prev || nextIdx !== prev.index;
      const nextStage = stage || prev?.stage || "старт";
      const prog: TestProgress = {
        index: nextIdx,
        total: nextTotal,
        name: name || prev?.name || "",
        stage: nextStage,
        startedAt: prev?.startedAt || Number(started_at_ms) || now,
        stageStartedAt: newChannel || nextStage !== prev?.stage ? now : (prev?.stageStartedAt || now),
        channelStartedAt: newChannel ? now : (prev?.channelStartedAt || now),
        done: prev?.done || 0,
        durations: prev?.durations || [],
      };
      if (state === "running") {
        testCacheSet({
          running: true,
          progress: prog,
          results: { ...testCache.results, [id]: { running: true } },
        });
      } else {
        testCacheSet({ progress: prog });
      }
      return;
    }
    if (state === "done") {
      const prev = testCache.progress;
      const durations = prev ? [...prev.durations] : [];
      const secs = Number(elapsed) || 0;
      if (secs > 0) durations.push(secs);
      testCacheSet({
        progress: prev
          ? { ...prev, done: prev.done + 1, durations, stage: "готово", stageStartedAt: now }
          : null,
        results: {
          ...testCache.results,
          [id]: { ...(testCache.results[id] || {}), ...(result || {}), running: false },
        },
      });
    }
  });
};

/** Подписка компонента на изменения модульного кеша тестов. */
export function useTestTick(): number {
  const [, setTick] = useState(0);
  useEffect(() => {
    const cb = () => setTick((x: number) => x + 1);
    testCacheSubs.add(cb);
    void bindTestListener();
    return () => {
      testCacheSubs.delete(cb);
    };
  }, []);
  return 0;
}

// Иконки статуса канала из ПОСЛЕДНЕГО теста (просьба юзера 22.11.26):
// мёртв — череп, жив — иконки того, что реально прошло (ютуб / иностранные
// сайты-гео); теста не было или канал не тестировался (not_running) — иконок
// нет. После рестарта приложения честно пусто.
export function TestStatusIcons({ r }: { r: any }) {
  if (!r || r.running) return null;
  if (r.status === "dead" || r.status === "error") {
    return (
      <span
        title="последний тест: канал МЁРТВ — ни одна проба не прошла"
        className="inline-flex items-center"
      >
        <Skull size={15} className="text-red-600" />
      </span>
    );
  }
  if ((r.status === "ok" || r.status === "partial") && (r.youtube?.ok || r.geo?.ok)) {
    return (
      <span className="inline-flex items-center gap-0.5">
        {r.youtube?.ok && (
          <span title="последний тест: ютуб работает" className="inline-flex items-center">
            <Youtube size={15} className="text-red-500" />
          </span>
        )}
        {r.geo?.ok && (
          <span title="последний тест: иностранные сайты открываются (гео-обход)" className="inline-flex items-center">
            <Globe size={15} className="text-emerald-600" />
          </span>
        )}
      </span>
    );
  }
  return null;
}
