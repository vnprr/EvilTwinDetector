import { get } from "./api";

/** Data from one API path, refreshed every few seconds while the component is shown. */
export function poll<T>(path: () => string | null, intervalMs = 5000) {
  const state = $state<{ data: T | null; error: string | null }>({ data: null, error: null });

  $effect(() => {
    const current = path();
    if (current === null) return;
    const load = () =>
      get<T>(current).then(
        (data) => Object.assign(state, { data, error: null }),
        (error: Error) => (state.error = error.message),
      );
    load();
    const timer = setInterval(load, intervalMs);
    return () => clearInterval(timer);
  });

  return state;
}
