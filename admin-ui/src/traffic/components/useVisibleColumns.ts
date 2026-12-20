import { createSignal, onCleanup, onMount } from "solid-js";

/**
 * Counts visible `<thead> th` cells inside a responsive table wrapper so expanded detail rows
 * and empty/error rows match the visible column count without introducing phantom fixed-layout columns.
 */
export function useVisibleColumns(fallback: number) {
  const [cols, setCols] = createSignal(fallback);
  let wrapEl: HTMLDivElement | undefined;

  const measure = () => {
    if (!wrapEl) return;
    const cells = wrapEl.querySelectorAll("thead th");
    let visible = 0;
    cells.forEach((cell) => {
      if ((cell as HTMLElement).offsetParent !== null) {
        visible += 1;
      }
    });
    setCols(visible || fallback);
  };

  onMount(() => {
    measure();
    if (typeof ResizeObserver === "function" && wrapEl) {
      const ro = new ResizeObserver(measure);
      ro.observe(wrapEl);
      onCleanup(() => ro.disconnect());
    } else {
      window.addEventListener("resize", measure);
      onCleanup(() => window.removeEventListener("resize", measure));
    }
  });

  return {
    cols,
    setRef: (el: HTMLDivElement) => {
      wrapEl = el;
    },
  };
}
