import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type Key,
  type ReactNode,
  type RefObject,
} from "react";

export interface VirtualItem {
  index: number;
  start: number;
  size: number;
}

export interface UseVirtualListOptions {
  count: number;
  estimateSize: number | ((index: number) => number);
  overscan?: number;
  scrollElementRef: RefObject<HTMLElement | null>;
  initialViewportHeight?: number;
  gap?: number;
  resetKey?: string | number;
}

export interface UseVirtualListResult {
  virtualItems: VirtualItem[];
  totalSize: number;
  paddingTop: number;
  paddingBottom: number;
  measureElement: (index: number) => (el: HTMLElement | null) => void;
  scrollToIndex: (index: number, align?: "start" | "end" | "center") => void;
}

function findStartIndex(offsets: Float64Array, count: number, scrollTop: number): number {
  let lo = 0;
  let hi = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (offsets[mid + 1] <= scrollTop) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.min(lo, Math.max(0, count - 1));
}

export function useVirtualList({
  count,
  estimateSize,
  overscan = 5,
  scrollElementRef,
  initialViewportHeight = 600,
  gap = 0,
  resetKey,
}: UseVirtualListOptions): UseVirtualListResult {
  const measuredRef = useRef<Map<number, number>>(new Map());
  const observersRef = useRef<Map<number, ResizeObserver>>(new Map());
  const refCallbacksRef = useRef<Map<number, (el: HTMLElement | null) => void>>(new Map());
  const prevResetKeyRef = useRef<string | number | undefined>(resetKey);

  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(initialViewportHeight);
  const [measureVersion, setMeasureVersion] = useState(0);

  // Clear index-keyed cached heights whenever group collapse/expand layout shifts
  useEffect(() => {
    if (prevResetKeyRef.current !== resetKey) {
      prevResetKeyRef.current = resetKey;
      measuredRef.current.clear();
      setMeasureVersion((v) => v + 1);
    }
  }, [resetKey]);

  // Prune stale measurements when list shrinks
  useEffect(() => {
    for (const key of measuredRef.current.keys()) {
      if (key >= count) measuredRef.current.delete(key);
    }
  }, [count]);

  // Attach scroll & resize listeners to scroll container
  useEffect(() => {
    const el = scrollElementRef.current;
    if (!el) return;

    const syncMetrics = () => {
      setScrollTop(el.scrollTop);
      if (el.clientHeight > 0) {
        setViewportHeight(el.clientHeight);
      }
    };

    syncMetrics();
    el.addEventListener("scroll", syncMetrics, { passive: true });

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(syncMetrics);
      ro.observe(el);
    }

    return () => {
      el.removeEventListener("scroll", syncMetrics);
      ro?.disconnect();
    };
  }, [scrollElementRef, count]);

  // Cleanup any ResizeObservers on unmount
  useEffect(() => {
    const observers = observersRef.current;
    return () => {
      for (const ro of observers.values()) ro.disconnect();
      observers.clear();
    };
  }, []);

  const offsets = useMemo(() => {
    void measureVersion;
    const arr = new Float64Array(count + 1);
    const getEst = typeof estimateSize === "function" ? estimateSize : () => estimateSize;
    for (let i = 0; i < count; i++) {
      const h = measuredRef.current.get(i) ?? getEst(i);
      const itemGap = gap > 0 && i < count - 1 ? gap : 0;
      arr[i + 1] = arr[i] + (h > 0 ? h : 1) + itemGap;
    }
    return arr;
  }, [count, estimateSize, gap, measureVersion]);

  const totalSize = offsets[count] ?? 0;

  const { virtualItems, paddingTop, paddingBottom } = useMemo(() => {
    if (count === 0) {
      return { virtualItems: [] as VirtualItem[], paddingTop: 0, paddingBottom: 0 };
    }
    const effectiveHeight = viewportHeight > 0 ? viewportHeight : initialViewportHeight;
    const rawStart = findStartIndex(offsets, count, scrollTop);
    const visStart = Math.max(0, rawStart - overscan);

    const endLimit = scrollTop + effectiveHeight;
    let rawEnd = rawStart;
    while (rawEnd < count - 1 && offsets[rawEnd + 1] < endLimit) {
      rawEnd++;
    }
    const visEnd = Math.min(count - 1, rawEnd + overscan);

    const items: VirtualItem[] = [];
    for (let i = visStart; i <= visEnd; i++) {
      items.push({
        index: i,
        start: offsets[i],
        size: offsets[i + 1] - offsets[i],
      });
    }

    return {
      virtualItems: items,
      paddingTop: offsets[visStart],
      paddingBottom: Math.max(0, totalSize - offsets[visEnd + 1]),
    };
  }, [count, offsets, scrollTop, viewportHeight, initialViewportHeight, overscan, totalSize]);

  const measureElement = useCallback((index: number) => {
    let cb = refCallbacksRef.current.get(index);
    if (cb) return cb;

    cb = (el: HTMLElement | null) => {
      const existing = observersRef.current.get(index);
      if (existing) {
        existing.disconnect();
        observersRef.current.delete(index);
      }
      if (!el) return;

      const detailId = el.getAttribute("data-expanded-detail-id");
      const detailEl = detailId ? document.getElementById(detailId) : null;

      const recordHeight = () => {
        const h =
          el.getBoundingClientRect().height +
          (detailEl ? detailEl.getBoundingClientRect().height : 0);
        if (h > 0 && measuredRef.current.get(index) !== h) {
          measuredRef.current.set(index, h);
          setMeasureVersion((v) => v + 1);
        }
      };

      recordHeight();
      if (typeof ResizeObserver !== "undefined") {
        const ro = new ResizeObserver(recordHeight);
        ro.observe(el);
        if (detailEl) ro.observe(detailEl);
        observersRef.current.set(index, ro);
      }
    };
    refCallbacksRef.current.set(index, cb);
    return cb;
  }, []);

  const scrollToIndex = useCallback(
    (index: number, align: "start" | "end" | "center" = "start") => {
      const el = scrollElementRef.current;
      if (!el || count === 0) return;
      const clamped = Math.max(0, Math.min(count - 1, index));
      const itemStart = offsets[clamped];
      const itemSize = offsets[clamped + 1] - itemStart;
      const vp = el.clientHeight > 0 ? el.clientHeight : viewportHeight;

      let nextScrollTop = itemStart;
      if (align === "end") {
        nextScrollTop = Math.max(0, itemStart + itemSize - vp);
      } else if (align === "center") {
        nextScrollTop = Math.max(0, itemStart - (vp - itemSize) / 2);
      }
      el.scrollTop = nextScrollTop;
      setScrollTop(nextScrollTop);
    },
    [count, offsets, scrollElementRef, viewportHeight],
  );

  return {
    virtualItems,
    totalSize,
    paddingTop,
    paddingBottom,
    measureElement,
    scrollToIndex,
  };
}

export interface VirtualListProps<T> {
  items: readonly T[];
  estimateSize: number | ((index: number) => number);
  overscan?: number;
  className?: string;
  style?: CSSProperties;
  getItemKey?: (item: T, index: number) => Key;
  renderItem: (item: T, index: number) => ReactNode;
  scrollRef?: RefObject<HTMLDivElement | null>;
  role?: string;
  ariaLabel?: string;
  emptyState?: ReactNode;
  measureItems?: boolean;
  itemClassName?: string;
  initialViewportHeight?: number;
}

export function VirtualList<T>({
  items,
  estimateSize,
  overscan = 5,
  className = "",
  style,
  getItemKey,
  renderItem,
  scrollRef,
  role,
  ariaLabel,
  emptyState = null,
  measureItems = false,
  itemClassName,
  initialViewportHeight = 600,
}: VirtualListProps<T>) {
  const internalRef = useRef<HTMLDivElement | null>(null);
  const containerRef = scrollRef ?? internalRef;

  const { virtualItems, paddingTop, paddingBottom, measureElement } = useVirtualList({
    count: items.length,
    estimateSize,
    overscan,
    scrollElementRef: containerRef,
    initialViewportHeight,
  });

  if (items.length === 0 && emptyState !== null) {
    return (
      <div
        ref={containerRef}
        role={role}
        aria-label={ariaLabel}
        className={`overflow-y-auto ${className}`.trim()}
        style={style}
      >
        {emptyState}
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      role={role}
      aria-label={ariaLabel}
      className={`overflow-y-auto ${className}`.trim()}
      style={style}
    >
      {paddingTop > 0 && <div aria-hidden="true" style={{ height: paddingTop }} />}
      {virtualItems.map((vi) => {
        const item = items[vi.index];
        const key = getItemKey ? getItemKey(item, vi.index) : vi.index;
        return (
          <div
            key={key}
            ref={measureItems ? measureElement(vi.index) : undefined}
            className={itemClassName}
          >
            {renderItem(item, vi.index)}
          </div>
        );
      })}
      {paddingBottom > 0 && <div aria-hidden="true" style={{ height: paddingBottom }} />}
    </div>
  );
}
