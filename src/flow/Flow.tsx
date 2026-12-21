// 流向: where the traffic goes. A Sankey of policy (or rule, or domain) into the outbound, drawn on a Canvas,
// over a table of the connections behind it. Click a node to drill in, click an outbound to see only what
// feeds it, click the tail to open what it folds. The time range (5 分钟, 15 分钟, 本次: the client's own rolling
// history, no more) and the search both narrow what is drawn; the metric switches between bytes and connections.
// All text is read through `tr` (locales/flow.yml) where it is shown, so the view follows the language at once;
// the engine's built-in labels (直连, 默认 ...) are translated for display only, never in the data.

import { Canvas, cleanup, computed, effect, Scroll, signal, Text, untracked, View } from "nsh";
import type { CanvasRenderingContext2D, MouseEvent, PressEvent } from "nsh";
import { Button, Input } from "nsh/base";
import { formatBytes, tr } from "../format";
import { flows, partial } from "../telemetry";
import type { FlowRow } from "../telemetry";
import {
  aggregate,
  applyPath,
  DEFAULT_RANGE,
  connections,
  detailParts,
  DIM_LABEL,
  displayLabel,
  formatClock,
  formatSpan,
  formatWeight,
  hitTest,
  labelSpace,
  layout,
  leftDim,
  normalize,
  pool,
  RANGES,
  recent,
  stepFor,
  stepText,
  type By,
  type Hit,
  type Item,
  type Layout,
  type LeftDim,
  type Metric,
  type Order,
  type RangeDef,
  type Step,
  TABLE_LIMIT,
} from "./model";
import { PAPER, SERIES, value } from "../ui/palette";
import { LIVE_WASH, tint } from "../ui/heat";
import { INK, measureLabels, MUTED, paint, paintEmpty, summarize } from "./paint";

// This page is always the light paper (the desktop's flow page does not follow the system's appearance), so it takes the
// light tables of `theme.json`, not the appearance shown.
const SURFACE = value("light", "background");
const CARD = value("light", "card");
const LINE = PAPER.line;
const ACCENT = value("light", "primary");
const COLD = SERIES.live.light;
/** The quiet text of the page (column heads, detail lines, the empty line, a placeholder): the paper's muted ink, 5.0:1 on the card where the old grey was 2.7. */
const FAINT = PAPER.muted;
/** The accent as text on its own wash (a step's chip, a failed connection's detail): deep enough for 4.5:1, which `primary` is not on its wash. */
const ACCENT_INK = "#B33A1C";

// Defined with the model, which the phone's page shares; kept exported from here for the importers that have it from this page.
export { TABLE_LIMIT };

/**
 * The search field sits on this view's own light card, whatever the app's theme: its ink and placeholder are set
 * for both appearances, or the dark theme's white text would vanish on the card.
 */
const FIELD = "h-8 flex-1 bg-transparent text-paper-light-ink dark:text-paper-light-ink placeholder:text-paper-light-muted dark:placeholder:text-paper-light-muted";

// Labels are getters: read where they are shown, they follow the language.
const DIMS: readonly { id: LeftDim; readonly label: string }[] = [
  {
    id: "policy",
    get label() {
      return DIM_LABEL.policy;
    },
  },
  {
    id: "rule",
    get label() {
      return DIM_LABEL.rule;
    },
  },
  {
    id: "domain",
    get label() {
      return DIM_LABEL.domain;
    },
  },
];

const METRICS: readonly { id: Metric; readonly label: string }[] = [
  {
    id: "bytes",
    get label() {
      return tr("flow.metric.bytes");
    },
  },
  {
    id: "count",
    get label() {
      return tr("flow.metric.count");
    },
  },
];

type Hover = { k: "node"; key: string } | { k: "link"; s: string; t: string };

function hoverKey(h: Hit): Hover {
  return h.kind === "node" ? { k: "node", key: h.node.key } : { k: "link", s: h.link.s.key, t: h.link.t.key };
}

function sameHover(a: Hover | null, b: Hover | null): boolean {
  if (a === b) return true;
  if (!a || !b || a.k !== b.k) return false;
  return a.k === "node" ? a.key === (b as typeof a).key : a.s === (b as typeof a & { k: "link" }).s && a.t === (b as typeof a & { k: "link" }).t;
}

function resolve(h: Hover | null, lay: Layout): Hit | null {
  if (!h) return null;
  if (h.k === "node") {
    const n = lay.left.find((x) => x.key === h.key) ?? lay.right.find((x) => x.key === h.key);
    return n ? { kind: "node", node: n } : null;
  }
  const l = lay.links.find((x) => x.s.key === h.s && x.t.key === h.t);
  return l ? { kind: "link", link: l } : null;
}

/** A small segmented control: one selected pill on a grey track. */
function Seg<T extends string>(props: { id: string; label: string; items: readonly { id: T; readonly label: string }[]; value: () => T; onChange: (id: T) => void }) {
  return (
    <View role="tablist" accessibilityLabel={props.label} class="flex-row rounded-lg p-0.5" style={{ backgroundColor: PAPER.well }}>
      <Each of={props.items} key={(it) => it.id}>
        {(item) => (
          <Button
            testID={`${props.id}-${item().id}`}
            accessibilityLabel={item().label}
            accessibilityState={{ selected: props.value() === item().id }}
            onPress={() => props.onChange(item().id)}
            class="h-6 items-center justify-center rounded-md px-2.5"
            style={{ backgroundColor: props.value() === item().id ? CARD : "transparent", boxShadow: props.value() === item().id ? `0 1px 2px ${PAPER.line}` : "none" }}
          >
            <Text class="text-[12px]" style={{ color: props.value() === item().id ? INK : MUTED, fontWeight: props.value() === item().id ? 500 : 400 }}>
              {item().label}
            </Text>
          </Button>
        )}
      </Each>
    </View>
  );
}

function Cell(props: { width?: number; grow?: boolean; align?: "left" | "right"; mono?: boolean; color?: string; children: string }) {
  return (
    <View style={{ width: props.width, flexGrow: props.grow ? 1 : 0, flexShrink: props.grow ? 1 : 0, flexBasis: props.grow ? 0 : undefined, minWidth: 0 }}>
      <Text
        class="line-clamp-1 text-[12px]"
        style={{
          color: props.color ?? INK,
          textAlign: props.align ?? "left",
          fontVariant: props.mono ? "tabular-nums" : undefined,
        }}
      >
        {props.children}
      </Text>
    </View>
  );
}

/** A status that did not go through: its detail reads in the accent, the rest in the muted ink. */
const TROUBLE = ACCENT_INK;

/**
 * The domain, and under it, only when native 1.3 gave them, the connection's network, status and latency
 * (`TCP · 超时 · 120 毫秒`). A 1.2 row stays one line.
 */
function DomainCell(props: { item: Item }) {
  const name = () => (props.item.count > 1 ? `${displayLabel("domain", props.item.domain)} ×${props.item.count}` : displayLabel("domain", props.item.domain));
  const detail = () => detailParts(props.item).join(" · ");
  const bad = () => props.item.status === "failed" || props.item.status === "timeout" || props.item.status === "blocked";
  return (
    <View style={{ flexGrow: 1, flexShrink: 1, flexBasis: 0, minWidth: 0 }}>
      <Text class="line-clamp-1 text-[12px]" style={{ color: INK }}>
        {name()}
      </Text>
      <If when={detail() !== ""}>
        <Text testID={`flow-detail-${props.item.id}`} class="line-clamp-1 text-[10.5px]" style={{ color: bad() ? TROUBLE : FAINT, fontVariant: "tabular-nums" }}>
          {detail()}
        </Text>
      </If>
    </View>
  );
}

export interface FlowViewProps {
  rows: () => readonly FlowRow[];
  partial: () => boolean;
  /** Epoch ms; defaults to the wall clock, refreshed every few seconds. */
  now?: () => number;
}

/** The whole view over any source of rows. `Flow` below binds it to the client's telemetry. */
export function FlowView(props: FlowViewProps) {
  const range = signal<RangeDef["id"]>(DEFAULT_RANGE);
  const metric = signal<Metric>("bytes");
  const query = signal("");
  const by = signal<By>("auto");
  const path = signal<Step[]>([]);
  const hover = signal<Hover | null>(null);
  const pointer = signal<{ x: number; y: number } | null>(null);
  const box = signal({ width: 800, height: 520 });
  const outline = signal("");

  // Two clocks off the wall clock, the same one native stamps its rows with (UTC epoch ms): the range edge moves
  // every few seconds (rows leave it slowly), the elapsed time of open connections every second.
  const edge = signal(Date.now());
  const second = signal(Date.now());
  effect(() =>
    untracked(() => {
      if (props.now) return;
      const slow = setInterval(() => edge.set(Date.now()), 5000);
      const fast = setInterval(() => second.set(Date.now()), 1000);
      return () => {
        clearInterval(slow);
        clearInterval(fast);
      };
    }),
  );
  const scopeNow = () => (props.now ? props.now() : edge());
  const clockNow = () => (props.now ? props.now() : second());

  const items = computed(() => normalize(props.rows()));
  const rangeMs = computed(() => RANGES.find((r) => r.id === range())?.ms ?? Infinity);
  const base = computed(() => pool(items(), scopeNow(), rangeMs(), query()));
  const scoped = computed(() => applyPath(base(), path()));
  const dim = computed(() => leftDim(by(), base(), path()));
  const agg = computed(() => aggregate(scoped(), dim(), metric()));
  const table = computed(() => recent(scoped(), TABLE_LIMIT));

  const searching = () => query().trim() !== "";
  const emptyText = () =>
    items().length === 0
      ? tr("flow.empty.none")
      : base().length === 0
        ? searching()
          ? tr("flow.empty.match")
          : tr("flow.empty.range")
        : scoped().length === 0
          ? tr("flow.empty.match")
          : tr("flow.empty.idle");

  // The canvas keeps its last layout for hit tests and its last order so refreshes do not reshuffle.
  let current: Layout | null = null;
  let order: Order | null = null;
  let cached: { agg: unknown; w: number; h: number; lang: string; lay: Layout } | null = null;

  const draw = (cx: CanvasRenderingContext2D, size: { width: number; height: number }) => {
    const a = agg();
    const hov = hover();
    const ptr = pointer();
    if (a.total <= 0) {
      current = null;
      cached = null;
      paintEmpty(cx, size.width, size.height, emptyText());
      queueMicrotask(() => outline.set(""));
      return;
    }
    // The labels' room is measured in the language shown: another language measures again.
    const lang = tr("flow.lang");
    let lay: Layout;
    if (cached && cached.agg === a && cached.w === size.width && cached.h === size.height && cached.lang === lang) lay = cached.lay;
    else {
      lay = layout(a, size.width, size.height, { prev: order });
      // Labels get the room they measure (within what the ribbons can spare), so a name is cut only as a last resort.
      const need = measureLabels(cx, lay);
      const room = labelSpace(size.width, need.l, need.r);
      if (room.labelL !== lay.labelL || room.labelR !== lay.labelR) lay = layout(a, size.width, size.height, { prev: order, ...room });
      cached = { agg: a, w: size.width, h: size.height, lang, lay };
      order = lay.order;
    }
    current = lay;
    paint(cx, lay, { hit: resolve(hov, lay), pointer: ptr });
    const text = summarize(lay);
    queueMicrotask(() => {
      if (outline() !== text) outline.set(text);
    });
  };

  const push = (steps: Step[]) => {
    let next = path();
    for (const step of steps) {
      const same = next.findIndex((h) => h.dim === step.dim);
      if (same < 0) next = [...next, step];
      else {
        // Narrowing a step already taken (opening a tail, then its tail) replaces it instead of piling up.
        const held = new Set(next[same]!.values);
        const narrower = step.values.length < held.size && step.values.every((v) => held.has(v));
        if (narrower) next = next.map((h, i) => (i === same ? step : h));
      }
    }
    if (next !== path()) path.set(next);
    hover.set(null);
    pointer.set(null);
  };

  const press = (e: PressEvent) => {
    const lay = current;
    if (!lay) return;
    const hit = hitTest(lay, e.position.x, e.position.y);
    if (!hit) return;
    if (hit.kind === "node") push([stepFor(hit.node, hit.node.side === 0 ? lay.leftDim : "outbound")]);
    else push([stepFor(hit.link.s, lay.leftDim), stepFor(hit.link.t, "outbound")]);
  };

  const move = (e: MouseEvent) => {
    const lay = current;
    const hit = lay ? hitTest(lay, e.position.x, e.position.y) : null;
    const next = hit ? hoverKey(hit) : null;
    if (!sameHover(next, hover())) hover.set(next);
    if (next) pointer.set({ x: e.position.x, y: e.position.y });
    else if (pointer()) pointer.set(null);
  };

  const leave = () => {
    hover.set(null);
    pointer.set(null);
  };

  const back = () => path.set(path().slice(0, -1));
  const clear = () => {
    path.set([]);
    query.set("");
  };
  const chooseDim = (d: LeftDim) => {
    by.set(d);
    path.set(path().filter((s) => s.dim !== d));
  };

  cleanup(() => {
    current = null;
  });

  const wide = () => box().width >= 700;
  const medium = () => box().width >= 620;
  const graphHeight = () => Math.round(Math.max(140, Math.min(340, box().height * 0.44)));
  const dirty = () => path().length > 0 || searching();

  return (
    <View
      testID="flow"
      class="flex-1"
      style={{ backgroundColor: SURFACE, minWidth: 0 }}
      onLayout={(e) => {
        const { width, height } = e.bounds.size;
        if (Math.abs(width - box().width) > 0.5 || Math.abs(height - box().height) > 0.5) box.set({ width, height });
      }}
    >
      <View class="gap-2 px-4 pb-2 pt-3">
        <View class="flex-row items-center gap-2">
          <View class="h-8 flex-1 flex-row items-center rounded-lg px-2.5" style={{ backgroundColor: CARD, borderWidth: 1, borderColor: LINE, minWidth: 0 }}>
            <Input
              testID="flow-search"
              accessibilityLabel={tr("flow.a11y.search")}
              placeholder={tr("flow.search.placeholder")}
              value={query()}
              onChange={(e) => query.set(e.value)}
              autoCorrect={false}
              autoCapitalize="none"
              class={FIELD}
              style={{ color: INK, fontSize: 12.5, placeholderColor: FAINT, caretColor: ACCENT, selectionColor: tint(ACCENT, 0.22) }}
            />
          </View>
          <Seg id="flow-range" label={tr("flow.a11y.range")} items={RANGES} value={range} onChange={(id) => range.set(id)} />
          <Seg id="flow-dim" label={tr("flow.a11y.dim")} items={DIMS} value={dim} onChange={chooseDim} />
        </View>

        <View class="min-h-6 flex-row flex-wrap items-center gap-1.5">
          <Each of={path()} key={(s, i) => `${i}:${s.dim}:${s.label}`}>
            {(step, index) => (
              <Button
                testID={`flow-step-${index()}`}
                accessibilityLabel={tr("flow.a11y.step", { dim: DIM_LABEL[step().dim], label: stepText(step()) })}
                onPress={() => path.set(path().slice(0, index()))}
                class="h-6 flex-row items-center gap-1.5 rounded-full pl-2.5 pr-1.5"
                style={{ backgroundColor: value("light", "primary-soft") }}
              >
                <Text class="line-clamp-1 text-[11.5px]" style={{ color: ACCENT_INK, maxWidth: 220 }}>
                  {`${DIM_LABEL[step().dim]} · ${stepText(step())}`}
                </Text>
                <Text class="text-[10px]" style={{ color: ACCENT_INK }}>
                  ✕
                </Text>
              </Button>
            )}
          </Each>
          <If when={path().length > 0}>
            <Button testID="flow-back" onPress={back} class="h-6 items-center justify-center rounded-md px-2">
              <Text class="text-[12px]" style={{ color: COLD }}>
                {tr("flow.back")}
              </Text>
            </Button>
          </If>
          <If when={dirty()}>
            <Button testID="flow-clear" onPress={clear} class="h-6 items-center justify-center rounded-md px-2">
              <Text class="text-[12px]" style={{ color: COLD }}>
                {tr("flow.clear")}
              </Text>
            </Button>
          </If>
          <View class="flex-1" />
          <If when={props.partial()}>
            <View testID="flow-partial" class="h-5 justify-center rounded-full px-2" style={{ backgroundColor: tint(COLD, LIVE_WASH) }}>
              <Text class="text-[11px]" style={{ color: COLD }}>
                {tr("flow.partial")}
              </Text>
            </View>
          </If>
          <Seg id="flow-metric" label={tr("flow.a11y.metric")} items={METRICS} value={metric} onChange={(id) => metric.set(id)} />
          <Text testID="flow-summary" class="text-[12px]" style={{ color: MUTED, fontVariant: "tabular-nums" }}>
            {`${props.partial() ? "≥ " : ""}${connections(agg().connections)} · ${formatBytes(agg().bytes)}`}
          </Text>
        </View>
      </View>

      <View class="mx-4 overflow-hidden rounded-[10px]" style={{ backgroundColor: CARD, borderWidth: 1, borderColor: LINE }}>
        <Canvas
          testID="flow-canvas"
          accessibilityLabel={tr("flow.a11y.canvas", { dim: DIM_LABEL[dim()], total: formatWeight(metric(), agg().total) })}
          accessibilityDescription={outline()}
          draw={draw}
          onPress={press}
          onMouseMove={move}
          onMouseLeave={leave}
          style={{ height: graphHeight(), cursor: hover() ? "pointer" : "default" }}
        />
      </View>

      <View class="mx-4 mb-3 mt-2.5 flex-1 overflow-hidden rounded-[10px]" style={{ backgroundColor: CARD, borderWidth: 1, borderColor: LINE }}>
        <View class="flex-row items-center gap-3 px-3 py-1.5" style={{ borderBottomWidth: 1, borderColor: LINE }}>
          <Cell width={wide() ? 76 : 62} color={FAINT}>
            {tr("flow.col.ended")}
          </Cell>
          <Cell grow color={FAINT}>
            {tr("flow.col.domain")}
          </Cell>
          <If when={medium()}>
            <Cell width={110} color={FAINT}>
              {tr("flow.col.rule")}
            </Cell>
          </If>
          <Cell width={96} color={FAINT}>
            {tr("flow.col.exit")}
          </Cell>
          <If when={wide()}>
            <Cell width={72} align="right" color={FAINT}>
              {tr("flow.col.duration")}
            </Cell>
          </If>
          <Cell width={72} align="right" color={FAINT}>
            {tr("flow.col.traffic")}
          </Cell>
        </View>
        <If
          when={table().length > 0}
          else={
            <View class="flex-1 items-center justify-center py-6">
              <Text testID="flow-empty" class="text-[12.5px]" style={{ color: FAINT }}>
                {emptyText()}
              </Text>
            </View>
          }
        >
          <Scroll class="flex-1">
            <Each of={table()} key={(r) => r.id}>
              {(row) => (
                <View testID={`flow-row-${row().id}`} class="flex-row items-center gap-3 px-3 py-1.5" style={{ borderBottomWidth: 0.5, borderColor: PAPER.line }}>
                  <Cell width={wide() ? 76 : 62} mono color={row().active ? COLD : MUTED}>
                    {row().active ? tr("flow.row.active") : formatClock(row().endedAt, clockNow())}
                  </Cell>
                  <DomainCell item={row()} />
                  <If when={medium()}>
                    <Cell width={110} color={MUTED}>
                      {displayLabel("rule", row().rule)}
                    </Cell>
                  </If>
                  <Cell width={96}>{displayLabel("outbound", row().outbound)}</Cell>
                  <If when={wide()}>
                    <Cell width={72} align="right" mono color={row().active ? COLD : MUTED}>
                      {formatSpan(row(), clockNow())}
                    </Cell>
                  </If>
                  <Cell width={72} align="right" mono color={row().bytes > 0 ? INK : FAINT}>
                    {row().bytes > 0 ? formatBytes(row().bytes) : "—"}
                  </Cell>
                </View>
              )}
            </Each>
            <If when={scoped().length > TABLE_LIMIT}>
              <View class="items-center py-2">
                <Text testID="flow-more" class="text-[11.5px]" style={{ color: FAINT }}>
                  {tr("flow.more", { limit: TABLE_LIMIT, total: scoped().length })}
                </Text>
              </View>
            </If>
          </Scroll>
        </If>
      </View>
    </View>
  );
}

/** The flow tab: the client's own recent connections, live. */
export function Flow() {
  return <FlowView rows={flows} partial={partial} />;
}

export type { Item };
