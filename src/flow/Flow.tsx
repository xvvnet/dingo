// 流向: where the traffic goes. A Sankey of policy (or rule, or domain) into the outbound, drawn on a Canvas,
// over a table of the connections behind it. Click a node to drill in, click an outbound to see only what
// feeds it, click the tail to open what it folds. The time range (5 分钟, 15 分钟, 本次: the client's own rolling
// history, no more) and the search both narrow what is drawn; the metric switches between bytes and connections.
// All text is read through `tr` (locales/flow.yml) where it is shown, so the view follows the language at once;
// the engine's built-in labels (直连, 默认 ...) are translated for display only, never in the data.

import { Canvas, cleanup, computed, effect, fontScale, Scroll, signal, Text, untracked, View } from "nsh";
import type { CanvasRenderingContext2D, MouseEvent, PressEvent } from "nsh";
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
import { LIVE_WASH, tint } from "../ui/heat";
import { Icon, Lucide } from "../ui/icons/Icon";
import { Button, ContentButton } from "../ui/controls/Button";
import { Segmented } from "../ui/controls/Segmented";
import { TextInput } from "../ui/controls/TextInput";
import { colors, isDark, paper, RADIUS, status, traffic } from "../ui/tokens";
import { DARK, LIGHT, measureLabels, onSurface, paint, paintEmpty, summarize } from "./paint";

// This page follows the system's light or dark appearance, live, as the window, the overview and the phone's pages do. It
// takes its fills from the page's colors (`colors().page`, `.card`), its inks from the paper family (`paper()`: 4.5:1 on
// both) and the live blue from the traffic series; each is read where it is painted, so a change of appearance repaints
// it. The canvas draws from the same inks (`graphTheme`).

/** What the graph is drawn in on the card of the appearance shown: its strengths and lifted bars, with the page's own inks and card. */
const graphTheme = computed(() => onSurface(isDark() ? DARK : LIGHT, { ink: paper().ink, muted: paper().muted, card: colors().card }));

// Defined with the model, which the phone's page shares; kept exported from here for the importers that have it from this page.
export { TABLE_LIMIT };

/** The narrowest the search field is laid out before the segmented controls wrap to a line under it (800 and 1000 wide leave it 350 and more). */
const SEARCH_BASIS = 200;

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

function Cell(props: { width?: number; grow?: boolean; align?: "left" | "right"; mono?: boolean; color?: string; children: string }) {
  return (
    <View style={{ width: props.width, flexGrow: props.grow ? 1 : 0, flexShrink: props.grow ? 1 : 0, flexBasis: props.grow ? 0 : undefined, minWidth: 0 }}>
      <Text
        class="line-clamp-1 text-(length:--type-footnote)"
        style={{
          color: props.color ?? paper().ink,
          textAlign: props.align ?? "left",
          fontVariant: props.mono ? "tabular-nums" : undefined,
        }}
      >
        {props.children}
      </Text>
    </View>
  );
}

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
      <Text class="line-clamp-1 text-(length:--type-footnote)" style={{ color: paper().ink }}>
        {name()}
      </Text>
      <If when={detail() !== ""}>
        <Text testID={`flow-detail-${props.item.id}`} class="line-clamp-1 text-(length:--type-micro)" style={{ color: bad() ? status().danger : paper().muted, fontVariant: "tabular-nums" }}>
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
    // Read first: the canvas draws again when the appearance changes, whatever it shows.
    const theme = graphTheme();
    if (a.total <= 0) {
      current = null;
      cached = null;
      paintEmpty(cx, size.width, size.height, emptyText(), theme);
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
    paint(cx, lay, { hit: resolve(hov, lay), pointer: ptr, theme });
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

  // The columns are fixed in points while their text grows with the type size, so each is widened by the same factor (never narrowed), and the
  // optional ones (rule, duration) wait for the width that factor asks for: at the system's size nothing moves, and at a larger one the time
  // and the sizes read whole while the domain, which takes what is left, is the one that gives.
  const scale = () => Math.max(1, fontScale());
  const col = (points: number) => Math.round(points * scale());
  const wide = () => box().width >= 700 * scale();
  const medium = () => box().width >= 620 * scale();
  const graphHeight = () => Math.round(Math.max(140, Math.min(340, box().height * 0.44)));
  const dirty = () => path().length > 0 || searching();

  return (
    <View
      testID="flow"
      class="flex-1"
      style={{ backgroundColor: colors().page, minWidth: 0 }}
      onLayout={(e) => {
        const { width, height } = e.bounds.size;
        if (Math.abs(width - box().width) > 0.5 || Math.abs(height - box().height) > 0.5) box.set({ width, height });
      }}
    >
      <View class="gap-2 px-4 pb-2 pt-3">
        {/* The two segmented controls are as wide as their labels (the chosen one's heavier weight included) and never shrink; the field
            takes what is left, and drops the controls to a line under it, not into ellipses, when a narrow window or a large type leaves
            it less than `SEARCH_BASIS`. */}
        <View class="flex-row flex-wrap items-center gap-2">
          {/* The field's well sits on a plate of the card's color: its placeholder (the paper's muted ink) is 4.5:1 there, a hair under on the bare page in the light. */}
          <View style={{ flexGrow: 1, flexShrink: 1, flexBasis: SEARCH_BASIS, minWidth: 0, backgroundColor: colors().card, borderRadius: RADIUS.control }}>
            <TextInput
              testID="flow-search"
              label={tr("flow.a11y.search")}
              placeholder={tr("flow.search.placeholder")}
              value={query()}
              onChange={(v) => query.set(v)}
              kind="search"
              surface="paper"
            />
          </View>
          <Segmented testID="flow-range" label={tr("flow.a11y.range")} options={RANGES} value={range()} onChange={(id) => range.set(id)} surface="paper" fit />
          <Segmented testID="flow-dim" label={tr("flow.a11y.dim")} options={DIMS} value={dim()} onChange={chooseDim} surface="paper" fit />
        </View>

        <View class="min-h-6 flex-row flex-wrap items-center gap-1.5">
          <Each of={path()} key={(s, i) => `${i}:${s.dim}:${s.label}`}>
            {(step, index) => (
              <ContentButton
                testID={`flow-step-${index()}`}
                accessibilityLabel={tr("flow.a11y.step", { dim: DIM_LABEL[step().dim], label: stepText(step()) })}
                onPress={() => path.set(path().slice(0, index()))}
                class="min-h-6 flex-row items-center gap-1.5 rounded-full pl-2.5 pr-1.5 hover:opacity-90 active:opacity-70"
                style={{ backgroundColor: colors().accentSoft }}
              >
                {/* The label is text, 4.5:1 on the chip's wash in both appearances (the accent is not on the light one); the cross is a mark, 3:1. */}
                <Text class="line-clamp-1 text-(length:--type-footnote)" style={{ color: paper().ink, maxWidth: 220 }}>
                  {`${DIM_LABEL[step().dim]} · ${stepText(step())}`}
                </Text>
                <Icon icon={Lucide.X} size={10} strokeWidth={2.4} color={() => colors().accent} />
              </ContentButton>
            )}
          </Each>
          <If when={path().length > 0}>
            <Button testID="flow-back" label={tr("flow.back")} onPress={back} variant="text" size="compact" surface="paper" />
          </If>
          <If when={dirty()}>
            <Button testID="flow-clear" label={tr("flow.clear")} onPress={clear} variant="text" size="compact" surface="paper" />
          </If>
          <View class="flex-1" />
          <If when={props.partial()}>
            <View testID="flow-partial" class="h-5 justify-center rounded-full px-2" style={{ backgroundColor: tint(traffic().live, LIVE_WASH) }}>
              <Text class="text-(length:--type-micro)" style={{ color: traffic().live }}>
                {tr("flow.partial")}
              </Text>
            </View>
          </If>
          <Segmented testID="flow-metric" label={tr("flow.a11y.metric")} options={METRICS} value={metric()} onChange={(id) => metric.set(id)} surface="paper" fit />
          <Text testID="flow-summary" class="text-(length:--type-footnote)" style={{ color: paper().muted, fontVariant: "tabular-nums" }}>
            {`${props.partial() ? "≥ " : ""}${connections(agg().connections)} · ${formatBytes(agg().bytes)}`}
          </Text>
        </View>
      </View>

      <View testID="flow-graph" class="mx-4 overflow-hidden rounded-(--radius-thumb)" style={{ backgroundColor: colors().card, borderWidth: 1, borderColor: paper().line }}>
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

      <View testID="flow-table" class="mx-4 mb-3 mt-2.5 flex-1 overflow-hidden rounded-(--radius-thumb)" style={{ backgroundColor: colors().card, borderWidth: 1, borderColor: paper().line }}>
        <View class="flex-row items-center gap-3 px-3 py-1.5" style={{ borderBottomWidth: 1, borderColor: paper().line }}>
          <Cell width={col(wide() ? 76 : 62)} color={paper().muted}>
            {tr("flow.col.ended")}
          </Cell>
          <Cell grow color={paper().muted}>
            {tr("flow.col.domain")}
          </Cell>
          <If when={medium()}>
            <Cell width={col(110)} color={paper().muted}>
              {tr("flow.col.rule")}
            </Cell>
          </If>
          <Cell width={col(96)} color={paper().muted}>
            {tr("flow.col.exit")}
          </Cell>
          <If when={wide()}>
            <Cell width={col(72)} align="right" color={paper().muted}>
              {tr("flow.col.duration")}
            </Cell>
          </If>
          <Cell width={col(72)} align="right" color={paper().muted}>
            {tr("flow.col.traffic")}
          </Cell>
        </View>
        <If
          when={table().length > 0}
          else={
            <View class="flex-1 items-center justify-center py-6">
              <Text testID="flow-empty" class="text-(length:--type-caption)" style={{ color: paper().muted }}>
                {emptyText()}
              </Text>
            </View>
          }
        >
          <Scroll class="flex-1">
            <Each of={table()} key={(r) => r.id}>
              {(row) => (
                <View testID={`flow-row-${row().id}`} class="flex-row items-center gap-3 px-3 py-1.5" style={{ borderBottomWidth: 0.5, borderColor: paper().line }}>
                  <Cell width={col(wide() ? 76 : 62)} mono color={row().active ? traffic().live : paper().muted}>
                    {row().active ? tr("flow.row.active") : formatClock(row().endedAt, clockNow())}
                  </Cell>
                  <DomainCell item={row()} />
                  <If when={medium()}>
                    <Cell width={col(110)} color={paper().muted}>
                      {displayLabel("rule", row().rule)}
                    </Cell>
                  </If>
                  <Cell width={col(96)}>{displayLabel("outbound", row().outbound)}</Cell>
                  <If when={wide()}>
                    <Cell width={col(72)} align="right" mono color={row().active ? traffic().live : paper().muted}>
                      {formatSpan(row(), clockNow())}
                    </Cell>
                  </If>
                  <Cell width={col(72)} align="right" mono color={row().bytes > 0 ? paper().ink : paper().muted}>
                    {row().bytes > 0 ? formatBytes(row().bytes) : "—"}
                  </Cell>
                </View>
              )}
            </Each>
            <If when={scoped().length > TABLE_LIMIT}>
              <View class="items-center py-2">
                <Text testID="flow-more" class="text-(length:--type-footnote)" style={{ color: paper().muted }}>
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
