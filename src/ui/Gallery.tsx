// The controls gallery: every control of `./controls` in every state it has, on each surface it sits on. For development
// only: `GalleryHarness.tsx` mounts it for `Gallery.test.tsx` (and `nsh run GalleryHarness.tsx` shows it on a device or
// desktop), so a change to a control, the theme or the motion conventions can be looked at in all of them at once. No page
// of the app imports this file, and so none of it is in a build.

import { signal, Scroll, Text, View } from "nsh";
import type { InputRef } from "nsh";
import { Icon, Lucide } from "./icons/Icon";
import { FONT_SIZE, glass, paper, SPACE, TOUCH } from "./tokens";
import { inkOf, touchMin, type Surface } from "./controls/base";
import { Button, ContentButton, IconButton } from "./controls/Button";
import { Card, Section } from "./controls/Card";
import { Row } from "./controls/Row";
import { Segmented } from "./controls/Segmented";
import { Switch } from "./controls/Switch";
import { TextInput } from "./controls/TextInput";

export const GALLERY_SURFACES = ["card", "glass", "paper"] as const satisfies readonly Surface[];

const LANGUAGES = [
  { id: "system", label: "System" },
  { id: "zh", label: "简体中文" },
  { id: "en", label: "English" },
] as const;

/** What a control of the gallery says it did: `last` is the test id of the latest press or change, `count` how many there were. */
export function Gallery() {
  const surface = signal<Surface>("card");
  const last = signal("");
  const count = signal(0);
  const note = (id: string) => {
    last.set(id);
    count.update((n) => n + 1);
  };
  return (
    <View class="flex-1 bg-background">
      <View class="px-4 pt-2 pb-2 gap-1">
        <Segmented
          testID="gallery-surface"
          label="Surface"
          options={[
            { id: "card", label: "Card" },
            { id: "glass", label: "Glass" },
            { id: "paper", label: "Paper" },
          ]}
          value={surface()}
          onChange={surface.set}
        />
        <Text testID="gallery-last">{`last: ${last()}`}</Text>
        <Text testID="gallery-count">{`count: ${count()}`}</Text>
      </View>
      <Scroll testID="gallery-scroll" class="flex-1" contentStyle={{ paddingBottom: SPACE.section }}>
        <If when={surface() === "card"}>
          <Backdrop surface="card" note={note} />
        </If>
        <If when={surface() === "glass"}>
          <Backdrop surface="glass" note={note} />
        </If>
        <If when={surface() === "paper"}>
          <Backdrop surface="paper" note={note} />
        </If>
      </Scroll>
    </View>
  );
}

/** The surface itself under its controls: the page for a card, the system's glass or paper for the others. */
function Backdrop(props: { surface: Surface; note: (id: string) => void }) {
  const fill = () => (props.surface === "glass" ? glass().surface : props.surface === "paper" ? paper().surface : undefined);
  return (
    <View testID={`${props.surface}-backdrop`} style={{ backgroundColor: fill(), padding: SPACE.page, gap: SPACE.section }}>
      <Showcase surface={props.surface} note={props.note} />
    </View>
  );
}

function Showcase(props: { surface: Surface; note: (id: string) => void }) {
  const s = props.surface;
  const id = (name: string) => `${s}-${name}`;
  const press = (name: string) => () => props.note(id(name));
  const email = signal("");
  const password = signal("");
  const refused = signal("not an address");
  const on = signal(true);
  const loadingOn = signal(false);
  const language = signal<(typeof LANGUAGES)[number]["id"]>("system");
  const fitLanguage = signal<(typeof LANGUAGES)[number]["id"]>("en");
  let passwordInput: InputRef | null = null;
  let emailInput: InputRef | null = null;
  return (
    <>
      <Section title="Buttons" surface={s}>
        <Card surface={s} padded style={{ gap: SPACE.control }}>
          <Button testID={id("primary")} label="Save" surface={s} onPress={press("primary")} />
          <Button testID={id("secondary")} label="Cancel" variant="secondary" surface={s} onPress={press("secondary")} />
          <Button testID={id("danger")} label="Delete" variant="danger" surface={s} onPress={press("danger")} />
          <Button testID={id("text")} label="Learn more" variant="text" surface={s} onPress={press("text")} />
          <Button testID={id("with-icon")} label="Settings" icon={Lucide.Settings} surface={s} onPress={press("with-icon")} />
          <ContentButton
            testID={id("filter")}
            accessibilityLabel="Remove filter"
            onPress={press("filter")}
            class="self-start flex-row items-center rounded-full bg-primary-soft"
            style={{ gap: SPACE.compact, paddingLeft: SPACE.control, paddingRight: SPACE.control, minHeight: Math.max(TOUCH.segment, touchMin()) }}
          >
            <Text style={{ color: inkOf(s).ink, fontSize: FONT_SIZE.footnote }}>Filter</Text>
            <Icon icon={Lucide.X} size={12} color={() => inkOf(s).ink} />
          </ContentButton>
          <Button testID={id("disabled")} label="Disabled" disabled surface={s} onPress={press("disabled")} />
          <Button testID={id("loading")} label="Saving" loading surface={s} onPress={press("loading")} />
          <Button testID={id("focus-email")} label="Focus the email" variant="secondary" surface={s} onPress={() => emailInput?.focus()} />
          <View class="flex-row items-center justify-between">
            <Button testID={id("compact")} label="Edit" size="compact" variant="secondary" surface={s} onPress={press("compact")} />
            <Button testID={id("compact-primary")} label="Add" size="compact" surface={s} onPress={press("compact-primary")} />
            <Button testID={id("compact-text")} label="More" size="compact" variant="text" surface={s} onPress={press("compact-text")} />
            <Button testID={id("compact-disabled")} label="Off" size="compact" variant="secondary" disabled surface={s} onPress={press("compact-disabled")} />
          </View>
          <View class="flex-row items-center justify-between">
            <IconButton testID={id("icon-filled")} label="Settings" icon={Lucide.Settings} surface={s} onPress={press("icon-filled")} />
            <IconButton testID={id("icon-plain")} label="Open" icon={Lucide.ArrowUpRight} variant="plain" accent surface={s} onPress={press("icon-plain")} />
            <IconButton testID={id("icon-disabled")} label="Gauge" icon={Lucide.Gauge} disabled surface={s} onPress={press("icon-disabled")} />
            <IconButton testID={id("icon-loading")} label="Grid" icon={Lucide.Grid3x3} loading surface={s} onPress={press("icon-loading")} />
          </View>
        </Card>
      </Section>

      <Section title="Fields" surface={s}>
        <Card surface={s} padded style={{ gap: SPACE.control }}>
          <TextInput
            testID={id("email")}
            label="Email"
            placeholder="Email"
            kind="email"
            surface={s}
            value={email()}
            onChange={email.set}
            returnKey="next"
            onSubmit={() => passwordInput?.focus()}
            ref={(r) => (emailInput = r)}
          />
          <TextInput
            testID={id("password")}
            label="Password"
            placeholder="Password"
            kind="password"
            surface={s}
            value={password()}
            onChange={password.set}
            onSubmit={press("password-submit")}
            ref={(r) => (passwordInput = r)}
            trailing={<IconButton testID={id("field-icon")} label="Show" icon={Lucide.ArrowUpRight} variant="plain" surface={s} onPress={press("field-icon")} />}
          />
          <TextInput testID={id("refused")} label="Server" kind="url" surface={s} value={refused()} onChange={refused.set} error="Not an address Dingo knows." />
          <TextInput testID={id("input-disabled")} label="Locked" surface={s} value="read only" onChange={() => {}} disabled />
        </Card>
      </Section>

      <Section title="Switches" surface={s}>
        <Card surface={s}>
          <Row first label="On or off" surface={s}>
            <Switch testID={id("switch")} label="On or off" checked={on()} onChange={(next) => { on.set(next); props.note(id("switch")); }} />
          </Row>
          <Row label="Disabled" surface={s}>
            <Switch testID={id("switch-disabled")} label="Disabled" checked disabled onChange={press("switch-disabled")} />
          </Row>
          <Row label="Loading" surface={s}>
            <Switch testID={id("switch-loading")} label="Loading" checked={loadingOn()} loading onChange={(next) => loadingOn.set(next)} />
          </Row>
          <Row label="The other size" surface={s}>
            <Switch testID={id("switch-large")} label="The other size" size="large" checked={false} onChange={press("switch-large")} />
          </Row>
        </Card>
      </Section>

      <Section title="Rows" footer="Rows divide themselves; a row with onPress is a button." surface={s} testID={id("rows")}>
        <Row first testID={id("row-value")} label="Account" value="me@example.com" surface={s} />
        <Row testID={id("row-press")} label="Server" value="dingo.example.com" chevron surface={s} onPress={press("row-press")} />
        <Row testID={id("row-mono")} label="Key" value="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" mono surface={s} />
        <Row testID={id("row-accent")} label="Check for updates" tone="accent" surface={s} onPress={press("row-accent")} />
        <Row testID={id("row-danger")} label="Sign out" tone="danger" surface={s} onPress={press("row-danger")} />
        <Row testID={id("row-disabled")} label="Not now" chevron disabled surface={s} onPress={press("row-disabled")} />
        <Row testID={id("row-loading")} label="Working" loading chevron surface={s} onPress={press("row-loading")} />
      </Section>

      <Section title="Segmented" surface={s}>
        <Card surface={s} padded style={{ gap: SPACE.control }}>
          <Segmented testID={id("seg")} label="Language" options={LANGUAGES} value={language()} onChange={(v) => { language.set(v); props.note(id("seg")); }} surface={s} />
          <Segmented testID={id("seg-fit")} label="Fitted language" options={LANGUAGES} value={fitLanguage()} onChange={fitLanguage.set} surface={s} fit />
          <Segmented testID={id("seg-disabled")} label="Locked language" options={LANGUAGES} value="zh" onChange={press("seg-disabled")} surface={s} disabled />
        </Card>
      </Section>
    </>
  );
}
