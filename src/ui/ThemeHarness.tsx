// Test entry for the theme (`Theme.test.tsx` and `ThemeHeadless.test.tsx`): one swatch for each way a page takes a token, so a test can read what
// each shows and flip the system's appearance under it. It is never imported by the app. Swatches are 8pt so the whole harness fits
// inside a 1000pt macOS window; native hosts only mount views inside the visible window.
import { mount, Text, View } from "nsh";
import { liveInk } from "../mobile/theme";
import { colors, fixed, glass, isDark, paper, segment, status, touchBox, touchTarget, traffic } from "./tokens";

mount(() => (
  <View testID="root" class="flex-1 bg-background p-(--space-page)">
    {/* What the test reads as text comes first, where the window shows it: the appearance, the live card's ink, the touch target of the platform. */}
    <Text testID="appearance">{isDark() ? "dark" : "light"}</Text>
    <Text testID="live-rate" style={{ color: liveInk().rate }}>live-rate</Text>
    <Text testID="live-muted" style={{ color: liveInk().muted }}>live-muted</Text>
    <Text testID="touch-target">{`touch ${touchTarget()}`}</Text>
    <View testID="touch-box" style={touchBox()} />
    {/* Classes: the page, cards, lines, brand and states. */}
    <View testID="c-card" class="w-2 h-2 bg-card" />
    <View testID="c-fill" class="w-2 h-2 bg-fill" />
    <View testID="c-line" class="w-2 h-2 border border-border" />
    <View testID="c-primary" class="w-2 h-2 bg-primary" />
    <View testID="c-primary-soft" class="w-2 h-2 bg-primary-soft" />
    <View testID="c-brand" class="w-2 h-2 bg-brand" />
    <View testID="c-track" class="w-2 h-2 bg-track" />
    <View testID="c-thumb" class="w-2 h-2 bg-thumb" />
    <View testID="c-live-card" class="w-2 h-2 bg-live-card" />
    <View testID="c-success" class="w-2 h-2 bg-success" />
    <View testID="c-warning" class="w-2 h-2 bg-warning" />
    <View testID="c-info" class="w-2 h-2 bg-info" />
    <View testID="c-destructive" class="w-2 h-2 bg-destructive" />
    <View testID="c-down" class="w-2 h-2 bg-down" />
    <View testID="c-up" class="w-2 h-2 bg-up" />
    <View testID="c-live" class="w-2 h-2 bg-live" />
    {/* Classes: glass and paper, adaptive and fixed. */}
    <View testID="c-glass" class="w-2 h-2 bg-glass-surface" />
    <View testID="c-glass-well" class="w-2 h-2 bg-glass-well" />
    <View testID="c-glass-dark" class="w-2 h-2 bg-glass-dark-surface" />
    <View testID="c-glass-light" class="w-2 h-2 bg-glass-light-surface" />
    <View testID="c-paper" class="w-2 h-2 bg-paper-surface" />
    <View testID="c-paper-well" class="w-2 h-2 bg-paper-well" />
    <View testID="c-paper-light" class="w-2 h-2 bg-paper-light-surface" />
    <View testID="c-paper-dark" class="w-2 h-2 bg-paper-dark-surface" />
    {/* Classes: ink. */}
    <Text class="text-foreground">text-foreground</Text>
    <Text class="text-muted-foreground">text-muted-foreground</Text>
    <Text class="text-faint">text-faint</Text>
    <Text class="text-placeholder">text-placeholder</Text>
    <Text class="text-primary">text-primary</Text>
    <Text class="text-destructive">text-destructive</Text>
    <Text class="text-down">text-down</Text>
    <Text class="text-up">text-up</Text>
    <Text class="text-live">text-live</Text>
    <Text class="text-glass-ink">text-glass-ink</Text>
    <Text class="text-glass-muted">text-glass-muted</Text>
    <Text class="text-glass-faint">text-glass-faint</Text>
    <Text class="text-paper-ink">text-paper-ink</Text>
    <Text class="text-paper-muted">text-paper-muted</Text>
    <Text class="text-glass-dark-ink">text-glass-dark-ink</Text>
    <Text class="text-glass-light-ink">text-glass-light-ink</Text>
    <Text class="text-paper-light-ink">text-paper-light-ink</Text>
    <Text class="text-paper-dark-ink">text-paper-dark-ink</Text>
    {/* Typed accessors in a style: what a canvas or a native menu would read. */}
    <View testID="a-page" class="w-2 h-2" style={{ backgroundColor: colors().page }} />
    <View testID="a-card" class="w-2 h-2" style={{ backgroundColor: colors().card }} />
    <View testID="a-accent" class="w-2 h-2" style={{ backgroundColor: colors().accent }} />
    <View testID="a-success" class="w-2 h-2" style={{ backgroundColor: status().success }} />
    <View testID="a-down" class="w-2 h-2" style={{ backgroundColor: traffic().down }} />
    <View testID="a-up" class="w-2 h-2" style={{ backgroundColor: traffic().up }} />
    <View testID="a-thumb" class="w-2 h-2" style={{ backgroundColor: segment().thumb }} />
    <View testID="a-glass" class="w-2 h-2" style={{ backgroundColor: glass().surface }} />
    <View testID="a-paper" class="w-2 h-2" style={{ backgroundColor: paper().surface }} />
    <View testID="a-glass-dark" class="w-2 h-2" style={{ backgroundColor: fixed.glassDark().surface }} />
    <View testID="a-paper-dark" class="w-2 h-2" style={{ backgroundColor: fixed.paperDark().surface }} />
  </View>
));
