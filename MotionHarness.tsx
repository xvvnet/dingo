// Test entry for src/ui/motion.ts: two tickers that run while the page is awake, one under the host's own reduced-motion
// setting (`open`'s `reducedMotion`) and one under a setting the test flips, standing in for the user changing it. And the
// waveform's connecting light (src/ui/connectingLight.ts) under the flipped setting, for a connection the test starts and ends.
import { Text, View, effect, mount, reduceMotion, signal, untracked } from "nsh";
import { Button } from "nsh/base";
import { useConnectingLight } from "./src/ui/connectingLight";
import { useTicker } from "./src/ui/motion";

const awake = signal(true);
const setting = signal(false);
const connecting = signal(false);

function Root() {
  const hostTick = useTicker(awake, 100);
  const flipTick = useTicker(awake, 100, setting);
  const hostCount = signal(-1);
  const flipCount = signal(-1);
  const light = useConnectingLight(connecting, setting);
  const lightCount = signal(-1);
  effect(() => {
    light();
    untracked(() => lightCount.update((n) => n + 1));
  });
  // One change of the clock is one more tick (the first run only reads it).
  effect(() => {
    hostTick();
    untracked(() => hostCount.update((n) => n + 1));
  });
  effect(() => {
    flipTick();
    untracked(() => flipCount.update((n) => n + 1));
  });
  return (
    <View class="flex-1 bg-background">
      <Text>{`host reduced: ${reduceMotion()}`}</Text>
      <Text>{`host ticks: ${hostCount()}`}</Text>
      <Text>{`flip ticks: ${flipCount()}`}</Text>
      <Text>{`light level: ${light().level}`}</Text>
      <Text>{`light phase: ${light().phase}`}</Text>
      <Text>{`light draws: ${lightCount()}`}</Text>
      <Button testID="connect" onPress={() => connecting.set(!connecting())}>
        <Text>connect</Text>
      </Button>
      <Button testID="flip" onPress={() => setting.set(!setting())}>
        <Text>flip</Text>
      </Button>
      <Button testID="sleep" onPress={() => awake.set(!awake())}>
        <Text>sleep</Text>
      </Button>
    </View>
  );
}

mount(() => <Root />);
