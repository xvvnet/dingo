// Test entry for src/ui/motion.ts: two tickers that run while the page is awake, one under the host's own reduced-motion
// setting (`open`'s `reducedMotion`) and one under a setting the test flips, standing in for the user changing it.
import { Text, View, effect, mount, reduceMotion, signal, untracked } from "nsh";
import { Button } from "nsh/base";
import { useTicker } from "./src/ui/motion";

const awake = signal(true);
const setting = signal(false);

function Root() {
  const hostTick = useTicker(awake, 100);
  const flipTick = useTicker(awake, 100, setting);
  const hostCount = signal(-1);
  const flipCount = signal(-1);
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
