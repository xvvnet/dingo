// A test entry for Flow.test.tsx, never imported by the app: it mounts the real <Flow/> in a window and feeds
// the real telemetry from what the test keeps in storage under "flow-test" ({ flows, partial }), polled.

import { effect, mount, Storage, untracked, View } from "nsh";
import { Window } from "nsh/desktop";
import { record, resetTelemetry } from "../telemetry";
import { Flow } from "./Flow";

let last: string | null = null;

async function pull(): Promise<void> {
  const raw = await Storage.getItem("flow-test");
  if (raw === null || raw === last) return;
  last = raw;
  const data = JSON.parse(raw) as { flows?: never[]; partial?: boolean };
  record({ account: "flow-test", state: "connected", uploaded: 0, downloaded: 0, flows: data.flows ?? [], partial: data.partial === true });
}

function Root() {
  effect(() =>
    untracked(() => {
      resetTelemetry();
      void pull().catch(() => {});
      const timer = setInterval(() => void pull().catch(() => {}), 50);
      return () => clearInterval(timer);
    }),
  );
  return (
    <View class="flex-1">
      <Flow />
    </View>
  );
}

mount(() => (
  <Window id="main" title="Flow" defaultSize={{ width: 800, height: 580 }}>
    {Root}
  </Window>
));
