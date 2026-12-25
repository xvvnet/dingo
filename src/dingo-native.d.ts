// Methods of `Dingo` the UI relies on, declared here as well as by the types nsh generates from `ext/dingo-native`.
// Identical signatures merge, so this stays valid once the generated declarations carry them.

import "dingo-native";

declare module "dingo-native" {
  interface DingoModule {
    /** Where engine resources are downloaded from: `dingo` or `direct`. */
    getEngineResourceSource(): Promise<string>;
    setEngineResourceSource(source: string): Promise<void>;
  }
}
