// Where the engine's resources are downloaded from: through Dingo (the default) or directly. Native keeps the choice;
// this holds what native last said, so a check mark never claims a choice that was not stored.

import { signal, untracked } from "nsh";
import { t, type TranslationKey } from "nsh/i18n";
import { Dingo } from "dingo-native";

export type EngineResourceSource = "dingo" | "direct";

export const ENGINE_RESOURCE_SOURCES: readonly EngineResourceSource[] = ["dingo", "direct"];

/** `null` until native has answered. */
const source = signal<EngineResourceSource | null>(null);
const saving = signal(false);
const failure = signal<TranslationKey | null>(null);
/** Counts reads and writes: a read that a later read or write has overtaken is dropped. */
let latest = 0;

/** The stored choice (reactive). */
export function engineResourceSource(): EngineResourceSource | null {
  return source();
}

export function engineResourceSaving(): boolean {
  return saving();
}

/** What went wrong last, in the language shown now (reactive). */
export function engineResourceError(): string | null {
  const key = failure();
  return key ? t(key) : null;
}

/** A choice's name (reactive). */
export function engineResourceName(id: EngineResourceSource): string {
  return id === "direct" ? t("engineResources.direct") : "Dingo";
}

/** Reads the stored choice. Never rejects. */
export async function readEngineResourceSource(): Promise<void> {
  if (untracked(saving)) return;
  const mine = ++latest;
  try {
    const stored = await Dingo.getEngineResourceSource();
    if (mine !== latest) return;
    source.set(stored === "direct" ? "direct" : "dingo");
    failure.set(null);
  } catch (error) {
    if (mine !== latest) return;
    console.warn("Dingo could not read the engine resource source", error);
    failure.set("engineResources.readFailed");
  }
}

/** Stores `next`; the choice shown changes only once native has it. Never rejects. */
export async function chooseEngineResourceSource(next: EngineResourceSource): Promise<void> {
  if (untracked(saving) || untracked(source) === next) return;
  latest++;
  saving.set(true);
  failure.set(null);
  try {
    await Dingo.setEngineResourceSource(next);
    source.set(next);
  } catch (error) {
    console.warn("Dingo could not save the engine resource source", error);
    failure.set("engineResources.saveFailed");
  } finally {
    saving.set(false);
  }
}
