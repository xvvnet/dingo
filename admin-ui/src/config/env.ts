import { createContext, useContext, type Accessor } from "solid-js";
import type { Editor } from "./editor";
import type { Lang } from "./types";
import type { Translate } from "./i18n";
import type { Confirmer } from "./confirm";
import type { Previewer } from "./preview";
import type { PageProps } from "../shared";
import type { Publisher } from "./publish";

/* 子组件共用的运行环境:翻译、编辑器状态、预览与发布状态、确认对话框。 */
export interface Env {
  t: Translate;
  lang: Accessor<Lang>;
  ed: Editor;
  pub: Publisher;
  prev: Previewer;
  confirm: Confirmer;
  api: PageProps["api"];
  go: PageProps["go"];
  notify: (message: string, kind?: "success" | "error") => void;
  say: (message: string) => void;
}

export const EnvContext = createContext<Env>();

export function useEnv(): Env {
  const env = useContext(EnvContext);
  if (!env) throw new Error("Config components must be rendered inside <Config>");
  return env;
}
