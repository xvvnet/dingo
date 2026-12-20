import { ErrorBoundary } from "solid-js";
import { render } from "solid-js/web";
import { App } from "./App";
import { createTranslator, detectLanguage } from "./i18n";
import { ErrorPanel } from "./shell/ErrorPanel";
import "./styles.css";

const t = createTranslator(detectLanguage);

render(
  () => (
    <ErrorBoundary
      fallback={(error) => {
        console.error(error);
        return (
          <main class="screen">
            <ErrorPanel title={t("failed")} error={error} action={t("reload")} onAction={() => location.reload()} />
          </main>
        );
      }}
    >
      <App />
    </ErrorBoundary>
  ),
  document.getElementById("root")!,
);
