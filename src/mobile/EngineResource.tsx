// The page the 引擎资源下载 settings row opens: Dingo or direct.

import { t } from "nsh/i18n";
import { chooseEngineResourceSource, ENGINE_RESOURCE_SOURCES, engineResourceError, engineResourceName, engineResourceSaving, engineResourceSource, readEngineResourceSource } from "../engineResource";
import { ChoiceList } from "./ChoiceList";
import { Banner, Page } from "./parts";

export function EngineResourcePage() {
  void readEngineResourceSource();
  return (
    <Page testID="mobile-engine-resources">
      <If when={engineResourceError()}>{(m) => <Banner testID="engine-resources-error" message={m()} />}</If>
      <ChoiceList
        testID="engine-resources-picker"
        checkTestID="engine-resources-check"
        label={t("engineResources.title")}
        options={ENGINE_RESOURCE_SOURCES}
        name={engineResourceName}
        value={engineResourceSource()}
        onChange={(next) => void chooseEngineResourceSource(next)}
        disabled={engineResourceSaving()}
      />
    </Page>
  );
}
