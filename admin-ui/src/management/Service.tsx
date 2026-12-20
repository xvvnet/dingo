import { Match, Show, Switch, createEffect, createMemo, createSignal, createUniqueId, on, onCleanup } from "solid-js";
import { Copy, RefreshCw } from "lucide-solid";
import type { PageProps } from "../shared";
import { copyText } from "../clipboard";
import { errorText, isAbort, str } from "./data";
import { Spinner } from "./Modal";
import { buildQr, checkServiceUrl, setupLink, validKey } from "./setup";
import { useI18n } from "./useI18n";
import "./management.css";

interface ServiceData {
  publicUrl: string;
  publicKey: string;
  version: string;
}

function readService(raw: unknown): ServiceData {
  const r = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  return {
    publicUrl: typeof r.publicUrl === "string" ? r.publicUrl.trim() : "",
    publicKey: typeof r.publicKey === "string" ? r.publicKey.trim() : "",
    version: str(r.version, 64),
  };
}

export function Service(props: PageProps) {
  const { t } = useI18n(props.lang);
  const ids = { heading: createUniqueId(), addr: createUniqueId(), addrErr: createUniqueId(), key: createUniqueId(), link: createUniqueId(), qr: createUniqueId() };

  const [data, setData] = createSignal<ServiceData | null>(null);
  const [loadError, setLoadError] = createSignal("");
  const [loading, setLoading] = createSignal(false);
  const [text, setText] = createSignal("");
  const [edited, setEdited] = createSignal(false);
  let linkInput: HTMLInputElement | undefined;
  let alive = true;
  let controller: AbortController | null = null;
  onCleanup(() => { alive = false; controller?.abort(); });

  const defaultUrl = () => data()?.publicUrl || location.origin;

  /* ── load: on every return to this route, on demand, never while hidden ── */
  async function load() {
    controller?.abort();
    const ctl = new AbortController();
    controller = ctl;
    setLoading(true);
    try {
      const next = readService(await props.api.get<unknown>("/service", ctl.signal));
      if (ctl.signal.aborted) return;
      setData(next);
      setLoadError("");
      if (!edited()) setText(defaultUrl());
    } catch (e) {
      if (ctl.signal.aborted || isAbort(e)) return;
      const message = errorText(e, t("err.unknown"));
      if (data()) props.notify(message, "error");
      else setLoadError(message);
    } finally {
      if (controller === ctl) { setLoading(false); controller = null; }
    }
  }
  createEffect(on(() => props.active(), (active) => {
    if (active) void load();
    else { controller?.abort(); controller = null; setLoading(false); }
  }));

  /* ── derived state ── */
  const check = createMemo(() => checkServiceUrl(text()));
  const urlError = () => { const c = check(); return "error" in c ? t(c.error) : ""; };
  const keyOk = createMemo(() => validKey(data()?.publicKey));
  const link = createMemo(() => {
    const c = check();
    const d = data();
    return "url" in c && d && keyOk() ? setupLink(c.url, d.publicKey) : "";
  });
  const qr = createMemo(() => buildQr(link()));
  const source = () => t(edited() ? "sv.srcEdited" : data()?.publicUrl ? "sv.srcServer" : "sv.srcBrowser");

  const onAddress = (value: string) => {
    setText(value);
    setEdited(value.trim() !== defaultUrl());
  };
  const restore = () => { setEdited(false); setText(defaultUrl()); };

  const copy = (value: string | undefined, from?: HTMLInputElement) => {
    if (!value) return;
    copyText(value, from).then(
      () => { if (alive) props.notify(t("sv.copied"), "success"); },
      () => {
        if (!alive) return;
        from?.focus();
        from?.select();
        props.notify(t("sv.copyFail"), "error");
      },
    );
  };

  return (
    <section class="page mg mg-service" hidden={!props.active()} aria-labelledby={ids.heading}>
      <header class="page-header">
        <h1 id={ids.heading}>{t("nav.service")}</h1>
        <Show when={loading() && data()}><span class="mg-busy" role="status"><Spinner /><span class="mg-vh">{t("loading")}</span></span></Show>
        <span class="mg-grow" />
        <button type="button" class="mg-btn icon ghost" aria-label={t("refresh")} title={t("refresh")} disabled={loading()} onClick={() => void load()}>
          <span classList={{ "mg-turn": loading() }}><RefreshCw size={15} aria-hidden="true" /></span>
        </button>
      </header>

      <Switch>
        <Match when={data()}>
          {(d) => (
            <div class="panel mg-sv" aria-label={t("sv.title")}>
              <div class="mg-sec">
                <h2 id={`${ids.addr}-h`}>{t("sv.addr")}</h2>
                <div class="mg-row">
                  <input
                    id={ids.addr}
                    class="mg-input mono"
                    type="text"
                    inputmode="url"
                    value={text()}
                    maxLength={2048}
                    autocomplete="off"
                    autocapitalize="off"
                    spellcheck={false}
                    aria-labelledby={`${ids.addr}-h`}
                    aria-describedby={`${ids.addrErr} ${ids.addr}-src`}
                    aria-invalid={!!urlError()}
                    onInput={(e) => onAddress(e.currentTarget.value)}
                  />
                  <Show when={edited()}><button type="button" class="mg-btn" onClick={restore}>{t("sv.restore")}</button></Show>
                </div>
                <p class="mg-note" id={`${ids.addr}-src`}>{source()}</p>
                <div class="mg-err" id={ids.addrErr} role="alert">{urlError()}</div>
              </div>

              <div class="mg-sec">
                <h2 id={`${ids.key}-h`}>{t("sv.key")}</h2>
                <div class="mg-row">
                  <div class="mg-box mono" id={ids.key} role="group" aria-labelledby={`${ids.key}-h`}>{d().publicKey || "—"}</div>
                  <button type="button" class="mg-btn" disabled={!d().publicKey} onClick={() => copy(d().publicKey)}>
                    <Copy size={13} aria-hidden="true" />{t("sv.copyKey")}
                  </button>
                </div>
                <div class="mg-err" role="alert">{keyOk() ? "" : t("sv.keyBad")}</div>
              </div>

              <div class="mg-sec">
                <h2 id={`${ids.link}-h`}>{t("sv.link")}</h2>
                <div class="mg-row">
                  <input
                    ref={linkInput}
                    id={ids.link}
                    class="mg-input mono"
                    type="text"
                    readOnly
                    disabled={!link()}
                    value={link()}
                    spellcheck={false}
                    aria-labelledby={`${ids.link}-h`}
                  />
                  <button type="button" class="mg-btn primary" disabled={!link()} onClick={() => copy(link(), linkInput)}>
                    <Copy size={13} aria-hidden="true" />{t("sv.copyLink")}
                  </button>
                </div>
              </div>

              <div class="mg-sec">
                <h2>{t("sv.qr")}</h2>
                <p class="mg-note">{t("sv.qrHint")}</p>
                <div class="mg-qr-box">
                  <Switch>
                    <Match when={qr().kind === "none"}><p class="mg-note">{t("sv.qrNone")}</p></Match>
                    <Match when={qr().kind === "toolong"}><p class="mg-note mg-err" role="alert">{t("sv.qrLong")}</p></Match>
                    <Match when={(() => { const v = qr(); return v.kind === "ok" ? v : null; })()}>
                      {(v) => (
                        // Black modules on a white quiet zone whatever the page's colours, so phones can always read it.
                        <svg class="mg-qr" viewBox={`0 0 ${v().dim} ${v().dim}`} role="img" aria-label={t("sv.qrAria")} shape-rendering="crispEdges">
                          <rect width={v().dim} height={v().dim} fill="#fff" />
                          <path d={v().path} fill="#000" />
                        </svg>
                      )}
                    </Match>
                  </Switch>
                </div>
              </div>

              <div class="mg-sec mg-meta">
                <span>{t("sv.version")} <b class="mono">{d().version || "—"}</b></span>
              </div>
            </div>
          )}
        </Match>
        <Match when={loadError()}>
          <div class="panel mg-state error" role="alert">
            <span>{t("sv.loadErr")}{props.lang() === "en" ? ": " : "："}{loadError()}</span>
            <button type="button" class="mg-btn" onClick={() => void load()}>{t("retry")}</button>
          </div>
        </Match>
        <Match when={true}>
          <div class="panel mg-state" role="status"><Spinner /><span class="mg-vh">{t("loading")}</span></div>
        </Match>
      </Switch>
    </section>
  );
}
