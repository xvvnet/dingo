import { Show, createSignal, createUniqueId, type JSX } from "solid-js";
import { Copy, RefreshCw } from "lucide-solid";
import { copyText } from "../clipboard";
import { errorText } from "./data";
import type { I18n } from "./i18n";
import { ErrorLine, Modal, Spinner } from "./Modal";
import { MIN_PASSWORD, generatePassword } from "./password";

type T = I18n["t"];

function PasswordField(props: {
  t: T;
  id: string;
  label: string;
  value: string;
  onInput: (v: string) => void;
  onCopied: () => void;
  inputRef: (el: HTMLInputElement) => void;
}) {
  let input!: HTMLInputElement;
  const regenerate = () => { props.onInput(generatePassword()); input.focus(); input.select(); };
  const copy = () => { copyText(props.value, input).then(props.onCopied, () => { input.focus(); input.select(); }); };
  return (
    <div class="mg-field">
      <label for={props.id}>{props.label}</label>
      <div class="mg-pw">
        <input
          ref={(el) => { input = el; props.inputRef(el); }}
          id={props.id}
          class="mg-input mono"
          type="text"
          value={props.value}
          required
          minLength={MIN_PASSWORD}
          maxLength={256}
          autocomplete="new-password"
          spellcheck={false}
          onInput={(e) => props.onInput(e.currentTarget.value)}
        />
        <button type="button" class="mg-btn" onClick={regenerate} aria-label={props.t("pw.genAria")}>
          <RefreshCw size={13} aria-hidden="true" />{props.t("pw.gen")}
        </button>
        <button type="button" class="mg-btn" onClick={copy} aria-label={props.t("pw.copyAria")}>
          <Copy size={13} aria-hidden="true" />{props.t("pw.copy")}
        </button>
      </div>
    </div>
  );
}

/** Shared form shell: validates in order, shows one inline error, stays open when the request fails. */
function FormModal(props: {
  t: T;
  title: string;
  okLabel: string;
  onClose: () => void;
  /** Returns an error text for the first invalid field and focuses it, or "" when all is well. */
  validate: () => string;
  submit: () => Promise<void>;
  children: JSX.Element;
}) {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (busy()) return;
    const invalid = props.validate();
    if (invalid) { setError(invalid); return; }
    setError("");
    setBusy(true);
    try {
      await props.submit();
    } catch (err) {
      setBusy(false);
      setError(errorText(err, props.t("err.unknown")));
    }
  };
  return (
    <Modal title={props.title} onClose={props.onClose} busy={busy()}>
      <form novalidate onSubmit={submit} aria-busy={busy()}>
        {props.children}
        <ErrorLine message={error()} />
        <div class="mg-dialog-actions">
          <button type="button" class="mg-btn" disabled={busy()} onClick={props.onClose}>{props.t("cancel")}</button>
          <button type="submit" class="mg-btn primary" disabled={busy()}>
            <Show when={busy()}><Spinner /></Show>{props.okLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function CreateUserModal(props: {
  t: T;
  exists: (email: string) => boolean;
  onPasswordCopied: () => void;
  onClose: () => void;
  /** Resolves when the user exists; the modal closes itself afterwards. */
  create: (email: string, password: string) => Promise<void>;
}) {
  const [email, setEmail] = createSignal("");
  const [password, setPassword] = createSignal(generatePassword());
  const ids = { email: createUniqueId(), pw: createUniqueId() };
  let emailInput!: HTMLInputElement;
  let pwInput!: HTMLInputElement;
  const validate = () => {
    const v = email().trim();
    if (!EMAIL_RE.test(v)) { emailInput.focus(); return props.t("us.emailBad"); }
    if (props.exists(v)) { emailInput.focus(); return props.t("us.emailDup"); }
    if (password().length < MIN_PASSWORD) { pwInput.focus(); return props.t("us.pwShort"); }
    return "";
  };
  return (
    <FormModal
      t={props.t}
      title={props.t("us.new")}
      okLabel={props.t("us.createOk")}
      onClose={props.onClose}
      validate={validate}
      submit={() => props.create(email().trim(), password())}
    >
      <div class="mg-field">
        <label for={ids.email}>{props.t("us.email")}</label>
        <input
          ref={emailInput}
          id={ids.email}
          class="mg-input"
          type="email"
          data-initial=""
          value={email()}
          required
          maxLength={254}
          autocomplete="off"
          spellcheck={false}
          onInput={(e) => setEmail(e.currentTarget.value)}
        />
      </div>
      <PasswordField t={props.t} id={ids.pw} label={props.t("us.pw")} value={password()} onInput={setPassword} onCopied={props.onPasswordCopied} inputRef={(el) => { pwInput = el; }} />
    </FormModal>
  );
}

export function ResetPasswordModal(props: {
  t: T;
  email: string;
  onPasswordCopied: () => void;
  onClose: () => void;
  reset: (password: string) => Promise<void>;
}) {
  const [password, setPassword] = createSignal(generatePassword());
  const id = createUniqueId();
  let pwInput!: HTMLInputElement;
  const validate = () => {
    if (password().length < MIN_PASSWORD) { pwInput.focus(); return props.t("us.pwShort"); }
    return "";
  };
  return (
    <FormModal
      t={props.t}
      title={props.t("us.resetTitle", { e: props.email })}
      okLabel={props.t("us.resetOk")}
      onClose={props.onClose}
      validate={validate}
      submit={() => props.reset(password())}
    >
      <PasswordField t={props.t} id={id} label={props.t("us.newPw")} value={password()} onInput={setPassword} onCopied={props.onPasswordCopied} inputRef={(el) => { pwInput = el; }} />
    </FormModal>
  );
}
