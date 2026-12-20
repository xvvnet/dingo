export async function copyText(text: string, from?: HTMLInputElement | HTMLTextAreaElement): Promise<void> {
  if (navigator.clipboard?.writeText && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall back to copying a selection if clipboard permission is unavailable.
    }
  }

  const previous = document.activeElement;
  const field = from ?? document.createElement("textarea");
  if (!from) {
    field.readOnly = true;
    field.value = text;
    field.tabIndex = -1;
    field.style.cssText = "position:fixed;top:0;left:0;opacity:0";
    document.body.append(field);
  }
  try {
    field.focus({ preventScroll: true });
    field.select();
    if (!document.execCommand("copy")) throw new Error("Copy failed");
  } finally {
    if (!from) {
      field.remove();
      if (previous instanceof HTMLElement) previous.focus({ preventScroll: true });
    }
  }
}
