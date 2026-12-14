// Keep the dialog in its owning workspace. Make every sibling along its
// ancestor chain inert, including the toolbar and the reparented video.
export function isolateDialog(dialog: HTMLElement, initial: HTMLElement): () => void {
  const trigger = document.activeElement;
  const siblings: HTMLElement[] = [];
  let node = dialog;
  while (node.parentElement && !node.classList.contains('workbench-shell') && node.parentElement !== document.body) {
    for (const other of node.parentElement.children) {
      if (other instanceof HTMLElement && other !== node && !other.inert) {
        siblings.push(other);
        other.inert = true;
      }
    }
    node = node.parentElement;
  }
  const trap = (event: KeyboardEvent) => {
    if (event.key !== 'Tab') return;
    const items = [...dialog.querySelectorAll<HTMLElement>('button, input, select, textarea, a[href], [tabindex]')]
      .filter(el => el.tabIndex >= 0 && !el.matches(':disabled') && !el.closest('[hidden], [inert]'));
    const first = items[0], last = items.at(-1);
    if (document.activeElement === (event.shiftKey ? first : last)) {
      event.preventDefault();
      (event.shiftKey ? last : first)?.focus();
    }
  };
  dialog.addEventListener('keydown', trap);
  initial.focus();
  return () => {
    dialog.removeEventListener('keydown', trap);
    for (const el of siblings) el.inert = false;
    if (trigger instanceof HTMLElement && trigger.isConnected) trigger.focus();
  };
}

export function connectTab(button: HTMLButtonElement, panel: HTMLElement, id: string): void {
  button.id = id + '-tab';
  panel.id = id + '-panel';
  button.setAttribute('aria-controls', panel.id);
  panel.setAttribute('role', 'tabpanel');
  panel.setAttribute('aria-labelledby', button.id);
  button.addEventListener('keydown', event => {
    const buttons = [...button.parentElement!.querySelectorAll<HTMLButtonElement>('[role=tab]')];
    const i = buttons.indexOf(button);
    const next = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: buttons.length - 1 };
    if (!Object.hasOwn(next, event.key)) return;
    event.preventDefault();
    const target = buttons[(next[event.key as keyof typeof next] + buttons.length) % buttons.length]!;
    target.click();
    target.focus();
  });
}
