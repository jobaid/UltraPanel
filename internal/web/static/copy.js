// Copy buttons: <button data-copy="id of the element to copy">.
document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy]');
  const source = button && document.getElementById(button.dataset.copy);
  if (!source) return;
  let done = 'Copied';
  try {
    await navigator.clipboard.writeText(source.textContent);
  } catch { // no permission, or the panel isn't on HTTPS: select it instead
    getSelection().selectAllChildren(source);
    done = 'Selected, now copy';
  }
  const label = button.dataset.label ||= button.textContent;
  button.textContent = done;
  setTimeout(() => { button.textContent = label; }, 2500);
});
