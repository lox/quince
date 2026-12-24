(() => {
  for (const button of document.querySelectorAll('[data-copy]')) {
    const target = document.getElementById(button.dataset.copy);
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(target.value ?? target.textContent);
        button.textContent = 'Copied';
      } catch {
        if (target.select) target.select();
        else window.getSelection().selectAllChildren(target);
        button.textContent = 'Copy the selected text';
      }
    });
  }
  const copy = document.querySelector('#copy-feedback');
  if (copy) {
    const instructions = document.querySelector('#feedback-text');
    const status = document.querySelector('#copy-status');
    copy.hidden = false;
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(instructions.value);
        status.textContent = 'Copied';
      } catch {
        document.querySelector('#feedback-preview').open = true;
        instructions.focus();
        instructions.select();
        status.textContent = 'Copy the selected text below.';
      }
    });
    return;
  }

  const options = document.querySelector('#assignment-options');
  if (options) {
    const form = options.closest('form');
    const scope = form.elements.scope;
    const setup = document.querySelector('#local-setup');
    function updateSetup() {
      options.hidden = form.elements.action.value === 'disable';
      if (!scope) return;
      form.elements.minutes.disabled = options.hidden;
      document.querySelector('#trunk-help').hidden = scope.value === 'pr';
      document.querySelector('#both-help').hidden = scope.value !== 'both';
      if (setup) setup.hidden = scope.value === 'pr';
    }
    form.addEventListener('change', updateSetup);
    window.addEventListener('pageshow', updateSetup);
    updateSetup();
    return;
  }

  const rows = [...document.querySelectorAll('.ws-repo')];
  const search = document.querySelector('#search');
  const owner = document.querySelector('#owner');
  const state = document.querySelector('#state');
  const all = document.querySelector('#all');
  const bulk = document.querySelector('#bulk');
  const empty = document.querySelector('#no-results');
  const discovery = document.querySelector('#discovery');
  if (!all) return;
  let loading = !!discovery;
  function refresh() {
    let visible = 0, selected = 0;
    for (const row of rows) {
      const box = row.querySelector('input');
      row.hidden = !box.value.includes(search.value.trim().toLowerCase()) ||
        (owner.value && !box.value.startsWith(owner.value + '/')) ||
        (state.value && row.dataset.state !== state.value);
      if (row.hidden) box.checked = false;
      else visible++;
      if (box.checked) selected++;
    }
    all.checked = visible > 0 && selected === visible;
    all.indeterminate = selected > 0 && selected < visible;
    bulk.disabled = !selected;
    bulk.textContent = `Edit selected (${selected})`;
    empty.hidden = loading || visible > 0;
  }
  all.addEventListener('input', () => {
    for (const row of rows) row.querySelector('input').checked = !row.hidden && all.checked;
  });
  all.form.addEventListener('input', refresh);
  window.addEventListener('pageshow', refresh);
  refresh();

  async function discover() {
    const link = discovery.querySelector('a');
    discovery.textContent = ' · Checking GitHub…';
    try {
      const response = await fetch(link.href, {
        headers: { 'X-Quince-Revision': all.form.elements.revision.value }, redirect: 'error'
      });
      if (response.status === 409) {
        discovery.textContent = ' · Settings changed. ';
        link.textContent = 'Reload';
        discovery.append(link);
        return;
      }
      if (!response.ok) throw new Error();
      // Append only new rows. Never replace a selection or extend a bulk edit.
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const badges = new Map([...page.querySelectorAll('[data-public]')].map(badge => [badge.dataset.public, badge]));
      for (const name of document.querySelectorAll('[data-repo]')) {
        const badge = badges.get(name.dataset.repo);
        if (badge) name.after(' ', badge.cloneNode(true));
      }
      const added = page.querySelectorAll('.ws-repo');
      empty.before(...added);
      rows.push(...added);
      document.querySelector('#total').textContent = rows.length;
      if (response.headers.has('X-Quince-Incomplete')) throw new Error();
      discovery.remove();
    } catch {
      discovery.textContent = ' · GitHub results incomplete. ';
      link.textContent = 'Retry';
      discovery.append(link);
    } finally {
      loading = false;
      refresh();
    }
  }
  if (discovery) discover();
})();
