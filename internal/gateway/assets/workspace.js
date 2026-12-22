(() => {
  const scope = document.querySelector('select[name="scope"]');
  if (scope) {
    const trust = scope.form.elements.trust_local;
    const user = scope.form.elements.local_user;
    function updateTrust() {
      trust.disabled = scope.value === 'pr' || scope.form.elements.action.value === 'disable';
      if (scope.value === 'pr') trust.checked = false;
      if (user) {
        user.required = trust.checked && !trust.disabled;
        user.disabled = !user.required;
        document.querySelector('#local-setup').hidden = user.disabled;
      }
    }
    scope.form.addEventListener('change', updateTrust);
    window.addEventListener('pageshow', updateTrust);
    updateTrust();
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
