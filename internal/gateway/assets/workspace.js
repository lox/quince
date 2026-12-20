(() => {
  const rows = [...document.querySelectorAll('.ws-repo')];
  const search = document.querySelector('#search');
  const owner = document.querySelector('#owner');
  const state = document.querySelector('#state');
  const all = document.querySelector('#all');
  const bulk = document.querySelector('#bulk');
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
    document.querySelector('#no-results').hidden = visible > 0;
  }
  all.addEventListener('input', () => {
    for (const row of rows) row.querySelector('input').checked = !row.hidden && all.checked;
  });
  all.form.addEventListener('input', refresh);
  window.addEventListener('pageshow', refresh);
})();
