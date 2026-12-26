(() => {
  for (const link of document.querySelectorAll('.site .anchor')) {
    const status = link.querySelector('[role=status]');
    let timer;
    link.addEventListener('click', async (event) => {
      // Leave new-tab clicks to the browser.
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      try {
        await navigator.clipboard.writeText(link.href);
      } catch {
        // Without clipboard access, put the link in the address bar.
        location.assign(link.href);
        return;
      }
      history.replaceState(history.state, '', link.href);
      status.textContent = 'Copied';
      clearTimeout(timer);
      timer = setTimeout(() => { status.textContent = ''; }, 2000);
    });
  }
})();
