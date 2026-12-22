(() => {
  const reviews = document.querySelector('#monthly-reviews');
  const estimate = document.querySelector('#monthly-cost');
  const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });

  function update() {
    const valid = reviews.validity.valid;
    reviews.setAttribute('aria-invalid', !valid);
    document.querySelector('#count-hint').hidden = valid;
    estimate.value = valid ? usd.format(Number(reviews.value) * Number(estimate.dataset.mean)) : '–';
  }

  reviews.addEventListener('input', update);
  window.addEventListener('pageshow', update);
  update();
  document.querySelector('#calculator').hidden = false;
})();
