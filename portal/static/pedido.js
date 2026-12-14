(() => {
  const fields = document.getElementById('activityFields');
  const consultations = document.getElementById('consultFields');
  const form = fields.form;
  const {service, mode, topic, day, requested_time} = form.elements;
  function sync() {
    const referral = service.selectedOptions[0].hasAttribute('data-referral');
    const refFields = document.getElementById('refFields');
    refFields.disabled = refFields.hidden = !referral;
    refFields.style.display = referral ? 'block' : 'none';
    document.getElementById('trackingNote').style.display = referral ? 'none' : 'block';
    const button = form.querySelector('button.primary');
    button.textContent = referral ? 'Encaminhar para atendimento' : 'Registrar pedido';
    button.disabled = referral && form.elements.recipient.options.length < 2;
    const consult = service.value === 'Solicitar consultas';
    consultations.disabled = consultations.hidden = !consult;
    consultations.style.display = consult ? 'block' : 'none';
    const active = service.selectedOptions[0].hasAttribute('data-activity');
    fields.disabled = fields.hidden = !active;
    fields.style.display = active ? 'block' : 'none';
    const custom = active && mode.value === 'custom';
    topic.parentElement.style.display = custom ? 'block' : 'none';
    topic.parentElement.hidden = topic.disabled = !custom;
    topic.required = custom;
    topic.setCustomValidity(custom && !topic.value.trim() ? 'Informe o tema desejado.' : '');
    day.required = active && !!requested_time.value;
  }
  form.addEventListener('input', sync);
  form.addEventListener('change', sync);
  window.addEventListener('pageshow', sync);
  sync();
})();
