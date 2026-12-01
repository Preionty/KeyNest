(function ($) {
  'use strict';
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  history.replaceState({}, document.title, location.pathname);
  if (!token) {
    $('#otp-fields').removeClass('hidden');
    $('#otp-fields input').prop('required', true);
  }
  $('#reset-form').on('submit', function (e) {
    e.preventDefault();
    const f = this;
    const payload = token
      ? { token, password: f.password.value }
      : { email: f.email.value, otp: f.otp.value, password: f.password.value };
    $.getJSON('api.php?action=csrf').done((c) => $.ajax({
      url: 'api.php?action=reset-account-password',
      method: 'POST',
      contentType: 'application/json',
      headers: { 'X-CSRF-Token': c.csrf },
      data: JSON.stringify(payload)
    }).done((r) => {
      $('#result').text(r.message);
      f.reset();
    }).fail((x) => $('#result').text(x.responseJSON?.error || 'Could not reset password.')));
  });
})(jQuery);
