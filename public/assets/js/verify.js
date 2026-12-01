(function ($) {
  'use strict';
  const params = new URLSearchParams(location.hash.slice(1));
  const token = params.get('token');
  const email = params.get('email');
  history.replaceState({}, document.title, location.pathname);

  function verifyPayload(payload) {
    return $.getJSON('api.php?action=csrf').then((csrf) => $.ajax({
      url: 'api.php?action=verify-email',
      method: 'POST',
      contentType: 'application/json',
      headers: { 'X-CSRF-Token': csrf.csrf },
      data: JSON.stringify(payload)
    }));
  }

  if (token) {
    $('#result').text('Verifying your link…');
    verifyPayload({ token })
      .done((r) => $('#result').text(r.message))
      .fail((x) => {
        $('#result').text(x.responseJSON?.error || 'Could not verify this link. Enter your email and 6-digit code below.');
        $('#verify-otp-form').removeClass('hidden');
      });
  } else {
    $('#verify-otp-form').removeClass('hidden');
    if (email) $('#verify-otp-form [name=email]').val(email);
  }

  $('#verify-otp-form').on('submit', function (e) {
    e.preventDefault();
    const f = this;
    verifyPayload({ email: f.email.value, otp: f.otp.value })
      .done((r) => {
        $('#result').text(r.message);
        $('#verify-otp-form').addClass('hidden');
      })
      .fail((x) => $('#result').text(x.responseJSON?.error || 'Could not verify this code.'));
  });
})(jQuery);
