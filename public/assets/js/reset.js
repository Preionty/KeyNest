(function ($) {
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  history.replaceState({}, document.title, location.pathname);
  $('#reset-form').on('submit', function (e) {
    e.preventDefault(); const password = this.password.value;
    $.getJSON('api.php?action=csrf').done((c) => $.ajax({
      url: 'api.php?action=reset-account-password', method: 'POST', contentType: 'application/json',
      headers: { 'X-CSRF-Token': c.csrf }, data: JSON.stringify({ token, password })
    }).done((r) => $('#result').text(r.message)).fail((x) => $('#result').text(x.responseJSON?.error || 'Could not reset password.')));
  });
})(jQuery);
