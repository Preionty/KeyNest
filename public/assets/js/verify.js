(function ($) {
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  history.replaceState({}, document.title, location.pathname);
  $.getJSON('api.php?action=csrf').done((csrf) => $.ajax({
    url: 'api.php?action=verify-email', method: 'POST', contentType: 'application/json',
    headers: { 'X-CSRF-Token': csrf.csrf }, data: JSON.stringify({ token })
  }).done((r) => $('#result').text(r.message)).fail((x) => $('#result').text(x.responseJSON?.error || 'Could not verify this link.')));
})(jQuery);
