// Progressive enhancement: follow job progress on the home page, copy links, confirm dangerous actions.
(function () {
  // navigator.clipboard needs a secure context (HTTPS or localhost), so plain HTTP falls back to execCommand.
  var copy = function (text) {
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text); return; }
    var t = document.createElement('textarea');
    t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select(); document.execCommand('copy'); t.remove();
  };
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  });
  document.querySelectorAll('[data-copy]').forEach(function (b) {
    b.addEventListener('click', function () {
      var v = b.dataset.copy;
      if (/^(\/|https?:\/\/)\S*$/.test(v)) v = new URL(v, location.href).href; // Paths and links, other values are copied as is.
      copy(v);
      b.textContent = 'copied';
    });
  });
  // Column picker: all/none apply to the rows left by the filter, the counter shows the whole selection.
  var keys = document.querySelectorAll('input[name=key]'), sel = document.getElementById('sel');
  var count = function () {
    if (sel) sel.textContent = document.querySelectorAll('input[name=key]:checked').length + ' of ' + keys.length + ' selected';
  };
  keys.forEach(function (c) { c.addEventListener('change', count); });
  count();
  document.querySelectorAll('button[data-all]').forEach(function (b) {
    b.addEventListener('click', function () {
      keys.forEach(function (c) { if (c.closest('tr').style.display !== 'none') c.checked = b.dataset.all === '1'; });
      count();
    });
  });
  var rows = document.querySelectorAll('tr[data-case]');
  if (!rows.length) return;
  var active = function (s) { return s === 'queued' || s === 'running'; };
  var known = {};
  rows.forEach(function (r) { known[r.dataset.case] = r.dataset.status; });
  setInterval(function () {
    fetch('/api/cases').then(function (r) { return r.json(); }).then(function (m) {
      rows.forEach(function (r) {
        var j = m[r.dataset.case], s = j ? j.Status : '';
        if (s !== known[r.dataset.case]) return location.reload();
        if (!active(s)) return;
        var m = r.querySelector('.job-msg'); // Queued jobs have no message yet.
        if (m) m.textContent = j.Message.split('\n')[0];
      });
    });
  }, 2000);
})();
