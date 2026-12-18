// Runtime image build from the wizards (Quick Start, advanced creator).
// Queues the build through the same API as the image builder tab, then follows that exact
// build by id — a validation error or a missing permission is reported at once instead of
// polling, and an older build of the same runtime class is never mistaken for this one.
(function () {
  var POLL_MS = 3000;
  var MAX_POLLS = 120; // 6 minutes

  function hint(msg) {
    msg = String(msg || '');
    if (/Unable to locate package|non-zero code: 100|No match for argument|No package matches|No package .* available|Nothing to do/i.test(msg)) {
      return 'Nie ma takiego pakietu w repozytorium obrazu bazowego. Obrazy platformy są na UBI9/RHEL ' +
        '(microdnf) — nazwy jak w RHEL/Fedora, np. postgresql, bind-utils, nmap-ncat. ' +
        'Na bazie Debiana/Ubuntu: postgresql-client, dnsutils, netcat-openbsd.';
    }
    if (/pip install/i.test(msg)) {
      return 'pip nie zainstalował pakietu — sprawdź nazwę na pypi.org.';
    }
    if (/non-zero code/i.test(msg)) {
      return 'Komenda w Dockerfile zakończyła się błędem — sprawdź nazwy pakietów (podgląd Dockerfile jest w zakładce Obrazy).';
    }
    return '';
  }

  // fields: form fields of POST /api/runtime-images/build
  // on: {done(build), failed(message, hint), timeout()}
  function start(fields, on) {
    fetch('/api/runtime-images/build', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json'},
      body: new URLSearchParams(fields).toString()
    })
      .then(function (r) {
        return r.json().catch(function () { return {ok: false, detail: 'HTTP ' + r.status}; })
          .then(function (d) {
            if (r.status === 403) d = {ok: false, detail: 'Budowanie obrazów wymaga roli admin.'};
            return d;
          });
      })
      .then(function (d) {
        if (!d.ok || !d.build_id) { on.failed(d.detail || 'Nie udało się zlecić budowania', ''); return; }
        follow(d.build_id, on);
      })
      .catch(function (e) { on.failed('Brak połączenia z serwerem: ' + e, ''); });
  }

  function follow(buildId, on) {
    var polls = 0, misses = 0;
    var t = setInterval(function () {
      polls++;
      fetch('/api/runtime-image-builds/latest?id=' + encodeURIComponent(buildId), {credentials: 'same-origin'})
        .then(function (r) { return r.json(); })
        .then(function (d) {
          misses = 0;
          if (d.status === 'done') { clearInterval(t); on.done(d); }
          else if (d.status === 'failed') { clearInterval(t); on.failed(d.error || 'nieznany błąd', hint(d.error)); }
          else if (polls > MAX_POLLS) { clearInterval(t); on.timeout(); }
        })
        .catch(function () { if (++misses > 5) { clearInterval(t); on.timeout(); } });
    }, POLL_MS);
  }

  // Runtime class + image tag for "base + these packages",
  // e.g. agentis-runtime-shell:latest + "postgresql jq" -> shell-postgresql-jq / agentis-runtime-shell-postgresql-jq:latest
  function names(baseImage, systemPackages, pipPackages) {
    var clean = function (s, n) { return String(s).toLowerCase().replace(/[^a-z0-9]/g, '').substring(0, n); };
    var base = String(baseImage).split('/').pop().replace(/[:@].*$/, '').replace(/^agentis-runtime-/, '')
      .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'custom';
    var words = String(systemPackages || '').split(/\s+/).filter(Boolean);
    if (!words.length) words = String(pipPackages || '').split(/\s+/).filter(Boolean);
    var tools = words.slice(0, 3).map(function (w) { return clean(w, 12); }).filter(Boolean).join('-') || 'env';
    var rc = (base + '-' + tools).substring(0, 60).replace(/-+$/, '');
    return {runtimeClass: rc, image: 'agentis-runtime-' + rc + ':latest'};
  }

  window.mcpImageBuild = {start: start, hint: hint, names: names};
})();
