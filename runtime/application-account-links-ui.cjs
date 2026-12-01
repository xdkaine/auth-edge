'use strict';
exports.navigation = '<button id="btn-view-account-links" class="nav-btn" type="button"><span class="nav-icon" aria-hidden="true">↔</span><span class="nav-label">Account links</span></button>\n';
exports.view = `<section id="view-account-links" hidden>
  <div class="view-head"><h1 tabindex="-1">Account links</h1></div>
  <p class="view-sub">Choose which existing application account a person signs in to. Permissions remain in the application.</p>
  <div class="panel">
    <label for="account-links-client">Application</label><select id="account-links-client"></select>
    <p id="account-links-policy-status" role="status"></p>
    <label><input id="account-links-policy-enabled" type="checkbox"> Manage account links here</label>
    <button id="account-links-save-policy" type="button">Save application setting</button>
    <p class="view-sub">Enable this only after the application supports central account links. Disabling it requires switching that application back to its previous mapping mode.</p>
  </div>
  <form id="account-links-form" class="panel">
    <h2>Link an existing account</h2>
    <label for="account-links-person">Person</label><select id="account-links-person" required></select>
    <label for="account-links-target">Application account</label><select id="account-links-target" required></select>
    <label><input id="account-links-enabled" type="checkbox" checked> Link enabled</label>
    <p class="view-sub">Changing or disabling a link invalidates its application sessions on the next protected request. Other applications keep their own links.</p>
    <button id="account-links-save" type="submit">Save link</button>
  </form>
  <details class="panel"><summary>Register an existing application account</summary>
    <p>Use an account that already exists in the selected application. Registration creates no account or permissions.</p>
    <form id="account-links-target-form">
      <label for="account-links-target-id">Existing application account ID</label><input id="account-links-target-id" required pattern="[A-Za-z0-9_-]{1,128}" maxlength="128">
      <label for="account-links-target-label">Account label</label><input id="account-links-target-label" required maxlength="240">
      <button id="account-links-register-target" type="submit">Register existing account</button>
    </form>
  </details>
  <div class="panel"><h2>Existing links</h2><div id="account-links-table" aria-live="polite"></div></div>
</section>\n`;
exports.javascript = `
(function () {
  var state = null;
  function identityLabel(row) {
    return (row.identities || []).map(function (x) { return x.displayName || (x.provider + ': ' + x.subject); }).join(', ') || row.id;
  }
  function selectedClient() { return el('account-links-client').value; }
  function selectedLink() {
    return state && state.links.find(function (x) { return x.clientId === selectedClient() && x.accountId === el('account-links-person').value; });
  }
  function busy(value) {
    ['account-links-save', 'account-links-save-policy', 'account-links-register-target'].forEach(function (id) { el(id).disabled = value; });
  }
  function choosePerson() {
    var link = selectedLink();
    el('account-links-person').disabled = !state.identities.length;
    el('account-links-target').value = link ? link.localUserId : ((state.targets.find(function (x) { return x.clientId === selectedClient(); }) || {}).localUserId || '');
    el('account-links-enabled').checked = link ? link.enabled : true;
  }
  function render() {
    var clientId = selectedClient();
    var policy = state.policies.find(function (x) { return x.clientId === clientId; });
    el('account-links-policy-enabled').checked = !!(policy && policy.enabled);
    el('account-links-policy-status').textContent = policy && policy.enabled ? 'Central account links are active.' : 'The application currently uses its existing account-link configuration.';
    var target = el('account-links-target'); target.replaceChildren();
    state.targets.filter(function (x) { return x.clientId === clientId; }).forEach(function (x) {
      var option = document.createElement('option'); option.value = x.localUserId; option.textContent = x.label; target.appendChild(option);
    });
    var available = target.options.length > 0;
    el('account-links-save').disabled = !available || !state.identities.length;
    el('account-links-save-policy').disabled = !available;
    el('account-links-register-target').disabled = !clientId;
    if (!available) {
      var placeholder = document.createElement('option'); placeholder.textContent = 'No existing accounts have been registered for this application.'; placeholder.value = ''; target.appendChild(placeholder);
    }
    var host = el('account-links-table'); host.replaceChildren();
    var rows = state.links.filter(function (x) { return x.clientId === clientId; });
    if (!rows.length) { var empty = document.createElement('p'); empty.textContent = 'No account links yet.'; host.appendChild(empty); }
    rows.forEach(function (link) {
      var row = document.createElement('div'); row.className = 'panel';
      var person = state.identities.find(function (x) { return x.id === link.accountId; });
      var target = state.targets.find(function (x) { return x.clientId === clientId && x.localUserId === link.localUserId; });
      var text = document.createElement('p'); text.textContent = (person ? identityLabel(person) : 'Unavailable identity') + ' → ' + (target ? target.label : 'Unavailable account') + (link.enabled ? ' · Enabled' : ' · Disabled');
      var edit = document.createElement('button'); edit.type = 'button'; edit.className = 'secondary'; edit.textContent = 'Edit link';
      edit.addEventListener('click', function () { el('account-links-person').value = link.accountId; choosePerson(); el('account-links-person').focus(); });
      row.append(text, edit); host.appendChild(row);
    });
    choosePerson();
  }
  function load() {
    busy(true);
    return api('GET', '/admin/api/account-links').then(function (data) {
      var previous = selectedClient(); state = data;
      var clients = el('account-links-client'); clients.replaceChildren();
      state.clients.forEach(function (x) { var option = document.createElement('option'); option.value = x.clientId; option.textContent = x.name; clients.appendChild(option); });
      if (state.clients.some(function (x) { return x.clientId === previous; })) clients.value = previous;
      var people = el('account-links-person'); var person = people.value; people.replaceChildren();
      state.identities.forEach(function (x) { var option = document.createElement('option'); option.value = x.id; option.textContent = identityLabel(x); people.appendChild(option); });
      if (state.identities.some(function (x) { return x.id === person; })) people.value = person;
      render();
    }).catch(function (error) { setStatus(error.message, true); }).finally(function () { if (state) render(); });
  }
  function linkApi(method,path,body) {
    var snapshot=JSON.parse(JSON.stringify(body));
    var label=function(id){var select=el(id);return select.selectedOptions[0]?.textContent||'Not selected';};
    var previous=selectedLink();
    return requestImpact({title:'Confirm account mapping change',description:'Application: '+label('account-links-client')+'. Person: '+label('account-links-person')+'. Existing account: '+(previous?previous.localUserId:'No link')+'. Selected account: '+label('account-links-target')+'. '+(body.enabled?'Enable mapping.':'Mapping or policy will be updated.'),confirmLabel:'Save change',evidence:'Affected sessions are checked again on their next request. Application permissions stay in the application.'}).then(function(decision){if(!decision.confirmed)throw new Error('Change cancelled.');return api(method,path,snapshot);});
  }
  function save(body) {
    busy(true);
    return linkApi('POST', '/admin/api/account-links', body).then(function () { setStatus('Account links saved.'); return load(); })
      .catch(function (error) { setStatus(error.message, true); }).finally(function () { if (state) render(); });
  }
  el('account-links-client').addEventListener('change', render);
  el('account-links-person').addEventListener('change', choosePerson);
  el('account-links-form').addEventListener('submit', function (event) {
    event.preventDefault(); if (!state) return;
    var link = selectedLink();
    save({ operation: 'link', clientId: selectedClient(), accountId: el('account-links-person').value,
      localUserId: el('account-links-target').value, enabled: el('account-links-enabled').checked,
      expectedVersion: link ? link.version : 0 });
  });
  el('account-links-target-form').addEventListener('submit', function (event) {
    event.preventDefault(); if (!state) return;
    save({ operation: 'target', clientId: selectedClient(), localUserId: el('account-links-target-id').value,
      label: el('account-links-target-label').value });
  });
  el('account-links-save-policy').addEventListener('click', function () {
    if (!state) return;
    var policy = state.policies.find(function (x) { return x.clientId === selectedClient(); });
    save({ operation: 'policy', clientId: selectedClient(), enabled: el('account-links-policy-enabled').checked, expectedVersion: policy ? policy.version : 0 });
  });
  document.addEventListener('authmgr:show-account-links', load);
})();
`;
