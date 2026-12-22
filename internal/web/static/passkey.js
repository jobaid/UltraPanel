// Passkey (WebAuthn) ceremonies for the sign-in and "Sign-in & security" pages.
// Loaded on every page; it only acts when #passkey-login or #add-passkey is present.
(() => {
  'use strict';

  const fromB64url = (s) => {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const toB64url = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const descriptors = (list) => (list || []).map((c) => ({ ...c, id: fromB64url(c.id) }));

  const creationOptions = (pk) => ({
    ...pk,
    challenge: fromB64url(pk.challenge),
    user: { ...pk.user, id: fromB64url(pk.user.id) },
    excludeCredentials: descriptors(pk.excludeCredentials),
  });
  const requestOptions = (pk) => ({
    ...pk,
    challenge: fromB64url(pk.challenge),
    allowCredentials: descriptors(pk.allowCredentials),
  });

  const common = (cred) => ({
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
  });
  const attestationJSON = (cred) => ({
    ...common(cred),
    response: {
      clientDataJSON: toB64url(cred.response.clientDataJSON),
      attestationObject: toB64url(cred.response.attestationObject),
      transports: cred.response.getTransports ? cred.response.getTransports() : [],
    },
  });
  const assertionJSON = (cred) => ({
    ...common(cred),
    response: {
      clientDataJSON: toB64url(cred.response.clientDataJSON),
      authenticatorData: toB64url(cred.response.authenticatorData),
      signature: toB64url(cred.response.signature),
      userHandle: cred.response.userHandle ? toB64url(cred.response.userHandle) : undefined,
    },
  });

  class PanelError extends Error {}

  async function postJSON(url, body, csrf) {
    const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
    if (csrf) headers['X-CSRF-Token'] = csrf;
    const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body), credentials: 'same-origin' });
    const type = res.headers.get('Content-Type') || '';
    if (!type.startsWith('application/json')) {
      throw new PanelError(res.status === 403 ? 'Your session ended. Reload the page and sign in again.'
        : 'The panel sent an unexpected reply. Reload the page and try again.');
    }
    const data = await res.json();
    if (!res.ok) throw new PanelError(data.error || 'Something went wrong. Try again.');
    return data;
  }

  function describe(err) {
    if (err instanceof PanelError) return err.message;
    switch (err && err.name) {
      case 'NotAllowedError': return 'The passkey request was cancelled or timed out.';
      case 'InvalidStateError': return 'This device already has a passkey for your account.';
      case 'SecurityError': return "Passkeys don't work at this address. Open the panel at its configured address (ULTRAPANEL_UI_URL).";
      case 'NotSupportedError': return "This browser or device doesn't support passkeys.";
      default: return 'The passkey request failed. Try again.';
    }
  }

  function show(box, msg) {
    if (!box) return;
    box.textContent = msg;
    box.hidden = !msg;
  }

  // ── sign-in page
  function setupLogin(root) {
    const button = root.querySelector('button');
    const errorBox = document.getElementById('passkey-error');
    if (!window.PublicKeyCredential || !navigator.credentials) {
      button.disabled = true;
      show(errorBox, "This browser can't use passkeys. Use your password.");
      return;
    }
    let pending = null; // AbortController of the autofill (conditional) request

    async function signIn(mediation, controller) {
      const start = await postJSON('/login/passkey/options', {});
      const cred = await navigator.credentials.get({
        publicKey: requestOptions(start.publicKey), mediation, signal: controller.signal,
      });
      if (pending === controller) pending = null;
      const done = await postJSON('/login/passkey', { id: start.id, credential: assertionJSON(cred) });
      window.location.assign(done.redirect || '/');
    }

    // Autofill: the browser lists passkeys in the username field's suggestions.
    async function startAutofill() {
      if (!PublicKeyCredential.isConditionalMediationAvailable) return;
      if (!(await PublicKeyCredential.isConditionalMediationAvailable())) return;
      const controller = new AbortController();
      pending = controller;
      try {
        await signIn('conditional', controller);
      } catch (err) {
        if (pending === controller) pending = null;
        // Nobody clicked anything yet: a browser refusal (no passkey provider, aborted,
        // dismissed) stays quiet. Only a reply from the panel is worth showing.
        if (err instanceof PanelError) show(errorBox, describe(err));
      }
    }
    const stopAutofill = () => {
      if (pending) { pending.abort(); pending = null; }
    };

    button.addEventListener('click', async () => {
      stopAutofill();
      show(errorBox, '');
      button.disabled = true;
      try {
        await signIn('optional', new AbortController());
      } catch (err) {
        show(errorBox, describe(err));
        button.disabled = false;
        startAutofill();
      }
    });

    startAutofill();
    // The server's challenge lasts 5 minutes: renew a waiting autofill request before then.
    setInterval(() => { if (pending) { stopAutofill(); startAutofill(); } }, 4 * 60 * 1000);
  }

  // ── "Sign-in & security" page (may arrive by htmx navigation, so listen on document)
  document.addEventListener('submit', async (ev) => {
    const form = ev.target;
    if (!(form instanceof HTMLFormElement) || form.id !== 'add-passkey') return;
    ev.preventDefault();
    const errorBox = form.querySelector('#passkey-error');
    const button = form.querySelector('button[type="submit"]');
    show(errorBox, '');
    if (!window.PublicKeyCredential || !navigator.credentials) {
      show(errorBox, "This browser can't create passkeys.");
      return;
    }
    button.disabled = true;
    try {
      const csrf = form.dataset.csrf;
      const start = await postJSON(form.dataset.optionsUrl, {}, csrf);
      const cred = await navigator.credentials.create({ publicKey: creationOptions(start.publicKey) });
      const done = await postJSON(form.dataset.finishUrl,
        { id: start.id, nickname: form.elements.nickname.value, credential: attestationJSON(cred) }, csrf);
      window.location.assign(done.redirect || '/security');
    } catch (err) {
      show(errorBox, describe(err));
      button.disabled = false;
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const root = document.getElementById('passkey-login');
    if (root) setupLogin(root);
  });
})();
