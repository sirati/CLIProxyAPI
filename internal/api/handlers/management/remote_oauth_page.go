package management

// remoteOAuthPageHTML is the self-contained HTML/CSS/JS handoff page served on
// the isolated remote OAuth listener for active invite UUIDs only.
//
// Security properties:
//   - Contains zero server branding, provider names, account emails, or OAuth URLs
//     before the visitor submits the valid 6-digit verification code.
//   - Loads zero external scripts, styles, fonts, or images (strict CSP).
//   - Uses relative API paths derived strictly from window.location.pathname.
const remoteOAuthPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<meta name="referrer" content="no-referrer">
<title>Sign-In Verification</title>
<style>
  :root {
    --bg: #f6f7f9;
    --card: #ffffff;
    --text: #111827;
    --muted: #4b5563;
    --border: #d1d5db;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --danger-bg: #fef2f2;
    --danger-border: #fecaca;
    --danger-text: #991b1b;
    --ok-bg: #ecfdf5;
    --ok-border: #a7f3d0;
    --ok-text: #065f46;
    --warn-bg: #fffbeb;
    --warn-border: #fde68a;
    --warn-text: #92400e;
    --code-bg: #f3f4f6;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --text: #f8fafc;
      --muted: #94a3b8;
      --border: #334155;
      --accent: #3b82f6;
      --accent-hover: #2563eb;
      --danger-bg: #450a0a;
      --danger-border: #7f1d1d;
      --danger-text: #fecaca;
      --ok-bg: #064e3b;
      --ok-border: #047857;
      --ok-text: #a7f3d0;
      --warn-bg: #451a03;
      --warn-border: #92400e;
      --warn-text: #fde68a;
      --code-bg: #0f172a;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, sans-serif;
    line-height: 1.5;
  }
  .card {
    width: 100%;
    max-width: 520px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 28px;
    box-shadow: 0 10px 25px rgba(0, 0, 0, 0.08);
  }
  h1 {
    margin: 0 0 8px 0;
    font-size: 1.35rem;
    font-weight: 650;
  }
  p {
    margin: 0 0 16px 0;
    color: var(--muted);
    font-size: 0.95rem;
  }
  .hidden { display: none !important; }
  .badge-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 14px;
  }
  .badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 600;
    background: var(--code-bg);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .note-box {
    padding: 10px 12px;
    border-radius: 8px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    font-size: 0.9rem;
    margin-bottom: 16px;
    word-break: break-word;
  }
  label {
    display: block;
    font-size: 0.88rem;
    font-weight: 600;
    margin-bottom: 6px;
  }
  input[type="text"], textarea {
    width: 100%;
    padding: 11px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 1rem;
    font-family: inherit;
  }
  input.code-input {
    text-align: center;
    font-size: 1.75rem;
    letter-spacing: 0.35em;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-weight: 700;
    padding: 12px;
  }
  textarea {
    min-height: 82px;
    resize: vertical;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.86rem;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 14px;
  }
  button, a.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 10px 16px;
    border-radius: 8px;
    border: 1px solid transparent;
    font-size: 0.94rem;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
    transition: opacity 0.15s ease, background 0.15s ease;
  }
  button:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .btn-primary {
    background: var(--accent);
    color: #ffffff;
  }
  .btn-primary:hover:not(:disabled) {
    background: var(--accent-hover);
  }
  .btn-secondary {
    background: transparent;
    border-color: var(--border);
    color: var(--text);
  }
  .btn-secondary:hover:not(:disabled) {
    background: var(--code-bg);
  }
  .btn-full { width: 100%; }
  .alert {
    padding: 11px 13px;
    border-radius: 8px;
    font-size: 0.9rem;
    margin-bottom: 14px;
    border: 1px solid transparent;
    word-break: break-word;
  }
  .alert-error {
    background: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger-text);
  }
  .alert-ok {
    background: var(--ok-bg);
    border-color: var(--ok-border);
    color: var(--ok-text);
  }
  .alert-warn {
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-text);
  }
  .device-code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 1.8rem;
    font-weight: 700;
    letter-spacing: 0.18em;
    text-align: center;
    padding: 14px;
    border-radius: 10px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    margin: 12px 0;
    user-select: all;
  }
  .steps {
    margin: 0 0 16px 0;
    padding-left: 20px;
    color: var(--muted);
    font-size: 0.92rem;
  }
  .steps li { margin-bottom: 8px; }
  .url-preview {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.8rem;
    color: var(--muted);
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    word-break: break-all;
    margin: 10px 0 14px 0;
  }
  .footer-hint {
    margin-top: 16px;
    font-size: 0.82rem;
    color: var(--muted);
  }
  .divider {
    border: 0;
    border-top: 1px solid var(--border);
    margin: 18px 0;
  }
</style>
</head>
<body>
<main class="card">
  <section id="view-loading">
    <h1>Checking link...</h1>
    <p>Please wait a moment.</p>
  </section>

  <section id="view-code" class="hidden">
    <h1>Enter verification code</h1>
    <p>Enter the 6-digit code shared with you to unlock this sign-in request.</p>
    <div id="code-error" class="alert alert-error hidden"></div>
    <form id="code-form" autocomplete="off">
      <label for="code-input">6-digit code</label>
      <input
        id="code-input"
        class="code-input"
        type="text"
        inputmode="numeric"
        autocomplete="one-time-code"
        maxlength="12"
        placeholder="000000"
        required
      >
      <div class="actions">
        <button id="code-submit" type="submit" class="btn-primary btn-full">Continue</button>
      </div>
    </form>
    <p class="footer-hint">You can reload this page or switch devices with the same link and code until sign-in finishes.</p>
  </section>

  <section id="view-oauth" class="hidden">
    <h1 id="oauth-title">Complete sign-in</h1>
    <div class="badge-row">
      <span id="oauth-provider-badge" class="badge"></span>
      <span id="oauth-mode-badge" class="badge"></span>
      <span id="oauth-attempt-badge" class="badge hidden"></span>
    </div>
    <div id="oauth-target-box" class="note-box hidden"></div>
    <div id="oauth-note-box" class="note-box hidden"></div>
    <div id="oauth-error" class="alert alert-error hidden"></div>
    <div id="oauth-status-box" class="alert alert-warn hidden"></div>

    <div id="flow-browser" class="hidden">
      <ol class="steps">
        <li>Open the sign-in link below and authorize the account.</li>
        <li>After approving, your browser will redirect to a <code>localhost</code> page that cannot load. Copy the full URL from your browser address bar (or the code shown on screen).</li>
        <li>Paste that URL or code below and submit it to finish.</li>
      </ol>
      <div class="actions">
        <a id="browser-auth-link" class="btn btn-primary" href="#" target="_blank" rel="noopener noreferrer">Open sign-in page</a>
        <button id="browser-copy-link" type="button" class="btn-secondary">Copy link</button>
      </div>
      <div id="browser-url-preview" class="url-preview"></div>
      <form id="callback-form" autocomplete="off">
        <label for="callback-input">Redirect URL or authorization code</label>
        <textarea id="callback-input" placeholder="http://localhost:.../callback?code=...&amp;state=..." required></textarea>
        <div class="actions">
          <button id="callback-submit" type="submit" class="btn-primary">Complete sign-in</button>
          <button id="browser-restart" type="button" class="btn-secondary">Start fresh attempt</button>
        </div>
      </form>
    </div>

    <div id="flow-device" class="hidden">
      <ol class="steps">
        <li>Copy the device code below (if shown) and open the verification link.</li>
        <li>Finish signing in on the verification page. This screen updates automatically once authorization succeeds.</li>
      </ol>
      <div id="device-code-wrap" class="hidden">
        <div id="device-code-value" class="device-code"></div>
      </div>
      <div class="actions">
        <a id="device-auth-link" class="btn btn-primary" href="#" target="_blank" rel="noopener noreferrer">Open verification page</a>
        <button id="device-copy-code" type="button" class="btn-secondary hidden">Copy code</button>
        <button id="device-copy-link" type="button" class="btn-secondary">Copy link</button>
      </div>
      <div id="device-url-preview" class="url-preview"></div>
      <hr class="divider">
      <div class="actions">
        <button id="device-restart" type="button" class="btn-secondary">Generate new sign-in attempt</button>
      </div>
    </div>

    <p class="footer-hint">If an attempt fails or times out, this link and 6-digit code remain valid. Click "Start fresh attempt" or reload to try again.</p>
  </section>

  <section id="view-done" class="hidden">
    <h1>Sign-in complete</h1>
    <div class="alert alert-ok">Authorization succeeded and the credential has been saved. This link is now closed.</div>
    <p>You can close this browser tab.</p>
  </section>

  <section id="view-closed" class="hidden">
    <h1>Link unavailable</h1>
    <p>This sign-in link has expired, been completed, or been revoked.</p>
  </section>
</main>
<script>
(function () {
  "use strict";

  var basePath = window.location.pathname.replace(/\/+$/, "");
  var pollTimer = null;
  var currentSession = null;

  var viewLoading = document.getElementById("view-loading");
  var viewCode = document.getElementById("view-code");
  var viewOAuth = document.getElementById("view-oauth");
  var viewDone = document.getElementById("view-done");
  var viewClosed = document.getElementById("view-closed");

  var codeForm = document.getElementById("code-form");
  var codeInput = document.getElementById("code-input");
  var codeSubmit = document.getElementById("code-submit");
  var codeError = document.getElementById("code-error");

  var oauthTitle = document.getElementById("oauth-title");
  var oauthProviderBadge = document.getElementById("oauth-provider-badge");
  var oauthModeBadge = document.getElementById("oauth-mode-badge");
  var oauthAttemptBadge = document.getElementById("oauth-attempt-badge");
  var oauthTargetBox = document.getElementById("oauth-target-box");
  var oauthNoteBox = document.getElementById("oauth-note-box");
  var oauthError = document.getElementById("oauth-error");
  var oauthStatusBox = document.getElementById("oauth-status-box");

  var flowBrowser = document.getElementById("flow-browser");
  var browserAuthLink = document.getElementById("browser-auth-link");
  var browserCopyLink = document.getElementById("browser-copy-link");
  var browserUrlPreview = document.getElementById("browser-url-preview");
  var callbackForm = document.getElementById("callback-form");
  var callbackInput = document.getElementById("callback-input");
  var callbackSubmit = document.getElementById("callback-submit");
  var browserRestart = document.getElementById("browser-restart");

  var flowDevice = document.getElementById("flow-device");
  var deviceCodeWrap = document.getElementById("device-code-wrap");
  var deviceCodeValue = document.getElementById("device-code-value");
  var deviceAuthLink = document.getElementById("device-auth-link");
  var deviceCopyCode = document.getElementById("device-copy-code");
  var deviceCopyLink = document.getElementById("device-copy-link");
  var deviceUrlPreview = document.getElementById("device-url-preview");
  var deviceRestart = document.getElementById("device-restart");

  function showView(target) {
    [viewLoading, viewCode, viewOAuth, viewDone, viewClosed].forEach(function (el) {
      el.classList.toggle("hidden", el !== target);
    });
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function setError(el, msg) {
    if (!msg) {
      el.textContent = "";
      el.classList.add("hidden");
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function setStatus(msg) {
    if (!msg) {
      oauthStatusBox.textContent = "";
      oauthStatusBox.classList.add("hidden");
      return;
    }
    oauthStatusBox.textContent = msg;
    oauthStatusBox.classList.remove("hidden");
  }

  function copyText(text, btn, defaultLabel) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = defaultLabel; }, 1600);
      }).catch(function () {});
    }
  }

  function renderSession(data) {
    currentSession = data;
    setError(oauthError, data.oauth_error || "");
    oauthTitle.textContent = data.mode === "relogin"
      ? "Refresh " + (data.provider_label || data.provider) + " login"
      : "Sign in to " + (data.provider_label || data.provider);

    oauthProviderBadge.textContent = data.provider_label || data.provider || "";
    oauthModeBadge.textContent = data.mode === "relogin" ? "Refresh existing account" : "New account";

    if (data.attempt && data.attempt > 1) {
      oauthAttemptBadge.textContent = "Attempt #" + data.attempt;
      oauthAttemptBadge.classList.remove("hidden");
    } else {
      oauthAttemptBadge.classList.add("hidden");
    }

    if (data.target_hint) {
      oauthTargetBox.textContent = "Target account: " + data.target_hint;
      oauthTargetBox.classList.remove("hidden");
    } else {
      oauthTargetBox.classList.add("hidden");
    }

    if (data.note) {
      oauthNoteBox.textContent = "Note: " + data.note;
      oauthNoteBox.classList.remove("hidden");
    } else {
      oauthNoteBox.classList.add("hidden");
    }

    var isDevice = data.flow === "device" || !data.supports_callback;
    flowBrowser.classList.toggle("hidden", isDevice);
    flowDevice.classList.toggle("hidden", !isDevice);

    if (isDevice) {
      deviceAuthLink.href = data.auth_url || "#";
      deviceUrlPreview.textContent = data.auth_url || "";
      if (data.user_code) {
        deviceCodeValue.textContent = data.user_code;
        deviceCodeWrap.classList.remove("hidden");
        deviceCopyCode.classList.remove("hidden");
      } else {
        deviceCodeWrap.classList.add("hidden");
        deviceCopyCode.classList.add("hidden");
      }
      if (data.oauth_status === "wait") {
        setStatus("Waiting for authorization on the verification page...");
      } else {
        setStatus("");
      }
    } else {
      browserAuthLink.href = data.auth_url || "#";
      browserUrlPreview.textContent = data.auth_url || "";
      if (data.oauth_status === "wait") {
        setStatus("");
      }
    }

    showView(viewOAuth);
    startPolling();
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(function () {
      fetch(basePath + "/status", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      }).then(function (res) {
        if (res.status === 404) {
          stopPolling();
          showView(viewClosed);
          return null;
        }
        if (res.status === 401) {
          stopPolling();
          showView(viewCode);
          return null;
        }
        return res.json();
      }).then(function (data) {
        if (!data) return;
        if (data.status === "completed") {
          stopPolling();
          showView(viewDone);
          return;
        }
        if (data.status === "error") {
          setStatus("");
          setError(oauthError, data.error || "Sign-in attempt failed. Click Start fresh attempt to try again.");
          callbackSubmit.disabled = false;
          return;
        }
      }).catch(function () {});
    }, 2000);
  }

  function checkExistingSession() {
    fetch(basePath + "/session", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store"
    }).then(function (res) {
      if (res.status === 404) {
        showView(viewClosed);
        return null;
      }
      if (res.status === 401) {
        showView(viewCode);
        setTimeout(function () { codeInput.focus(); }, 20);
        return null;
      }
      return res.json().then(function (body) {
        return { ok: res.ok, body: body };
      });
    }).then(function (result) {
      if (!result) return;
      if (result.ok && result.body) {
        if (result.body.status === "completed") {
          showView(viewDone);
        } else {
          renderSession(result.body);
        }
      } else {
        showView(viewCode);
        setError(codeError, (result.body && result.body.error) || "Unable to load session.");
      }
    }).catch(function () {
      showView(viewCode);
    });
  }

  codeForm.addEventListener("submit", function (e) {
    e.preventDefault();
    var digits = (codeInput.value || "").replace(/\D+/g, "");
    if (digits.length !== 6) {
      setError(codeError, "Please enter the 6-digit verification code.");
      return;
    }
    setError(codeError, "");
    codeSubmit.disabled = true;
    fetch(basePath + "/verify", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: digits })
    }).then(function (res) {
      if (res.status === 404) {
        showView(viewClosed);
        return null;
      }
      return res.json().then(function (body) {
        return { ok: res.ok, body: body };
      });
    }).then(function (result) {
      codeSubmit.disabled = false;
      if (!result) return;
      if (!result.ok) {
        setError(codeError, (result.body && result.body.error) || "Verification failed.");
        return;
      }
      codeInput.value = "";
      if (result.body.status === "completed") {
        showView(viewDone);
      } else {
        renderSession(result.body);
      }
    }).catch(function () {
      codeSubmit.disabled = false;
      setError(codeError, "Network error while verifying code. Please try again.");
    });
  });

  callbackForm.addEventListener("submit", function (e) {
    e.preventDefault();
    var raw = (callbackInput.value || "").trim();
    if (!raw) {
      setError(oauthError, "Please paste the redirect URL or authorization code.");
      return;
    }
    setError(oauthError, "");
    setStatus("Submitting authorization and completing sign-in...");
    callbackSubmit.disabled = true;
    fetch(basePath + "/callback", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_url: raw })
    }).then(function (res) {
      if (res.status === 404) {
        stopPolling();
        showView(viewClosed);
        return null;
      }
      if (res.status === 401) {
        stopPolling();
        showView(viewCode);
        return null;
      }
      return res.json().then(function (body) {
        return { ok: res.ok, body: body };
      });
    }).then(function (result) {
      if (!result) return;
      if (!result.ok) {
        callbackSubmit.disabled = false;
        setStatus("");
        setError(oauthError, (result.body && result.body.error) || "Failed to submit callback.");
        return;
      }
      callbackInput.value = "";
      setStatus("Authorization submitted. Finalizing token exchange...");
      startPolling();
    }).catch(function () {
      callbackSubmit.disabled = false;
      setStatus("");
      setError(oauthError, "Network error while submitting callback. Please try again.");
    });
  });

  function restartAttempt(btn) {
    btn.disabled = true;
    setError(oauthError, "");
    setStatus("Starting a fresh sign-in attempt...");
    fetch(basePath + "/restart", {
      method: "POST",
      credentials: "same-origin"
    }).then(function (res) {
      if (res.status === 404) {
        stopPolling();
        showView(viewClosed);
        return null;
      }
      if (res.status === 401) {
        stopPolling();
        showView(viewCode);
        return null;
      }
      return res.json().then(function (body) {
        return { ok: res.ok, body: body };
      });
    }).then(function (result) {
      btn.disabled = false;
      callbackSubmit.disabled = false;
      if (!result) return;
      if (!result.ok) {
        setStatus("");
        setError(oauthError, (result.body && result.body.error) || "Failed to start a fresh attempt.");
        return;
      }
      callbackInput.value = "";
      renderSession(result.body);
    }).catch(function () {
      btn.disabled = false;
      setStatus("");
      setError(oauthError, "Network error while restarting sign-in. Please try again.");
    });
  }

  browserRestart.addEventListener("click", function () { restartAttempt(browserRestart); });
  deviceRestart.addEventListener("click", function () { restartAttempt(deviceRestart); });
  browserCopyLink.addEventListener("click", function () {
    copyText(currentSession && currentSession.auth_url, browserCopyLink, "Copy link");
  });
  deviceCopyLink.addEventListener("click", function () {
    copyText(currentSession && currentSession.auth_url, deviceCopyLink, "Copy link");
  });
  deviceCopyCode.addEventListener("click", function () {
    copyText(currentSession && currentSession.user_code, deviceCopyCode, "Copy code");
  });

  checkExistingSession();
})();
</script>
</body>
</html>
`
