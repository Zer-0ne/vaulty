// Vaulty Autofill content script.
// Fills the active page's login fields with credentials selected in the popup.
(() => {
  function isVisible(el) {
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
  }

  function setValue(el, value) {
    const proto = el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) {
      setter.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function findPasswordInput() {
    const candidates = Array.from(document.querySelectorAll("input[type=password]"));
    return candidates.find(isVisible) || candidates[0] || null;
  }

  function findUsernameInput(passwordInput) {
    const explicit = document.querySelector(
      "input[autocomplete=username], input[autocomplete=email], input[name*=user i], input[name*=email i], input[id*=user i], input[id*=email i]"
    );
    if (explicit && isVisible(explicit)) {
      return explicit;
    }
    if (passwordInput) {
      const form = passwordInput.form || document;
      const fields = Array.from(form.querySelectorAll("input")).filter(isVisible);
      const idx = fields.indexOf(passwordInput);
      for (let i = idx - 1; i >= 0; i--) {
        const type = (fields[i].type || "text").toLowerCase();
        if (["text", "email", "tel", "search"].includes(type)) {
          return fields[i];
        }
      }
    }
    const text = Array.from(document.querySelectorAll("input[type=text], input[type=email]")).find(isVisible);
    return text || null;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.type !== "vaulty-fill") {
      return;
    }
    const passwordInput = findPasswordInput();
    const usernameInput = findUsernameInput(passwordInput);
    if (usernameInput && message.username) {
      setValue(usernameInput, message.username);
    }
    if (passwordInput && message.password) {
      setValue(passwordInput, message.password);
    }
    sendResponse({
      ok: Boolean(passwordInput || usernameInput),
      filledUsername: Boolean(usernameInput && message.username),
      filledPassword: Boolean(passwordInput && message.password)
    });
  });
})();
