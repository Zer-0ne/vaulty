const HOST = "io.vaulty.native";
const vaultInput = document.getElementById("vault");
const passwordInput = document.getElementById("password");
const unlockButton = document.getElementById("unlockButton");
const statusText = document.getElementById("status");
const stateText = document.getElementById("state");
const itemsSection = document.getElementById("items");
const filterSelect = document.getElementById("filter");
const fillButton = document.getElementById("fillButton");
const refreshButton = document.getElementById("refreshButton");

let activeTab = null;
let activeOrigin = "";

function sendNative(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(HOST, message, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(response || { ok: false, error: "empty response from native host" });
    });
  });
}

function setStatus(text) {
  statusText.textContent = text;
}

async function loadItems() {
  const response = await sendNative({ cmd: "list", origin: activeOrigin });
  if (!response.ok) {
    if (response.locked) {
      setStatus("Vault is locked.");
      itemsSection.hidden = true;
      stateText.textContent = "Locked";
    } else {
      setStatus(response.error || "Could not read items.");
    }
    return;
  }
  filterSelect.innerHTML = "";
  for (const item of response.items) {
    const option = document.createElement("option");
    option.value = item.id;
    option.textContent = item.username ? `${item.name} - ${item.username}` : item.name;
    filterSelect.appendChild(option);
  }
  itemsSection.hidden = response.items.length === 0;
  if (response.items.length === 0) {
    setStatus("No login matches this page.");
  } else {
    setStatus(`${response.items.length} login${response.items.length === 1 ? "" : "s"} found.`);
  }
  stateText.textContent = "Unlocked";
}

async function fillSelected() {
  const id = filterSelect.value;
  if (!id || !activeTab) {
    return;
  }
  const response = await sendNative({ cmd: "get", id });
  if (!response.ok || !response.item) {
    setStatus(response.error || "Could not read that item.");
    return;
  }
  chrome.tabs.sendMessage(activeTab.id, {
    type: "vaulty-fill",
    username: response.item.username,
    password: response.item.password,
  }, (result) => {
    if (chrome.runtime.lastError || !result || !result.ok) {
      setStatus("No login fields found on this page.");
    } else {
      setStatus("Filled.");
      window.close();
    }
  });
}

async function init() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTab = tabs[0] || null;
  try {
    activeOrigin = activeTab && activeTab.url ? new URL(activeTab.url).origin : "";
  } catch (_) {
    activeOrigin = "";
  }
  const status = await sendNative({ cmd: "status" });
  if (!status.ok) {
    setStatus(status.error || "Native host not reachable. Run browser-extension/install-native-host.sh.");
    return;
  }
  if (status.path) {
    vaultInput.value = status.path;
  }
  if (status.unlocked) {
    stateText.textContent = "Unlocked";
    await loadItems();
  } else {
    setStatus("Unlock the vault to fill this page.");
  }
}

unlockButton.addEventListener("click", async () => {
  unlockButton.disabled = true;
  setStatus("Unlocking...");
  const response = await sendNative({
    cmd: "unlock",
    vault: vaultInput.value.trim(),
    password: passwordInput.value,
  });
  passwordInput.value = "";
  unlockButton.disabled = false;
  if (!response.ok) {
    setStatus(response.error || "Unlock failed.");
    return;
  }
  stateText.textContent = "Unlocked";
  await loadItems();
});

fillButton.addEventListener("click", fillSelected);
refreshButton.addEventListener("click", loadItems);
init();
