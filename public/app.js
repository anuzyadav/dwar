// Developed by Anuz Yadav, https://www.instagram.com/anuzz_yadu
const $ = (id) => document.getElementById(id);

const toText = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const toBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function ask(path, body = {}) {
  const answer = await fetch(`/api/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await answer.json();
  if (!answer.ok) throw new Error(data.error);
  return data;
}

async function refresh() {
  const { me } = await ask("me");
  document.body.classList.toggle("open", Boolean(me));
  $("out").hidden = Boolean(me);
  $("out").style.display = me ? "none" : "";
  $("in").hidden = !me;
  $("hello").textContent = me ? `Namaste, ${me.name}` : "";
  return me;
}

async function register() {
  const { publicKey } = await ask("register/start", { name: $("name").value });
  publicKey.challenge = toBytes(publicKey.challenge);
  publicKey.user.id = new TextEncoder().encode(publicKey.user.id);
  const { response } = await navigator.credentials.create({ publicKey });
  await ask("register/finish", { clientDataJSON: toText(response.clientDataJSON), attestationObject: toText(response.attestationObject) });
  const me = await refresh();
  return `Done. You have ${me.passkeys} ${me.passkeys === 1 ? "passkey" : "passkeys"} here.`;
}

async function login() {
  const { publicKey } = await ask("login/start");
  publicKey.challenge = toBytes(publicKey.challenge);
  const { rawId, response } = await navigator.credentials.get({ publicKey });
  await ask("login/finish", {
    id: toText(rawId),
    clientDataJSON: toText(response.clientDataJSON),
    authenticatorData: toText(response.authenticatorData),
    signature: toText(response.signature),
    userHandle: response.userHandle ? new TextDecoder().decode(response.userHandle) : undefined,
  });
  await refresh();
  return "Welcome back.";
}

async function run(action) {
  const buttons = document.querySelectorAll("button");
  buttons.forEach((b) => (b.disabled = true));
  $("say").textContent = "";
  try {
    if (!window.PublicKeyCredential) throw new Error("This browser does not support passkeys.");
    $("say").textContent = await action();
  } catch (problem) {
    // The browser gives the same error for "cancelled", "too slow" and "no passkey", to protect privacy.
    $("say").textContent = problem.name === "NotAllowedError" ? "Nothing was chosen. You can try again." : problem.message;
  }
  buttons.forEach((b) => (b.disabled = false));
}

$("out").addEventListener("submit", (event) => {
  event.preventDefault();
  run(register);
});
$("login").addEventListener("click", () => run(login));
$("another").addEventListener("click", () => run(register));
$("logout").addEventListener("click", () => run(async () => {
  await ask("logout");
  await refresh();
  return "The door is closed.";
}));
refresh();
