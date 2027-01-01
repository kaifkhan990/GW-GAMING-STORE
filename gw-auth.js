// GW Gaming Store — Shared Firebase Auth + Cloud Order History Module
// Safe client-side Firebase web config (security is enforced via firestore.rules).
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-app.js";
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithRedirect,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  sendPasswordResetEmail,
  signOut as fbSignOut,
  onAuthStateChanged,
  updateProfile
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-auth.js";
import {
  getFirestore,
  doc,
  setDoc,
  getDocs,
  collection,
  query,
  orderBy,
  limit,
  serverTimestamp
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyCVhTcVpIWTMMdWBdKnPk84nTdA_YUMQHg",
  authDomain: "gw-gaming.firebaseapp.com",
  projectId: "gw-gaming",
  storageBucket: "gw-gaming.firebasestorage.app",
  messagingSenderId: "501000728157",
  appId: "1:501000728157:web:b34bc95e8848f14cc1a7b4",
  measurementId: "G-SYQB4CDYN7"
};

const WALLET_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbzaS7qQow82KhZTNocP0ex-J71t38cxhTfbdMi2xHEDvxTV-YtyuGkGna6AJiI9x4LgyQ/exec";
const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: "select_account" });

let currentUser = null;
const listeners = new Set();

function normalizeGameKey(name) {
  return String(name || "").toLowerCase().replace(/[^a-z0-9]/g, "") || "game";
}

function serializeUser(u) {
  if (!u) return null;
  return {
    uid: u.uid,
    email: u.email || "",
    displayName: u.displayName || (u.email ? u.email.split("@")[0] : "Player"),
    photoURL: u.photoURL || ""
  };
}

function notifyListeners() {
  const safe = serializeUser(currentUser);
  listeners.forEach((cb) => {
    try { cb(safe); } catch (e) {}
  });
}

function friendlyAuthError(err) {
  const code = (err && err.code) || "";
  if (code.includes("popup-closed-by-user")) return "Sign-in popup closed. Please try again.";
  if (code.includes("popup-blocked")) return "Popup blocked by browser. Redirecting to Google...";
  if (code.includes("unauthorized-domain")) return "Domain not authorized in Firebase settings.";
  if (code.includes("invalid-email")) return "Please enter a valid email address.";
  if (code.includes("weak-password")) return "Password must be at least 6 characters.";
  if (code.includes("email-already-in-use")) return "This email is already registered. Try Login instead.";
  if (code.includes("invalid-credential") || code.includes("wrong-password") || code.includes("user-not-found")) {
    return "Invalid email or password.";
  }
  if (code.includes("too-many-requests")) return "Too many attempts. Please wait a minute and try again.";
  return (err && err.message) || "Authentication failed. Please try again.";
}

function injectStyles() {
  if (document.getElementById("gw-auth-styles")) return;
  const style = document.createElement("style");
  style.id = "gw-auth-styles";
  style.textContent = `
    .gw-auth-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:38px;padding:0 12px;border:1px solid #ffc85a66;border-radius:10px;background:#ffc85a18;color:#ffc85a;font-family:Arial,Helvetica,sans-serif;font-size:12px;font-weight:800;cursor:pointer;white-space:nowrap;transition:background .15s,border-color .15s}
    .gw-auth-btn:hover{background:#ffc85a2e;border-color:#ffc85a}
    .gw-auth-btn.signed-in{border-color:#68e0a266;background:#68e0a21a;color:#d6fce8;padding:0 10px;max-width:150px;overflow:hidden;text-overflow:ellipsis}
    .gw-auth-avatar{width:22px;height:22px;border-radius:50%;object-fit:cover;flex:0 0 22px;border:1px solid #ffffff55}
    .gw-auth-backdrop{position:fixed;inset:0;z-index:2000;display:none;align-items:center;justify-content:center;padding:16px;background:#020811c9;backdrop-filter:blur(5px)}
    .gw-auth-backdrop.open{display:flex}
    .gw-auth-modal{width:100%;max-width:390px;padding:22px 20px;border:1px solid #263b55;border-radius:18px;background:linear-gradient(155deg,#14263d,#0b1728);color:#f4f7fb;font-family:Arial,Helvetica,sans-serif;box-shadow:0 24px 70px #000b}
    .gw-auth-head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:14px}
    .gw-auth-head h3{margin:0;font-size:19px;font-weight:900;letter-spacing:-.3px}
    .gw-auth-close{width:34px;height:34px;border:1px solid #263b55;border-radius:9px;background:#ffffff0a;color:#f4f7fb;font-size:20px;cursor:pointer;display:grid;place-items:center}
    .gw-auth-tabs{display:grid;grid-template-columns:1fr 1fr;gap:6px;padding:4px;margin-bottom:14px;border-radius:11px;background:#071322;border:1px solid #263b55}
    .gw-auth-tab{min-height:36px;border:0;border-radius:8px;background:transparent;color:#a8b6c8;font:inherit;font-size:13px;font-weight:800;cursor:pointer}
    .gw-auth-tab.active{background:#19324f;color:#ffc85a}
    .gw-google-btn{display:flex;align-items:center;justify-content:center;gap:9px;width:100%;min-height:46px;padding:10px 14px;border:1px solid #dce6f2;border-radius:11px;background:#fff;color:#111827;font:inherit;font-size:14px;font-weight:800;cursor:pointer;transition:filter .15s}
    .gw-google-btn:hover{filter:brightness(.96)}
    .gw-google-btn:disabled,.gw-auth-submit:disabled{opacity:.6;cursor:not-allowed}
    .gw-auth-divider{display:flex;align-items:center;gap:10px;margin:14px 0;color:#a8b6c8;font-size:11px;text-transform:uppercase;letter-spacing:1px}
    .gw-auth-divider:before,.gw-auth-divider:after{content:"";flex:1;height:1px;background:#263b55}
    .gw-auth-field{margin-bottom:11px}
    .gw-auth-field label{display:block;font-size:12px;font-weight:800;color:#a8b6c8;margin-bottom:5px}
    .gw-auth-field input{width:100%;min-height:44px;padding:10px 12px;border:1.5px solid #263b55;border-radius:10px;background:#071322;color:#f4f7fb;font:inherit;font-size:14px;outline:none;box-sizing:border-box}
    .gw-auth-field input:focus{border-color:#66d8ff;box-shadow:0 0 0 3px #66d8ff22}
    .gw-auth-submit{width:100%;min-height:45px;border:0;border-radius:11px;background:linear-gradient(135deg,#ffc85a,#ff9d53);color:#17202c;font:inherit;font-size:14px;font-weight:900;cursor:pointer;margin-top:4px}
    .gw-auth-reset{display:block;margin:10px auto 0;border:0;background:transparent;color:#66d8ff;font:inherit;font-size:12px;font-weight:700;cursor:pointer}
    .gw-auth-msg{display:none;margin-top:11px;padding:9px 11px;border-radius:9px;font-size:12px;font-weight:700;line-height:1.45}
    .gw-auth-msg.err{display:block;border:1px solid #ff9f9455;background:#ff9f9418;color:#ffd3ce}
    .gw-auth-msg.ok{display:block;border:1px solid #68e0a266;background:#68e0a21a;color:#d6fce8}
    .gw-auth-note{margin:12px 0 0;color:#a8b6c8;font-size:11px;line-height:1.45;text-align:center}
    .gw-account-card{max-width:760px;margin:0 auto 14px;padding:14px;border:1px solid #68e0a244;border-radius:13px;background:#68e0a20d;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;font-size:13px;color:#d6fce8}
    .gw-account-card.guest{border-color:#ffc85a44;background:#ffc85a0d;color:#f4f7fb}
    .gw-account-info{display:flex;align-items:center;gap:10px;min-width:0}
    .gw-account-info strong{display:block;color:#ffc85a;font-size:14px;overflow-wrap:anywhere}
    .gw-account-info small{display:block;color:#a8b6c8;font-size:12px;overflow-wrap:anywhere}
    .gw-account-actions{display:flex;gap:8px;flex-wrap:wrap}
    .gw-saved-ids{max-width:760px;margin:0 auto 14px;padding:14px;border:1px solid #263b55;border-radius:13px;background:#ffffff06}
    .gw-saved-ids h4{margin:0 0 8px;font-size:13px;color:#ffc85a}
    .gw-saved-chips{display:flex;flex-wrap:wrap;gap:7px}
    .gw-saved-chip{padding:6px 10px;border:1px solid #263b55;border-radius:9px;background:#071322;color:#dce6f2;font-size:12px}
    .gw-status-pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;font-weight:800;margin-left:6px;background:#ffc85a22;color:#ffc85a;border:1px solid #ffc85a55}
    .gw-status-pill.paid,.gw-status-pill.delivered{background:#68e0a222;color:#68e0a2;border-color:#68e0a255}
  `;
  document.head.appendChild(style);
}

let modalEl = null;
let authMode = "login";

function ensureModal() {
  injectStyles();
  if (modalEl) return modalEl;

  const wrap = document.createElement("div");
  wrap.className = "gw-auth-backdrop";
  wrap.id = "gw-auth-backdrop";
  wrap.setAttribute("role", "dialog");
  wrap.setAttribute("aria-modal", "true");
  wrap.setAttribute("aria-label", "Account sign in");
  wrap.innerHTML = `
    <div class="gw-auth-modal">
      <div class="gw-auth-head">
        <h3 id="gwAuthTitle">Sign in to GW Gaming</h3>
        <button type="button" class="gw-auth-close" id="gwAuthClose" aria-label="Close">×</button>
      </div>
      <div class="gw-auth-tabs">
        <button type="button" class="gw-auth-tab active" data-mode="login">Login</button>
        <button type="button" class="gw-auth-tab" data-mode="signup">Sign Up</button>
      </div>
      <button type="button" class="gw-google-btn" id="gwGoogleBtn">
        <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.3 0-9.7-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.1-4.1 5.6l6.2 5.2C37 39.1 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>
        Continue with Google
      </button>
      <div class="gw-auth-divider">or with email</div>
      <form id="gwAuthForm" novalidate>
        <div class="gw-auth-field" id="gwNameField" style="display:none;">
          <label for="gwAuthName">Display Name</label>
          <input type="text" id="gwAuthName" placeholder="Your gamer name" autocomplete="name" />
        </div>
        <div class="gw-auth-field">
          <label for="gwAuthEmail">Email</label>
          <input type="email" id="gwAuthEmail" placeholder="you@example.com" autocomplete="email" required />
        </div>
        <div class="gw-auth-field">
          <label for="gwAuthPassword">Password</label>
          <input type="password" id="gwAuthPassword" placeholder="Min 6 characters" autocomplete="current-password" required />
        </div>
        <button type="submit" class="gw-auth-submit" id="gwAuthSubmit">Login</button>
      </form>
      <button type="button" class="gw-auth-reset" id="gwAuthReset">Forgot password?</button>
      <div class="gw-auth-msg" id="gwAuthMsg" role="status"></div>
      <p class="gw-auth-note">Optional account — syncs your orders &amp; saved Player IDs across devices.</p>
    </div>
  `;
  document.body.appendChild(wrap);
  modalEl = wrap;

  const titleEl = wrap.querySelector("#gwAuthTitle");
  const nameField = wrap.querySelector("#gwNameField");
  const nameInput = wrap.querySelector("#gwAuthName");
  const emailInput = wrap.querySelector("#gwAuthEmail");
  const passInput = wrap.querySelector("#gwAuthPassword");
  const submitBtn = wrap.querySelector("#gwAuthSubmit");
  const resetBtn = wrap.querySelector("#gwAuthReset");
  const googleBtn = wrap.querySelector("#gwGoogleBtn");
  const msgEl = wrap.querySelector("#gwAuthMsg");

  function setMsg(type, text) {
    msgEl.className = "gw-auth-msg" + (type ? " " + type : "");
    msgEl.textContent = text || "";
  }

  function setMode(mode) {
    authMode = mode;
    wrap.querySelectorAll(".gw-auth-tab").forEach((t) => {
      t.classList.toggle("active", t.getAttribute("data-mode") === mode);
    });
    titleEl.textContent = mode === "signup" ? "Create Account" : "Sign in to GW Gaming";
    nameField.style.display = mode === "signup" ? "" : "none";
    submitBtn.textContent = mode === "signup" ? "Create Account" : "Login";
    passInput.setAttribute("autocomplete", mode === "signup" ? "new-password" : "current-password");
    resetBtn.style.display = mode === "login" ? "block" : "none";
    setMsg("", "");
  }

  wrap.querySelector("#gwAuthClose").addEventListener("click", closeModal);
  wrap.addEventListener("click", (e) => {
    if (e.target === wrap) closeModal();
  });
  wrap.querySelectorAll(".gw-auth-tab").forEach((t) => {
    t.addEventListener("click", () => setMode(t.getAttribute("data-mode")));
  });

  googleBtn.addEventListener("click", async () => {
    setMsg("", "");
    googleBtn.disabled = true;
    try {
      await signInWithPopup(auth, googleProvider);
      closeModal();
    } catch (err) {
      if (err && err.code && err.code.includes("popup-blocked")) {
        setMsg("ok", "Redirecting to Google Sign-In...");
        await signInWithRedirect(auth, googleProvider);
      } else {
        setMsg("err", friendlyAuthError(err));
      }
    } finally {
      googleBtn.disabled = false;
    }
  });

  wrap.querySelector("#gwAuthForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = emailInput.value.trim();
    const password = passInput.value;
    if (!email || !password) {
      setMsg("err", "Please enter both email and password.");
      return;
    }
    setMsg("", "");
    submitBtn.disabled = true;
    submitBtn.textContent = authMode === "signup" ? "Creating..." : "Logging in...";
    try {
      if (authMode === "signup") {
        const cred = await createUserWithEmailAndPassword(auth, email, password);
        const displayName = nameInput.value.trim();
        if (displayName && cred.user) {
          await updateProfile(cred.user, { displayName });
          currentUser = cred.user;
          notifyListeners();
        }
      } else {
        await signInWithEmailAndPassword(auth, email, password);
      }
      passInput.value = "";
      closeModal();
    } catch (err) {
      setMsg("err", friendlyAuthError(err));
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = authMode === "signup" ? "Create Account" : "Login";
    }
  });

  resetBtn.addEventListener("click", async () => {
    const email = emailInput.value.trim();
    if (!email) {
      setMsg("err", "Enter your email above first, then tap Forgot password.");
      emailInput.focus();
      return;
    }
    try {
      await sendPasswordResetEmail(auth, email);
      setMsg("ok", "Password reset link sent to " + email + ". Check your inbox/spam.");
    } catch (err) {
      setMsg("err", friendlyAuthError(err));
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && wrap.classList.contains("open")) closeModal();
  });

  return wrap;
}

function openAuthModal(defaultMode) {
  const el = ensureModal();
  const mode = defaultMode === "signup" ? "signup" : "login";
  const tab = el.querySelector(`.gw-auth-tab[data-mode="${mode}"]`);
  if (tab) tab.click();
  el.classList.add("open");
}

function closeModal() {
  if (modalEl) modalEl.classList.remove("open");
}

async function signOut() {
  await fbSignOut(auth);
}

async function saveOrder(order) {
  if (!currentUser || !order || !order.orderId) return false;
  try {
    const ref = doc(db, "users", currentUser.uid, "orders", String(order.orderId));
    await setDoc(ref, {
      orderId: String(order.orderId),
      game: String(order.game || ""),
      pack: String(order.pack || ""),
      gameId: String(order.gameId || ""),
      playerName: String(order.playerName || ""),
      amount: String(order.amount || ""),
      utr: String(order.utr || ""),
      contact: String(order.contact || ""),
      status: "Pending",
      createdAtMs: Date.now(),
      createdAt: serverTimestamp()
    });
    if (order.game && order.gameId) {
      await savePlayerId(order.game, order.gameId, order.playerName || "");
    }
    return true;
  } catch (err) {
    console.warn("Firestore order save failed:", err);
    return false;
  }
}

async function getOrders(maxCount = 50) {
  if (!currentUser) return [];
  const q = query(
    collection(db, "users", currentUser.uid, "orders"),
    orderBy("createdAtMs", "desc"),
    limit(maxCount)
  );
  const snap = await getDocs(q);
  return snap.docs.map((d) => d.data());
}

async function savePlayerId(game, playerId, playerName) {
  if (!currentUser || !game || !playerId) return false;
  try {
    const key = normalizeGameKey(game);
    const ref = doc(db, "users", currentUser.uid, "savedIds", key);
    await setDoc(ref, {
      game: String(game),
      playerId: String(playerId),
      playerName: String(playerName || ""),
      updatedAtMs: Date.now()
    }, { merge: true });
    return true;
  } catch (err) {
    return false;
  }
}

async function getSavedPlayerIds() {
  if (!currentUser) return {};
  try {
    const snap = await getDocs(collection(db, "users", currentUser.uid, "savedIds"));
    const map = {};
    snap.docs.forEach((d) => {
      map[d.id] = d.data();
    });
    return map;
  } catch (err) {
    return {};
  }
}

injectStyles();

onAuthStateChanged(auth, async (user) => {
  currentUser = user || null;
  if (currentUser) {
    try {
      await setDoc(doc(db, "users", currentUser.uid), {
        email: currentUser.email || "",
        displayName: currentUser.displayName || "",
        lastLoginAtMs: Date.now()
      }, { merge: true });
    } catch (e) {}
  }
  notifyListeners();
});

async function getIdToken(forceRefresh = false) {
  if (!currentUser) return "";
  try {
    return await currentUser.getIdToken(Boolean(forceRefresh));
  } catch (err) {
    return "";
  }
}

async function callWalletApi(action, extraPayload = {}) {
  const idToken = await getIdToken(false);
  if (!idToken) {
    return { ok: false, error: "Please login first to use GW Wallet." };
  }
  const body = Object.assign({}, extraPayload, { action, idToken });
  const res = await fetch(WALLET_SCRIPT_URL, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=utf-8" },
    body: JSON.stringify(body)
  });
  const raw = await res.text();
  try {
    return JSON.parse(raw);
  } catch (e) {
    return { ok: false, error: "Unexpected server response. Please try again." };
  }
}

async function getWalletInfo() {
  return callWalletApi("walletInfo");
}

async function submitWalletTopup(amount, utr, website = "") {
  return callWalletApi("walletTopup", { amount, utr, website });
}

async function placeWalletOrder(orderData) {
  return callWalletApi("walletOrder", orderData);
}

async function getServerOrders() {
  return callWalletApi("myOrders");
}

async function createEkqrWalletTopup(amount, website = "") {
  return callWalletApi("ekqrCreateWalletTopup", { amount, website });
}

async function verifyEkqrTxn(clientTxnId) {
  const res = await fetch(WALLET_SCRIPT_URL, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=utf-8" },
    body: JSON.stringify({ action: "ekqrVerify", clientTxnId })
  });
  const raw = await res.text();
  try {
    return JSON.parse(raw);
  } catch (e) {
    return { ok: false, error: "Unexpected server response." };
  }
}

window.GWAuth = {
  openAuthModal,
  closeModal,
  signOut,
  getUser: () => serializeUser(currentUser),
  getIdToken,
  getWalletInfo,
  getServerOrders,
  submitWalletTopup,
  placeWalletOrder,
  createEkqrWalletTopup,
  verifyEkqrTxn,
  saveOrder,
  getOrders,
  savePlayerId,
  getSavedPlayerIds,
  normalizeGameKey,
  onAuthChange: (cb) => {
    listeners.add(cb);
    cb(serializeUser(currentUser));
    return () => listeners.delete(cb);
  }
};

window.dispatchEvent(new Event("gw-auth-ready"));
