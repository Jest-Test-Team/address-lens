// Address Lens front end. Every value from the API is written with textContent, never as HTML.
"use strict";

const STATUS = {
  flagged: { label: "有風險紀錄", tone: "danger" },
  no_record: { label: "沒有紀錄", tone: "neutral", hint: "不代表安全" },
  unsupported: { label: "不支援這條鏈", tone: "muted" },
  not_configured: { label: "尚未設定", tone: "muted" },
  quota_exceeded: { label: "額度已用完", tone: "warn" },
  error: { label: "查詢失敗", tone: "warn" },
};

const CHAIN_NAMES = { tron: "TRON", evm: "EVM", btc: "比特幣", sol: "Solana" };

const thread = document.getElementById("thread");
const form = document.getElementById("form");
const input = document.getElementById("address");
const send = document.getElementById("send");
const welcome = document.getElementById("welcome");

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

// onchain-qa's notes are in English; show them in Chinese.
function translateNote(note, network) {
  const parts = [];
  if (note.includes("every EVM chain")) {
    parts.push(`同一個地址在所有 EVM 鏈上都存在，光看地址無法判斷是哪一條。目前以 ${network} 查詢，可以在下方切換。`);
  }
  if (note.includes("no EIP-55")) {
    parts.push("這個地址全大寫或全小寫，沒有檢查碼保護：如果打錯字，系統抓不到。");
  }
  if (note.includes("Solana addresses have no checksum")) {
    parts.push("Solana 地址沒有檢查碼，打錯一個字通常會變成另一個「有效」的地址。轉帳前請再核對一次。");
  }
  return parts.length ? parts : [note];
}

function scrollToEnd() {
  window.scrollTo({ top: document.body.scrollHeight, behavior: "smooth" });
}

async function lookup(address, network) {
  const res = await fetch("/api/lookup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(network ? { address, network } : { address }),
  });
  let body = null;
  try {
    body = await res.json();
  } catch {
    // fall through
  }
  if (!res.ok) throw new Error((body && body.error) || `伺服器回應 ${res.status}`);
  return body;
}

function renderLoading(block) {
  block.replaceChildren();
  const box = el("div", "loading");
  box.append(el("span", "dot"), el("span", "dot"), el("span", "dot"), el("span", "loading-text", "正在判斷鏈種並查詢三個資料來源…"));
  block.append(box);
}

function renderError(block, message) {
  block.replaceChildren(el("div", "notice notice-warn", message));
}

function renderCard(r) {
  const s = STATUS[r.status] || { label: r.status, tone: "muted" };
  const card = el("article", `card tone-${s.tone}`);

  const head = el("header", "card-head");
  head.append(el("h3", "card-name", r.name));
  const badge = el("span", `badge badge-${s.tone}`, s.label);
  head.append(badge);
  card.append(head);
  if (s.hint) card.append(el("p", "card-hint", s.hint));

  card.append(el("p", "card-checks", `查什麼：${r.checks}`));
  card.append(el("p", "card-summary", r.summary));
  if (r.caveat) card.append(el("p", "card-caveat", r.caveat));

  if (r.findings && r.findings.length) {
    const ul = el("ul", "findings");
    for (const f of r.findings) {
      const li = el("li");
      li.append(el("span", "finding-label", f.label));
      if (f.detail) li.append(el("span", "finding-detail", f.detail));
      ul.append(li);
    }
    card.append(ul);
  }

  if (r.trust) {
    const t = el("div", "trust");
    const head = el("div", "trust-head");
    head.append(el("span", "trust-title", "可信度"), el("span", `trust-badge trust-${r.trust.level}`, r.trust.label));
    t.append(head);
    if (r.trust.reasons && r.trust.reasons.length) {
      const ul = el("ul", "trust-reasons");
      for (const reason of r.trust.reasons) ul.append(el("li", null, reason));
      t.append(ul);
    }
    card.append(t);
  }

  const foot = el("footer", "card-foot");
  if (r.link) {
    const a = el("a", "card-link", `到 ${r.name} 查看 ↗`);
    a.href = r.link;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    foot.append(a);
  }
  if (r.checked_at && (r.status === "flagged" || r.status === "no_record")) {
    const when = new Date(r.checked_at).toLocaleString("zh-TW", { dateStyle: "short", timeStyle: "short" });
    foot.append(el("span", "card-meta", r.cached ? `快取結果 · ${when}` : when));
  }
  card.append(foot);
  return card;
}

function renderResponse(block, resp, rerun) {
  block.replaceChildren();
  const det = resp.detection;

  if (resp.message) {
    block.append(el("div", "notice notice-warn", resp.message));
    return;
  }

  const head = el("div", "detected");
  const networkName = (resp.networks || []).find((n) => n.id === resp.network)?.name;
  const chainLabel = CHAIN_NAMES[resp.chain] || resp.chain;
  head.append(el("span", "chain-pill", networkName ? `${chainLabel} · ${networkName}` : chainLabel));
  head.append(el("span", "detected-text", `判斷為 ${chainLabel} 地址`));
  block.append(head);

  const notes = [];
  if (resp.trimmed) notes.push("已移除地址前後的空白。");
  for (const m of det.matches || []) {
    if (m.note) notes.push(...translateNote(m.note, networkName || ""));
  }
  if (notes.length) {
    const ul = el("ul", "notes");
    for (const n of notes) ul.append(el("li", null, n));
    block.append(ul);
  }

  if (resp.networks && resp.networks.length) {
    const bar = el("div", "networks");
    bar.append(el("span", "networks-label", "改用其他 EVM 網路查詢："));
    for (const n of resp.networks) {
      const b = el("button", n.id === resp.network ? "chip chip-active" : "chip", n.name);
      b.type = "button";
      b.disabled = n.id === resp.network;
      b.addEventListener("click", () => rerun(n.id));
      bar.append(b);
    }
    block.append(bar);
  }

  if (resp.consensus) {
    block.append(el("div", `consensus consensus-${resp.consensus.level}`, resp.consensus.message));
  }

  const grid = el("div", "cards");
  for (const r of resp.results) grid.append(renderCard(r));
  block.append(grid);
}

async function run(address, network, block) {
  renderLoading(block);
  send.disabled = true;
  try {
    const resp = await lookup(address, network);
    renderResponse(block, resp, (next) => run(resp.address, next, block));
  } catch (err) {
    renderError(block, err.message || "查詢失敗");
  } finally {
    send.disabled = false;
  }
}

function submit(address) {
  if (!address.trim()) return;
  welcome.hidden = true;
  const turn = el("section", "turn");
  turn.append(el("div", "you", address));
  const block = el("div", "answer");
  turn.append(block);
  thread.append(turn);
  input.value = "";
  run(address, "", block).then(scrollToEnd);
  scrollToEnd();
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  submit(input.value);
});

for (const b of document.querySelectorAll(".examples button")) {
  b.addEventListener("click", () => submit(b.dataset.address));
}

// A link like /?address=… runs that lookup, so a result can be shared.
const shared = new URLSearchParams(location.search).get("address");
if (shared) submit(shared);
else input.focus();
