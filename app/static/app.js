// 実行中の画面で進捗を更新し、項目の状態が変わったら読み込み直す
function showOutput(progress) {
  const log = document.getElementById("log");
  if (!log) return;
  log.textContent = progress.log || "(まだ出力はありません)";
  const errors = document.getElementById("errors");
  errors.hidden = !progress.errors.length;
  errors.querySelector("ul").replaceChildren(...progress.errors.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  }));
  const idle = document.getElementById("idle");
  idle.hidden = progress.idle_minutes < 2;
  idle.textContent = `進捗が ${progress.idle_minutes} 分間変わっていません。下の出力を確認してください。`;
}

const live = document.getElementById("live");
if (live) {
  setInterval(async () => {
    try {
      const response = await fetch(`/scans/${live.dataset.scan}/state`, { cache: "no-store" });
      if (!response.ok) return;
      const { state, progress } = await response.json();
      if (state !== live.dataset.state) {
        location.reload();
      } else if (progress) {
        document.getElementById("total").value = progress.total;
        document.getElementById("total-text").textContent = `${progress.total}%`;
        const step = document.getElementById("step-text");
        if (step) step.textContent = `${progress.percent}%`;
        showOutput(progress);
      }
    } catch {
      // アプリの再起動中などは、次の周期で再試行する
    }
  }, 3000);
}

// 指摘の絞り込みと一括開閉
const filters = document.querySelector(".filters");
if (filters) {
  filters.hidden = false;
  const items = [...document.querySelectorAll("#findings .finding")];
  const toggle = document.getElementById("toggle-all");
  filters.addEventListener("click", (event) => {
    const button = event.target.closest("button");
    if (!button) return;
    if (button === toggle) {
      const open = toggle.textContent === "すべて開く";
      items.forEach((item) => { item.open = open; });
      toggle.textContent = open ? "すべて閉じる" : "すべて開く";
      return;
    }
    items.forEach((item) => { item.hidden = Boolean(button.dataset.filter) && item.dataset.severity !== button.dataset.filter; });
    filters.querySelectorAll("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(b === button)));
  });
}

// グラフの内訳表示
const bars = document.querySelectorAll(".bar");
if (bars.length) {
  const tip = document.createElement("div");
  tip.className = "tooltip";
  tip.hidden = true;
  document.body.append(tip);
  const show = (bar) => {
    tip.textContent = bar.dataset.tip;
    tip.hidden = false;
    const box = bar.getBoundingClientRect();
    tip.style.left = `${Math.max(4, Math.min(box.right, innerWidth - tip.offsetWidth - 4))}px`;
    tip.style.top = `${box.top + 8}px`;
  };
  const hide = () => { tip.hidden = true; };
  bars.forEach((bar) => {
    bar.addEventListener("pointerenter", () => show(bar));
    bar.addEventListener("focus", () => show(bar));
    bar.addEventListener("pointerleave", hide);
    bar.addEventListener("blur", hide);
  });
  addEventListener("scroll", hide, { passive: true, capture: true });
}

// 設定やコマンドのコピー
document.querySelectorAll(".snippet").forEach((box) => {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary copy";
  button.textContent = "コピー";
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(box.querySelector("pre").textContent);
      button.textContent = "コピーしました";
    } catch {
      button.textContent = "コピーできません";
    }
    setTimeout(() => { button.textContent = "コピー"; }, 1500);
  });
  box.append(button);
});
