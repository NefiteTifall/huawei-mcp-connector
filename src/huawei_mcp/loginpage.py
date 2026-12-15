"""HTML for the /login helper page.

Huawei can ask for a captcha (drag-the-piece) or an SMS code during login. A headless
server cannot show those to you, so this page streams screenshots of the server's
browser and forwards your mouse and keyboard to it. Protect the whole site with HTTP
auth (Coolify basic auth, a reverse proxy, ...): anyone who can open this page can
drive that browser.
"""

LOGIN_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Huawei Health - login helper</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
  body { margin: 0; padding: 16px; max-width: 1320px; margin-inline: auto; }
  h1 { font-size: 1.1rem; margin: 0 0 4px; }
  p.hint { margin: 0 0 12px; opacity: .75; font-size: .9rem; }
  .bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
  button { padding: 8px 14px; font-size: .95rem; cursor: pointer; }
  input[type=text] { padding: 8px; font-size: 1rem; width: 12em; }
  #status { font-weight: 600; margin-left: auto; }
  #stage { position: relative; line-height: 0; border: 1px solid #8884; border-radius: 6px;
           overflow: hidden; background: #8881; min-height: 120px; }
  #shot { width: 100%; height: auto; display: block; cursor: crosshair; touch-action: none;
          user-select: none; -webkit-user-drag: none; }
  #empty { padding: 40px; text-align: center; line-height: 1.4; opacity: .7; }
</style>
</head>
<body>
<h1>Huawei Health - login helper</h1>
<p class="hint">1. Press <b>Start login</b>. 2. If a captcha shows up, drag the piece with your mouse
(or finger) right on the image. 3. If Huawei sends an SMS, click the code field on the image,
type the code in the box below and press <b>Send</b>, then click OK / TRUST on the image.</p>
<div class="bar">
  <button id="start">Start login</button>
  <input id="txt" type="text" placeholder="text to type" autocomplete="off" inputmode="numeric">
  <button id="send">Send</button>
  <button id="enter">Enter</button>
  <span id="status">idle</span>
</div>
<div id="stage">
  <div id="empty">No login in progress. Press <b>Start login</b>.</div>
  <img id="shot" alt="" hidden>
</div>
<script>
(() => {
  const $ = id => document.getElementById(id);
  const shot = $("shot"), empty = $("empty"), status = $("status");
  let busy = false, dragging = false, lastMove = 0;

  const setStatus = t => { status.textContent = t; };
  const post = (path, body) => fetch(path, {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})
  }).then(r => r.json());

  function coords(e) {
    const r = shot.getBoundingClientRect();
    return {x: (e.clientX - r.left) * shot.naturalWidth / r.width,
            y: (e.clientY - r.top) * shot.naturalHeight / r.height};
  }
  // Events must reach the server in order (a click is "down" then "up"), so they are
  // chained one after the other. Mouse moves are dropped when the queue is backed up.
  let chain = Promise.resolve(), pending = 0;
  function send(ev) {
    if (ev.type === "move" && pending > 1) return chain;
    pending++;
    chain = chain
      .then(() => post("/login/event", ev))
      .then(s => { if (s.logged_in) setStatus("logged in"); })
      .catch(() => setStatus("connection error"))
      .finally(() => { pending--; });
    return chain;
  }

  shot.addEventListener("pointerdown", e => {
    e.preventDefault(); dragging = true; shot.setPointerCapture(e.pointerId);
    send({type: "down", ...coords(e)});
  });
  shot.addEventListener("pointermove", e => {
    if (!dragging) return;
    const now = performance.now();
    if (now - lastMove < 25) return;
    lastMove = now; send({type: "move", ...coords(e)});
  });
  const end = e => { if (!dragging) return; dragging = false; send({type: "up", ...coords(e)}); };
  shot.addEventListener("pointerup", end);
  shot.addEventListener("pointercancel", end);

  $("send").onclick = () => { const t = $("txt").value; if (t) { send({type: "text", text: t}); $("txt").value = ""; } };
  $("enter").onclick = () => send({type: "key", key: "Enter"});
  $("txt").addEventListener("keydown", e => { if (e.key === "Enter") $("send").click(); });

  $("start").onclick = async () => {
    $("start").disabled = true; setStatus("starting (up to ~30 s)...");
    try {
      const r = await post("/login/start");
      setStatus(r.status || r.error || "done");
    } catch (e) { setStatus("error"); }
    $("start").disabled = false;
  };

  function refresh() {
    if (busy) return;
    busy = true;
    const img = new Image();
    img.onload = () => { shot.src = img.src; shot.hidden = false; empty.hidden = true; busy = false; };
    img.onerror = () => { shot.hidden = true; empty.hidden = false; busy = false; };
    img.src = "/login/shot.png?t=" + Date.now();
  }
  setInterval(refresh, 700);
  setInterval(() => fetch("/login/state").then(r => r.json()).then(s => {
    if (s.logged_in) setStatus("logged in (expires in " + Math.round((s.expires_in_seconds || 0) / 60) + " min)");
  }).catch(() => {}), 3000);
  refresh();
})();
</script>
</body>
</html>
"""
