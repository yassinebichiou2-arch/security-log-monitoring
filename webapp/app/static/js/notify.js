// Alertes visuelles globales (analyste, admin) : WebSocket, notification desktop HTML5,
// badge dans l'onglet, son désactivable et clignotement de la barre de navigation.
(function () {
  if (!["analyste", "admin"].includes(CURRENT_USER.role)) return;
  const pref = (k, d) => { try { return localStorage.getItem(k) ?? d; } catch (_) { return d; } };
  const setPref = (k, v) => { try { localStorage.setItem(k, v); } catch (_) { /* stockage indisponible */ } };
  const baseTitle = document.title;
  let unread = parseInt(pref("soc-unread", "0"), 10) || 0;
  let soundOn = pref("soc-sound", "1") === "1";
  const bell = document.getElementById("alert-bell"), badge = document.getElementById("alert-badge");
  const soundBtn = document.getElementById("sound-btn"), desktopBtn = document.getElementById("desktop-btn");
  const header = document.querySelector("header.navbar");
  const favicon = document.getElementById("favicon");

  function drawFavicon(n) {
    const c = document.createElement("canvas"); c.width = c.height = 64;
    const x = c.getContext("2d");
    x.fillStyle = "#2563eb"; x.beginPath(); x.moveTo(32, 4); x.lineTo(58, 14); x.lineTo(54, 40);
    x.quadraticCurveTo(46, 54, 32, 60); x.quadraticCurveTo(18, 54, 10, 40); x.lineTo(6, 14); x.closePath(); x.fill();
    if (n > 0) {
      x.fillStyle = "#dc2626"; x.beginPath(); x.arc(46, 18, 17, 0, 2 * Math.PI); x.fill();
      x.fillStyle = "#fff"; x.font = "bold 22px Arial"; x.textAlign = "center"; x.textBaseline = "middle";
      x.fillText(n > 9 ? "9+" : String(n), 46, 19);
    }
    favicon.href = c.toDataURL("image/png");
  }
  function render() {
    badge.textContent = unread; badge.classList.toggle("d-none", unread === 0);
    document.title = unread ? `(${unread}) ${baseTitle}` : baseTitle;
    drawFavicon(unread);
    soundBtn.innerHTML = soundOn ? '<i class="bi bi-volume-up"></i>' : '<i class="bi bi-volume-mute"></i>';
    soundBtn.title = soundOn ? "Son des alertes : activé" : "Son des alertes : désactivé";
    const perm = "Notification" in window ? Notification.permission : "denied";
    desktopBtn.classList.toggle("d-none", perm !== "default");
  }
  function beep(severity) {
    if (!soundOn) return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      [0, 0.25].forEach((t, i) => {
        const o = ctx.createOscillator(), g = ctx.createGain();
        o.frequency.value = severity === "CRITICAL" ? 980 - i * 200 : 660;
        g.gain.setValueAtTime(0.15, ctx.currentTime + t); g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + t + 0.2);
        o.connect(g).connect(ctx.destination); o.start(ctx.currentTime + t); o.stop(ctx.currentTime + t + 0.22);
      });
    } catch (_) { /* audio bloqué par le navigateur */ }
  }
  function flash() { header.classList.remove("nav-flash"); void header.offsetWidth; header.classList.add("nav-flash"); }

  function onAlert(a) {
    const onAlertsPage = location.pathname === "/alerts";
    if (!onAlertsPage) { unread++; setPref("soc-unread", unread); }
    render(); flash(); beep(a.severity);
    toast(`[${a.severity}] ${a.message}`, a.severity === "CRITICAL" ? "danger" : "warning");
    if ("Notification" in window && Notification.permission === "granted") {
      const n = new Notification(`Alerte ${a.severity}`, { body: a.message, tag: String(a._id || a.message) });
      n.onclick = () => { window.focus(); location.href = "/alerts"; };
    }
    window.dispatchEvent(new CustomEvent("soc-alert", { detail: a }));
  }
  function connect() {
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/live?alerts_only=1");
    ws.onmessage = ev => { const m = JSON.parse(ev.data); if (m.type === "alert") onAlert(m.data); };
    ws.onclose = () => setTimeout(connect, 5000);
  }
  soundBtn.onclick = () => { soundOn = !soundOn; setPref("soc-sound", soundOn ? "1" : "0"); render(); if (soundOn) beep("HIGH"); };
  desktopBtn.onclick = () => Notification.requestPermission().then(render);
  bell.onclick = () => { unread = 0; setPref("soc-unread", 0); render(); };
  if (location.pathname === "/alerts") { unread = 0; setPref("soc-unread", 0); }
  document.getElementById("alert-tools").classList.remove("d-none");
  render(); connect();
})();
