(function () {
  "use strict";

  const FRAME_DESKTOP = 0x02;
  const FRAME_TERMINAL = 0x03;
  const FRAME_FILE = 0x04;
  const FILE_FLAG_DATA = 0;
  const FILE_FLAG_EOF = 1;
  const FILE_FLAG_CANCEL = 2;
  const FILE_CHUNK_SIZE = 128 * 1024;
  const MAX_UPLOAD_BYTES = 512 * 1024 * 1024;
  const WS_BACKPRESSURE_HIGH_WATER = 4 * 1024 * 1024;
  const DESKTOP_CODEC_JPEG_TILES = 1;
  const DESKTOP_CODEC_H264 = 2;

  const params = new URLSearchParams(window.location.search);
  const machineId = (params.get("machine") || "").trim();
  const embedMode = params.get("embed") === "1";
  const autoStartDesktop = params.get("autostart") === "1";
  const viewOnlyMode = params.get("viewonly") === "1";
  const paramFps = Number(params.get("fps") || 0);
  const paramQuality = Number(params.get("quality") || 0);
  const paramScale = Number(params.get("scale") || 0);

  if (embedMode) {
    document.body.classList.add("rc-embed");
    const backLink = document.getElementById("rc-back-link");
    if (backLink) backLink.classList.add("rc-hidden");
  }
  if (viewOnlyMode) {
    document.body.classList.add("rc-viewonly");
  }

  const $ = (id) => document.getElementById(id);
  const textEnc = new TextEncoder();
  const textDec = new TextDecoder();

  const state = {
    ws: null,
    connected: false,
    activeMode: "desktop",
    osFamily: "",
    desktopSessionId: 1,
    desktopRunning: false,
    fitMode: true,
    monitors: [],
    frameCount: 0,
    lastFpsAt: performance.now(),
    currentFps: 0,
    currentDims: "",
    codecLabel: "JPEG",
    h264Decoder: null,
    h264Configured: false,
    h264NeedsKey: true,
    h264Ts: 0,
    reqSeq: 1,
    term: null,
    fitAddon: null,
    termSessionId: 1,
    termOpen: false,
    fmCurrentPath: "",
    fmDrivesLoaded: false,
    downloads: {},
    uploadSeq: 1,
    lastMoveAt: 0,
    bannerTimer: null,
  };

  function showBanner(msg, isError) {
    const b = $("rc-banner");
    if (!b) return;
    b.textContent = msg;
    b.className = "rc-banner visible" + (isError ? " error" : "");
    if (state.bannerTimer) clearTimeout(state.bannerTimer);
    if (!isError) {
      state.bannerTimer = setTimeout(() => {
        b.className = "rc-banner";
      }, 5000);
    }
  }

  function clearBanner() {
    const b = $("rc-banner");
    if (b) b.className = "rc-banner";
  }

  function setStatus(label, ok) {
    const pill = $("hdr-status");
    if (!pill) return;
    pill.textContent = label;
    pill.className = "status-pill " + (ok ? "online" : "offline");
  }

  function nextReqId() {
    const id = state.reqSeq++;
    if (state.reqSeq > 0x7fffffff) state.reqSeq = 1;
    return id;
  }

  function sendControl(obj) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
      showBanner("Not connected to agent.", true);
      return false;
    }
    state.ws.send(JSON.stringify(obj));
    return true;
  }

  function sendBinary(frameType, payloadBytes) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false;
    const out = new Uint8Array(1 + payloadBytes.length);
    out[0] = frameType;
    out.set(payloadBytes, 1);
    state.ws.send(out.buffer);
    return true;
  }

  function sendTerminalBytes(sessionId, bytes) {
    const payload = new Uint8Array(4 + bytes.length);
    const dv = new DataView(payload.buffer);
    dv.setUint32(0, sessionId, false);
    payload.set(bytes, 4);
    sendBinary(FRAME_TERMINAL, payload);
  }

  function sendFileChunk(transferId, seq, flags, bytes) {
    const payload = new Uint8Array(9 + bytes.length);
    const dv = new DataView(payload.buffer);
    dv.setUint32(0, transferId, false);
    dv.setUint32(4, seq, false);
    payload[8] = flags;
    if (bytes.length > 0) payload.set(bytes, 9);
    sendBinary(FRAME_FILE, payload);
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
    if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }

  function formatEpoch(sec) {
    if (!sec) return "—";
    try {
      return new Date(sec * 1000).toLocaleString();
    } catch (_e) {
      return String(sec);
    }
  }

  function switchMode(mode) {
    state.activeMode = mode;
    ["desktop", "terminal", "files"].forEach((m) => {
      const tab = $("tab-" + m);
      const pane = $("pane-" + m);
      if (tab) tab.classList.toggle("active", m === mode);
      if (pane) pane.classList.toggle("active", m === mode);
    });
    if (mode === "terminal") {
      ensureTerminal();
      setTimeout(() => {
        if (state.fitAddon) state.fitAddon.fit();
        if (state.term) state.term.focus();
      }, 30);
    } else if (mode === "files" && state.connected && !state.fmDrivesLoaded) {
      state.fmDrivesLoaded = true;
      sendControl({ type: "fs_list_drives", req_id: nextReqId() });
    }
  }

  function connectWs() {
    if (!machineId) {
      setStatus("Missing machine", false);
      showBanner("Missing ?machine=<id> query parameter.", true);
      return;
    }
    $("hdr-machine").textContent = machineId;
    document.title = machineId + " — TetherGuard Remote Control";
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = proto + "//" + window.location.host + "/api/v1/machines/" + encodeURIComponent(machineId) + "/remote-ws";
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    state.ws = ws;

    ws.addEventListener("open", () => {
      state.connected = true;
      setStatus("Connected", true);
      clearBanner();
      if (paramQuality >= 35 && paramQuality <= 90) {
        $("rd-quality").value = String(paramQuality);
        $("rd-quality-val").textContent = String(paramQuality);
      }
      if (paramFps > 0) {
        const fpsSel = $("rd-fps");
        if (!Array.from(fpsSel.options).some((o) => Number(o.value) === paramFps)) {
          const opt = document.createElement("option");
          opt.value = String(paramFps);
          opt.textContent = String(paramFps);
          fpsSel.appendChild(opt);
        }
        fpsSel.value = String(paramFps);
      }
      if (paramScale > 0) {
        const scaleSel = $("rd-scale");
        if (Array.from(scaleSel.options).some((o) => Number(o.value) === paramScale)) {
          scaleSel.value = String(paramScale);
        }
      }
      if (viewOnlyMode) {
        $("rd-input-enabled").checked = false;
      }
      sendControl({ type: "desktop_list_monitors", session_id: state.desktopSessionId });
      if (autoStartDesktop && !state.desktopRunning) {
        startDesktop();
      }
      if (state.activeMode === "files" && !state.fmDrivesLoaded) {
        state.fmDrivesLoaded = true;
        sendControl({ type: "fs_list_drives", req_id: nextReqId() });
      }
    });

    ws.addEventListener("message", (ev) => {
      if (typeof ev.data === "string") {
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch (_e) {
          return;
        }
        handleControlMessage(msg);
      } else if (ev.data instanceof ArrayBuffer) {
        handleBinaryFrame(new Uint8Array(ev.data));
      }
    });

    ws.addEventListener("close", () => {
      state.connected = false;
      state.desktopRunning = false;
      state.termOpen = false;
      setStatus("Disconnected", false);
      updateDesktopButtons();
      updateTermButtons();
    });

    ws.addEventListener("error", () => {
      showBanner("WebSocket error communicating with server (verify Admin login & machine online status).", true);
    });
  }

  function handleControlMessage(msg) {
    switch (msg.type) {
      case "session_ready":
        if (msg.os_family) {
          state.osFamily = String(msg.os_family);
          const osEl = $("hdr-os");
          osEl.textContent = state.osFamily + (msg.arch ? " / " + msg.arch : "");
          osEl.style.display = "inline-flex";
          const shellSel = $("term-shell");
          if (shellSel) {
            if (state.osFamily === "windows") shellSel.value = "powershell";
            else shellSel.value = "bash";
          }
        }
        break;
      case "agent_disconnected":
        setStatus("Agent Offline", false);
        state.desktopRunning = false;
        state.termOpen = false;
        updateDesktopButtons();
        updateTermButtons();
        showBanner(msg.message || "Agent disconnected.", true);
        break;
      case "error":
        showBanner(msg.message || "Remote command error.", true);
        break;
      case "desktop_monitors":
        populateMonitors(msg.monitors || [], msg.active_monitor || 0);
        break;
      case "desktop_error":
        showBanner("Desktop: " + (msg.error || "Unknown error"), true);
        $("rd-hud").textContent = "Error";
        break;
      case "clipboard_data":
        if (msg.error) {
          showBanner("Clipboard: " + msg.error, true);
        } else if (typeof msg.text === "string") {
          $("rd-clip-text").value = msg.text;
          showBanner("Clipboard synced.", false);
        }
        break;
      case "term_opened":
        state.termOpen = true;
        updateTermButtons();
        $("term-hud").textContent = "Connected (" + (msg.shell || "shell") + ")";
        if (state.fitAddon) state.fitAddon.fit();
        if (state.term) state.term.focus();
        break;
      case "term_closed":
        state.termOpen = false;
        updateTermButtons();
        $("term-hud").textContent = "Closed: " + (msg.reason || "");
        break;
      case "term_error":
        showBanner("Terminal: " + (msg.error || "Unknown error"), true);
        break;
      case "fs_drives_result":
        renderDrivesAndShortcuts(msg.drives || [], msg.shortcuts || []);
        if (!state.fmCurrentPath && msg.drives && msg.drives.length > 0) {
          navigateDir(msg.drives[0]);
        }
        break;
      case "fs_dir_result":
        if (msg.error) {
          $("fm-status-text").textContent = "Error: " + msg.error;
          showBanner("Files: " + msg.error, true);
        } else {
          state.fmCurrentPath = msg.path || state.fmCurrentPath;
          $("fm-path-input").value = state.fmCurrentPath;
          renderDirEntries(msg.entries || []);
          $("fm-status-text").textContent = (msg.entries || []).length + " items";
        }
        break;
      case "fs_op_result":
        if (msg.ok) {
          if (state.fmCurrentPath) navigateDir(state.fmCurrentPath);
        } else {
          showBanner("File operation failed: " + (msg.error || "Unknown error"), true);
        }
        break;
      case "fs_download_meta":
        state.downloads[msg.transfer_id] = {
          filename: msg.filename || "download.bin",
          totalSize: msg.total_size || 0,
          received: 0,
          chunks: [],
        };
        $("fm-transfer-text").textContent = "Downloading " + msg.filename + "...";
        break;
      case "fs_transfer_complete": {
        const dl = state.downloads[msg.transfer_id];
        if (dl) {
          delete state.downloads[msg.transfer_id];
          const blob = new Blob(dl.chunks);
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = dl.filename;
          document.body.appendChild(a);
          a.click();
          setTimeout(() => {
            URL.revokeObjectURL(a.href);
            a.remove();
          }, 1500);
          $("fm-transfer-text").textContent = "Downloaded " + dl.filename + " (" + formatBytes(msg.bytes || dl.received) + ")";
        } else {
          $("fm-transfer-text").textContent = "Upload complete (" + formatBytes(msg.bytes || 0) + ")";
          if (state.fmCurrentPath) navigateDir(state.fmCurrentPath);
        }
        break;
      }
      case "fs_transfer_error":
        delete state.downloads[msg.transfer_id];
        $("fm-transfer-text").textContent = "Transfer error: " + (msg.error || "");
        showBanner("Transfer failed: " + (msg.error || ""), true);
        break;
    }
  }

  function handleBinaryFrame(bytes) {
    if (bytes.length < 1) return;
    const ftype = bytes[0];
    const body = bytes.subarray(1);
    if (ftype === FRAME_DESKTOP) {
      handleDesktopFrame(body);
    } else if (ftype === FRAME_TERMINAL) {
      if (body.length < 4) return;
      const chunk = body.subarray(4);
      ensureTerminal();
      if (state.term) state.term.write(chunk);
    } else if (ftype === FRAME_FILE) {
      if (body.length < 9) return;
      const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
      const tid = dv.getUint32(0, false);
      const flags = body[8];
      const data = body.subarray(9);
      const dl = state.downloads[tid];
      if (!dl) return;
      if (flags === FILE_FLAG_CANCEL) {
        delete state.downloads[tid];
        $("fm-transfer-text").textContent = "Download cancelled";
        return;
      }
      if (data.length > 0) {
        dl.chunks.push(data.slice());
        dl.received += data.length;
        const pct = dl.totalSize > 0 ? Math.min(100, Math.round((dl.received * 100) / dl.totalSize)) : 0;
        $("fm-transfer-text").textContent = "Downloading " + dl.filename + " " + pct + "%";
      }
    }
  }

  function updateHud() {
    const now = performance.now();
    state.frameCount++;
    if (now - state.lastFpsAt >= 1000) {
      state.currentFps = Math.round((state.frameCount * 1000) / (now - state.lastFpsAt));
      state.frameCount = 0;
      state.lastFpsAt = now;
    }
    $("rd-hud").textContent = state.desktopRunning
      ? state.codecLabel + " · " + state.currentDims + " · " + state.currentFps + " fps"
      : "Idle";
  }

  function handleDesktopFrame(body) {
    if (body.length < 10) return;
    const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
    const codec = body[4];
    const flags = body[5];
    const w = dv.getUint16(6, false);
    const h = dv.getUint16(8, false);
    const canvas = $("desktop-canvas");
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    state.currentDims = w + "x" + h;

    if (codec === DESKTOP_CODEC_JPEG_TILES) {
      state.codecLabel = "JPEG";
      renderJpegTiles(canvas, body, dv);
      updateHud();
    } else if (codec === DESKTOP_CODEC_H264) {
      state.codecLabel = "H.264";
      renderH264Frame(canvas, (flags & 1) !== 0, body.subarray(10));
      updateHud();
    }
  }

  function renderJpegTiles(canvas, body, dv) {
    if (body.length < 12) return;
    const tileCount = dv.getUint16(10, false);
    const ctx = canvas.getContext("2d");
    let off = 12;
    for (let i = 0; i < tileCount; i++) {
      if (off + 12 > body.length) break;
      const tx = dv.getUint16(off, false);
      const ty = dv.getUint16(off + 2, false);
      const tw = dv.getUint16(off + 4, false);
      const th = dv.getUint16(off + 6, false);
      const len = dv.getUint32(off + 8, false);
      off += 12;
      if (off + len > body.length) break;
      const slice = body.subarray(off, off + len);
      off += len;
      const blob = new Blob([slice], { type: "image/jpeg" });
      createImageBitmap(blob)
        .then((bmp) => {
          ctx.drawImage(bmp, tx, ty, tw, th);
          bmp.close();
        })
        .catch(() => {});
    }
  }

  function ensureH264Decoder(canvas) {
    if (typeof window.VideoDecoder !== "function") {
      return null;
    }
    if (!state.h264Decoder) {
      const ctx = canvas.getContext("2d");
      state.h264Decoder = new window.VideoDecoder({
        output: (frame) => {
          ctx.drawImage(frame, 0, 0, canvas.width, canvas.height);
          frame.close();
        },
        error: () => {
          state.h264Configured = false;
          state.h264NeedsKey = true;
          sendControl({ type: "desktop_request_keyframe", session_id: state.desktopSessionId });
        },
      });
    }
    return state.h264Decoder;
  }

  function fallbackToJpeg(reason) {
    $("rd-codec").value = "jpeg_tiles";
    showBanner(reason + " — falling back to Dirty-Tile JPEG.", false);
    updateDesktopSettings();
  }

  function renderH264Frame(canvas, isKey, nalBytes) {
    const dec = ensureH264Decoder(canvas);
    if (!dec) {
      fallbackToJpeg("Browser does not support WebCodecs VideoDecoder");
      return;
    }
    if (!state.h264Configured) {
      try {
        dec.configure({ codec: "avc1.42E01F", optimizeForLatency: true });
        state.h264Configured = true;
        state.h264NeedsKey = true;
      } catch (_e) {
        fallbackToJpeg("H.264 WebCodecs initialization failed");
        return;
      }
    }
    if (state.h264NeedsKey && !isKey) {
      sendControl({ type: "desktop_request_keyframe", session_id: state.desktopSessionId });
      return;
    }
    state.h264NeedsKey = false;
    try {
      const chunk = new window.EncodedVideoChunk({
        type: isKey ? "key" : "delta",
        timestamp: state.h264Ts,
        data: nalBytes,
      });
      state.h264Ts += 33333;
      dec.decode(chunk);
    } catch (_e) {
      state.h264NeedsKey = true;
      sendControl({ type: "desktop_request_keyframe", session_id: state.desktopSessionId });
    }
  }

  function populateMonitors(monitors, activeIdx) {
    state.monitors = monitors;
    const sel = $("rd-monitor");
    sel.textContent = "";
    monitors.forEach((m) => {
      const opt = document.createElement("option");
      opt.value = String(m.index);
      opt.textContent = (m.name || "Display " + (m.index + 1)) + " (" + m.width + "x" + m.height + (m.is_primary ? ", Primary" : "") + ")";
      sel.appendChild(opt);
    });
    if (monitors.some((m) => m.index === activeIdx)) {
      sel.value = String(activeIdx);
    }
  }

  function updateDesktopButtons() {
    $("rd-start-btn").disabled = state.desktopRunning;
    $("rd-stop-btn").disabled = !state.desktopRunning;
    $("desktop-overlay").classList.toggle("hidden", state.desktopRunning);
  }

  function startDesktop() {
    if (!state.connected) {
      showBanner("Not connected to agent yet.", true);
      return;
    }
    const codec = $("rd-codec").value;
    if (codec === "h264" && typeof window.VideoDecoder !== "function") {
      $("rd-codec").value = "jpeg_tiles";
      showBanner("WebCodecs unavailable in this browser — using Dirty-Tile JPEG.", false);
    }
    state.h264Configured = false;
    state.h264NeedsKey = true;
    const ok = sendControl({
      type: "desktop_start",
      session_id: state.desktopSessionId,
      monitor_index: Number($("rd-monitor").value || 0),
      codec: $("rd-codec").value,
      quality: Number($("rd-quality").value || 70),
      fps: Number($("rd-fps").value || 30),
      max_width: Number($("rd-scale").value || 1920),
    });
    if (ok) {
      state.desktopRunning = true;
      updateDesktopButtons();
      $("desktop-canvas").focus();
    }
  }

  function stopDesktop() {
    sendControl({ type: "desktop_stop", session_id: state.desktopSessionId });
    state.desktopRunning = false;
    state.h264Configured = false;
    updateDesktopButtons();
    $("rd-hud").textContent = "Idle";
  }

  function updateDesktopSettings() {
    $("rd-quality-val").textContent = $("rd-quality").value;
    if (!state.desktopRunning) return;
    sendControl({
      type: "desktop_update",
      session_id: state.desktopSessionId,
      monitor_index: Number($("rd-monitor").value || 0),
      codec: $("rd-codec").value,
      quality: Number($("rd-quality").value || 70),
      fps: Number($("rd-fps").value || 30),
      max_width: Number($("rd-scale").value || 1920),
    });
  }

  function mapCanvasCoords(ev) {
    const canvas = $("desktop-canvas");
    const rect = canvas.getBoundingClientRect();
    const nx = rect.width > 0 ? Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width)) : 0;
    const ny = rect.height > 0 ? Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height)) : 0;
    return { nx, ny };
  }

  function mouseButtonName(b) {
    if (b === 1) return "middle";
    if (b === 2) return "right";
    return "left";
  }

  function sendInput(event) {
    if (viewOnlyMode || !state.desktopRunning || !$("rd-input-enabled").checked) return;
    sendControl({ type: "input_event", session_id: state.desktopSessionId, event });
  }

  function ensureTerminal() {
    if (state.term) return;
    if (typeof window.Terminal !== "function") {
      showBanner("xterm.js failed to load.", true);
      return;
    }
    const term = new window.Terminal({
      cursorBlink: true,
      fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace",
      fontSize: 13,
      theme: { background: "#0a0d12", foreground: "#e6edf3" },
    });
    const fitAddon = window.FitAddon ? new window.FitAddon.FitAddon() : null;
    if (fitAddon) term.loadAddon(fitAddon);
    term.open($("term-container"));
    if (fitAddon) fitAddon.fit();
    term.onData((data) => {
      if (state.termOpen) {
        sendTerminalBytes(state.termSessionId, textEnc.encode(data));
      }
    });
    term.onResize(({ cols, rows }) => {
      if (state.termOpen) {
        sendControl({ type: "term_resize", session_id: state.termSessionId, cols, rows });
      }
    });
    window.addEventListener("resize", () => {
      if (state.activeMode === "terminal" && state.fitAddon) {
        state.fitAddon.fit();
      }
    });
    state.term = term;
    state.fitAddon = fitAddon;
  }

  function updateTermButtons() {
    $("term-open-btn").disabled = state.termOpen;
    $("term-close-btn").disabled = !state.termOpen;
  }

  function openTerminal() {
    ensureTerminal();
    if (state.fitAddon) state.fitAddon.fit();
    const cols = state.term ? state.term.cols : 100;
    const rows = state.term ? state.term.rows : 30;
    const shell = $("term-shell").value || null;
    sendControl({ type: "term_open", session_id: state.termSessionId, shell, cols, rows });
  }

  function closeTerminal() {
    sendControl({ type: "term_close", session_id: state.termSessionId });
    state.termOpen = false;
    updateTermButtons();
  }

  function navigateDir(path) {
    if (!path) return;
    $("fm-status-text").textContent = "Loading " + path + "...";
    sendControl({ type: "fs_list_dir", req_id: nextReqId(), path });
  }

  function renderDrivesAndShortcuts(drives, shortcuts) {
    const sDiv = $("fm-shortcuts");
    const dDiv = $("fm-drives");
    sDiv.textContent = "";
    dDiv.textContent = "";
    shortcuts.forEach((sc) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "fm-side-btn";
      btn.textContent = sc.label;
      btn.addEventListener("click", () => navigateDir(sc.path));
      sDiv.appendChild(btn);
    });
    drives.forEach((dr) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "fm-side-btn";
      btn.textContent = dr;
      btn.addEventListener("click", () => navigateDir(dr));
      dDiv.appendChild(btn);
    });
  }

  function renderDirEntries(entries) {
    const tbody = $("fm-tbody");
    tbody.textContent = "";
    if (entries.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = "Empty directory";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    entries.forEach((ent) => {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const nameBtn = document.createElement("button");
      nameBtn.type = "button";
      nameBtn.className = "fm-name-btn" + (ent.is_dir ? "" : " file");
      nameBtn.textContent = (ent.is_dir ? "[DIR] " : "") + ent.name;
      if (ent.is_dir) {
        nameBtn.addEventListener("click", () => navigateDir(ent.path));
      }
      tdName.appendChild(nameBtn);
      tr.appendChild(tdName);

      const tdSize = document.createElement("td");
      tdSize.textContent = ent.is_dir ? "—" : formatBytes(ent.size || 0);
      tr.appendChild(tdSize);

      const tdMod = document.createElement("td");
      tdMod.textContent = formatEpoch(ent.modified_epoch);
      tr.appendChild(tdMod);

      const tdAct = document.createElement("td");
      tdAct.style.display = "flex";
      tdAct.style.gap = "0.35rem";
      if (!ent.is_dir) {
        const dlBtn = document.createElement("button");
        dlBtn.type = "button";
        dlBtn.className = "btn btn-secondary btn-sm";
        dlBtn.textContent = "Download";
        dlBtn.addEventListener("click", () => {
          sendControl({ type: "fs_download_start", transfer_id: nextReqId(), path: ent.path });
        });
        tdAct.appendChild(dlBtn);
      }
      const renBtn = document.createElement("button");
      renBtn.type = "button";
      renBtn.className = "btn btn-secondary btn-sm";
      renBtn.textContent = "Rename";
      renBtn.addEventListener("click", () => {
        const nextName = window.prompt("Rename to:", ent.name);
        if (!nextName || nextName === ent.name) return;
        const sep = ent.path.includes("\\") ? "\\" : "/";
        const idx = Math.max(ent.path.lastIndexOf("\\"), ent.path.lastIndexOf("/"));
        const parent = idx >= 0 ? ent.path.slice(0, idx) : "";
        const target = parent ? parent + sep + nextName : nextName;
        sendControl({ type: "fs_rename", req_id: nextReqId(), from: ent.path, to: target });
      });
      tdAct.appendChild(renBtn);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => {
        if (!window.confirm("Delete '" + ent.path + "'?")) return;
        sendControl({
          type: "fs_delete",
          req_id: nextReqId(),
          path: ent.path,
          recursive: Boolean(ent.is_dir),
        });
      });
      tdAct.appendChild(delBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function goUpDir() {
    const p = state.fmCurrentPath;
    if (!p) return;
    const isWin = p.includes("\\") || /^[A-Za-z]:/.test(p);
    const trimmed = p.replace(/[\\/]+$/, "");
    const idx = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
    if (idx < 0) return;
    let parent = trimmed.slice(0, idx);
    if (isWin && /^[A-Za-z]:$/.test(parent)) parent += "\\";
    if (!parent) parent = "/";
    navigateDir(parent);
  }

  async function uploadFile(file) {
    if (!file || !state.fmCurrentPath) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      showBanner("File exceeds maximum upload size of 512 MiB.", true);
      return;
    }
    const transferId = state.uploadSeq++;
    const ok = sendControl({
      type: "fs_upload_start",
      transfer_id: transferId,
      dir: state.fmCurrentPath,
      filename: file.name,
      total_size: file.size,
    });
    if (!ok) return;
    let seq = 0;
    let offset = 0;
    $("fm-transfer-text").textContent = "Uploading " + file.name + "...";
    while (offset < file.size) {
      if (!state.connected || !state.ws || state.ws.readyState !== WebSocket.OPEN) {
        showBanner("Upload aborted: connection closed.", true);
        return;
      }
      while (state.ws.bufferedAmount > WS_BACKPRESSURE_HIGH_WATER) {
        await new Promise((r) => setTimeout(r, 15));
        if (!state.connected || !state.ws || state.ws.readyState !== WebSocket.OPEN) {
          showBanner("Upload aborted: connection closed.", true);
          return;
        }
      }
      const end = Math.min(file.size, offset + FILE_CHUNK_SIZE);
      const chunkBuf = new Uint8Array(await file.slice(offset, end).arrayBuffer());
      sendFileChunk(transferId, seq++, FILE_FLAG_DATA, chunkBuf);
      offset = end;
      const pct = Math.round((offset * 100) / Math.max(1, file.size));
      $("fm-transfer-text").textContent = "Uploading " + file.name + " " + pct + "%";
      if (seq % 8 === 0) await new Promise((r) => setTimeout(r, 0));
    }
    sendFileChunk(transferId, seq, FILE_FLAG_EOF, new Uint8Array(0));
  }

  function wireEvents() {
    $("tab-desktop").addEventListener("click", () => switchMode("desktop"));
    $("tab-terminal").addEventListener("click", () => switchMode("terminal"));
    $("tab-files").addEventListener("click", () => switchMode("files"));

    $("rd-start-btn").addEventListener("click", startDesktop);
    $("desktop-overlay-btn").addEventListener("click", startDesktop);
    $("rd-stop-btn").addEventListener("click", stopDesktop);
    $("rd-refresh-monitors").addEventListener("click", () => {
      sendControl({ type: "desktop_list_monitors", session_id: state.desktopSessionId });
    });
    $("rd-monitor").addEventListener("change", updateDesktopSettings);
    $("rd-codec").addEventListener("change", () => {
      state.h264Configured = false;
      state.h264NeedsKey = true;
      updateDesktopSettings();
    });
    $("rd-quality").addEventListener("change", updateDesktopSettings);
    $("rd-quality").addEventListener("input", () => {
      $("rd-quality-val").textContent = $("rd-quality").value;
    });
    $("rd-fps").addEventListener("change", updateDesktopSettings);
    $("rd-scale").addEventListener("change", updateDesktopSettings);
    $("rd-shortcut-select").addEventListener("change", (ev) => {
      const val = ev.target.value;
      if (val) {
        sendInput({ kind: "shortcut", name: val });
        ev.target.value = "";
      }
    });
    $("rd-clip-btn").addEventListener("click", () => {
      $("rd-clipboard-bar").classList.toggle("open");
    });
    $("rd-clip-pull").addEventListener("click", () => {
      sendControl({ type: "clipboard_get", req_id: nextReqId() });
    });
    $("rd-clip-send").addEventListener("click", () => {
      sendControl({ type: "clipboard_set", req_id: nextReqId(), text: $("rd-clip-text").value || "" });
    });
    $("rd-clip-paste").addEventListener("click", () => {
      sendControl({ type: "clipboard_set", req_id: nextReqId(), text: $("rd-clip-text").value || "" });
      setTimeout(() => sendInput({ kind: "shortcut", name: "ctrl_v" }), 120);
    });
    $("rd-clip-type").addEventListener("click", () => {
      const text = $("rd-clip-text").value || "";
      if (text) sendInput({ kind: "text", text: text.slice(0, 256) });
    });
    $("rd-fit-btn").addEventListener("click", () => {
      state.fitMode = !state.fitMode;
      $("desktop-canvas").classList.toggle("fit", state.fitMode);
      $("rd-fit-btn").textContent = state.fitMode ? "1:1 Scale" : "Fit Screen";
    });
    $("rd-fs-btn").addEventListener("click", () => {
      const stage = $("canvas-stage");
      if (!document.fullscreenElement && stage.requestFullscreen) {
        stage.requestFullscreen().catch(() => {});
      } else if (document.exitFullscreen) {
        document.exitFullscreen().catch(() => {});
      }
    });

    const canvas = $("desktop-canvas");
    canvas.addEventListener("contextmenu", (ev) => ev.preventDefault());
    canvas.addEventListener("mousemove", (ev) => {
      const now = performance.now();
      if (now - state.lastMoveAt < 16) return;
      state.lastMoveAt = now;
      const { nx, ny } = mapCanvasCoords(ev);
      sendInput({ kind: "mouse_move", nx, ny });
    });
    canvas.addEventListener("mousedown", (ev) => {
      canvas.focus();
      const { nx, ny } = mapCanvasCoords(ev);
      sendInput({ kind: "mouse_down", nx, ny, button: mouseButtonName(ev.button) });
    });
    canvas.addEventListener("mouseup", (ev) => {
      const { nx, ny } = mapCanvasCoords(ev);
      sendInput({ kind: "mouse_up", nx, ny, button: mouseButtonName(ev.button) });
    });
    canvas.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const dy = Math.sign(-ev.deltaY) * 2;
      const dx = Math.sign(ev.deltaX) * 2;
      sendInput({ kind: "mouse_wheel", dx, dy });
    }, { passive: false });
    canvas.addEventListener("keydown", (ev) => {
      if (!$("rd-input-enabled").checked || !state.desktopRunning) return;
      ev.preventDefault();
      sendInput({ kind: "key_down", code: ev.code || "", key: ev.key || "" });
    });
    canvas.addEventListener("keyup", (ev) => {
      if (!$("rd-input-enabled").checked || !state.desktopRunning) return;
      ev.preventDefault();
      sendInput({ kind: "key_up", code: ev.code || "", key: ev.key || "" });
    });

    $("term-open-btn").addEventListener("click", openTerminal);
    $("term-reconnect-btn").addEventListener("click", () => {
      closeTerminal();
      setTimeout(openTerminal, 150);
    });
    $("term-close-btn").addEventListener("click", closeTerminal);

    $("fm-up-btn").addEventListener("click", goUpDir);
    $("fm-refresh-btn").addEventListener("click", () => {
      if (state.fmCurrentPath) navigateDir(state.fmCurrentPath);
    });
    $("fm-go-btn").addEventListener("click", () => {
      navigateDir($("fm-path-input").value.trim());
    });
    $("fm-path-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") navigateDir($("fm-path-input").value.trim());
    });
    $("fm-mkdir-btn").addEventListener("click", () => {
      if (!state.fmCurrentPath) return;
      const name = window.prompt("New folder name:");
      if (!name) return;
      const sep = state.fmCurrentPath.includes("\\") ? "\\" : "/";
      const base = state.fmCurrentPath.replace(/[\\/]+$/, "");
      sendControl({ type: "fs_mkdir", req_id: nextReqId(), path: base + sep + name });
    });
    $("fm-upload-btn").addEventListener("click", () => {
      $("fm-upload-input").click();
    });
    $("fm-upload-input").addEventListener("change", (ev) => {
      const file = ev.target.files && ev.target.files[0];
      if (file) uploadFile(file).catch((e) => showBanner("Upload error: " + e, true));
      ev.target.value = "";
    });
  }

  wireEvents();
  connectWs();
})();
