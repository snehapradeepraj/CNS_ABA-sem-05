(() => {
  "use strict";

  const STEP_DURATION_MS = 1850;
  const HEX_CHARS = "0123456789abcdef";

  const state = {
    keys: null,
    cryptoData: null,
    wirePacket: null,
    decryptResult: null,
    isTampered: false,
    tamperSummary: "",
    mode: "idle", // "idle" | "encrypt" | "decrypt"
    stepIndex: 0,
    totalSteps: 0,
    isPlaying: false,
    timerId: null,
    morphTimerId: null,
    techDetailsOpen: false,
    reducedMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
  };

  // DOM references
  const el = {
    statusPill: document.getElementById("system-status-pill"),
    statusText: document.getElementById("system-status-text"),
    btnReset: document.getElementById("btn-reset"),
    btnStep: document.getElementById("btn-step"),
    btnPlay: document.getElementById("btn-play"),
    btnPause: document.getElementById("btn-pause"),
    btnTamper: document.getElementById("btn-tamper"),
    btnTechDetails: document.getElementById("btn-tech-details"),
    btnEncrypt: document.getElementById("btn-encrypt"),
    btnDecrypt: document.getElementById("btn-decrypt"),

    aliceMessage: document.getElementById("alice-message"),
    plaintextBytes: document.getElementById("plaintext-bytes"),
    alicePubPreview: document.getElementById("alice-pub-preview"),
    alicePubFull: document.getElementById("alice-pub-full"),
    alicePrivPreview: document.getElementById("alice-priv-preview"),
    alicePrivFull: document.getElementById("alice-priv-full"),

    bobPanel: document.getElementById("bob-panel"),
    bobPubPreview: document.getElementById("bob-pub-preview"),
    bobPubFull: document.getElementById("bob-pub-full"),
    bobPrivPreview: document.getElementById("bob-priv-preview"),
    bobPrivFull: document.getElementById("bob-priv-full"),
    bobPacketStatus: document.getElementById("bob-packet-status"),
    bobReceivedBox: document.getElementById("bob-received-box"),
    bobDecryptedBox: document.getElementById("bob-decrypted-box"),
    decryptedLockState: document.getElementById("decrypted-lock-state"),
    tamperWarningBanner: document.getElementById("tamper-warning-banner"),
    tamperDiffText: document.getElementById("tamper-diff-text"),
    verifyResult: document.getElementById("verify-result"),
    verifyIcon: document.getElementById("verify-icon"),
    verifyTitle: document.getElementById("verify-title"),
    verifyDetail: document.getElementById("verify-detail"),

    workflowHeading: document.getElementById("workflow-heading"),
    workflowSubtitle: document.getElementById("workflow-subtitle"),
    stepCounter: document.getElementById("step-counter"),
    workflowProgress: document.getElementById("workflow-progress"),
    workflowStage: document.getElementById("workflow-stage"),
    workflowWires: document.getElementById("workflow-wires"),
    nodes: [1, 2, 3, 4, 5, 6].map((n) => document.getElementById(`node-${n}`)),

    spotlightStepPill: document.getElementById("spotlight-step-pill"),
    spotlightAlgo: document.getElementById("spotlight-algo"),
    spotlightTitle: document.getElementById("spotlight-title"),
    spotlightDesc: document.getElementById("spotlight-desc"),
    spotlightData: document.getElementById("spotlight-data"),
    transformBox: document.getElementById("transform-box"),
    transformLabel: document.getElementById("transform-label"),
    transformStream: document.getElementById("transform-stream"),
    spotlightKv: document.getElementById("spotlight-kv"),
    step4Secrets: document.getElementById("step4-secrets"),
    spotlightAesKey: document.getElementById("spotlight-aes-key"),
    spotlightNonce: document.getElementById("spotlight-nonce"),
    transitTrack: document.getElementById("transit-track"),
    transitPacket: document.getElementById("transit-packet"),
    techDetailsPanel: document.getElementById("tech-details-panel"),
    techTiming: document.getElementById("tech-timing"),
    encryptSuccessBanner: document.getElementById("encrypt-success-banner"),

    inspAesKey: document.getElementById("insp-aes-key"),
    inspNonce: document.getElementById("insp-nonce"),
    inspEncKey: document.getElementById("insp-enc-key"),
    inspSignature: document.getElementById("insp-signature"),
    inspHash: document.getElementById("insp-hash"),
    inspCiphertext: document.getElementById("insp-ciphertext"),

    tamperDialog: document.getElementById("tamper-dialog"),
    tamperCiphertextInput: document.getElementById("tamper-ciphertext-input"),
    tamperDialogError: document.getElementById("tamper-dialog-error"),
    presetFlipBit: document.getElementById("preset-flip-bit"),
    presetCorruptSig: document.getElementById("preset-corrupt-sig"),
    presetForgeMsg: document.getElementById("preset-forge-msg"),
    btnApplyCustomTamper: document.getElementById("btn-apply-custom-tamper"),
  };

  const wirePairs = [
    [1, 2],
    [2, 3],
    [3, 4],
    [4, 5],
    [5, 6],
  ];

  function shortHex(hex, head = 14, tail = 10) {
    if (!hex) return "—";
    if (hex.length <= head + tail + 3) return hex;
    return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
  }

  function pemPreview(pem) {
    if (!pem) return "—";
    const lines = pem
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("-----"));
    const body = lines.join("");
    return `${body.slice(0, 18)}...${body.slice(-12)} (PEM)`;
  }

  function setStatus(text, tone = "ready") {
    el.statusText.textContent = text;
    if (tone === "ready") {
      el.statusPill.removeAttribute("data-tone");
    } else {
      el.statusPill.setAttribute("data-tone", tone);
    }
  }

  function updateByteCounter() {
    const bytes = new TextEncoder().encode(el.aliceMessage.value).length;
    el.plaintextBytes.textContent = `${bytes} byte${bytes === 1 ? "" : "s"}`;
  }

  async function apiJson(url, options = {}) {
    const response = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(15000),
      ...options,
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function populateKeys(keysData) {
    state.keys = keysData;
    el.alicePubFull.textContent = keysData.alice.public_pem;
    el.alicePubPreview.textContent = pemPreview(keysData.alice.public_pem);
    el.alicePrivFull.textContent = keysData.alice.private_pem;
    el.alicePrivPreview.textContent = pemPreview(keysData.alice.private_pem);

    el.bobPubFull.textContent = keysData.bob.public_pem;
    el.bobPubPreview.textContent = pemPreview(keysData.bob.public_pem);
    el.bobPrivFull.textContent = keysData.bob.private_pem;
    el.bobPrivPreview.textContent = pemPreview(keysData.bob.private_pem);
  }

  function setInspectorField(node, fullValue) {
    node.dataset.full = fullValue || "";
    if (!fullValue) {
      node.textContent = "—";
      node.dataset.expanded = "false";
      return;
    }
    const expanded = node.dataset.expanded === "true";
    node.textContent = expanded ? fullValue : `${shortHex(fullValue, 16, 12)} (${fullValue.length / 2} B)`;
  }

  function updateInspectorFromState(stageLimit = 6) {
    const c = state.cryptoData;
    const w = state.wirePacket;
    if (!c) {
      [
        el.inspAesKey,
        el.inspNonce,
        el.inspEncKey,
        el.inspSignature,
        el.inspHash,
        el.inspCiphertext,
      ].forEach((node) => setInspectorField(node, ""));
      return;
    }

    setInspectorField(el.inspHash, stageLimit >= 2 ? c.sha256_hex : "");
    setInspectorField(
      el.inspSignature,
      stageLimit >= 3 ? (w ? w.signature_hex : c.signature_hex) : ""
    );
    setInspectorField(el.inspAesKey, stageLimit >= 4 ? c.aes_key_hex : "");
    setInspectorField(el.inspNonce, stageLimit >= 4 ? (w ? w.nonce_hex : c.nonce_hex) : "");
    setInspectorField(
      el.inspCiphertext,
      stageLimit >= 4 ? (w ? w.ciphertext_hex : c.ciphertext_hex) : ""
    );
    setInspectorField(
      el.inspEncKey,
      stageLimit >= 5 ? (w ? w.encrypted_aes_key_hex : c.encrypted_aes_key_hex) : ""
    );
  }

  // SVG wire path calculation between workflow nodes
  function renderWorkflowWires() {
    const stageRect = el.workflowStage.getBoundingClientRect();
    if (stageRect.width === 0 || stageRect.height === 0) return;

    const ns = "http://www.w3.org/2000/svg";
    const defs = document.createElementNS(ns, "defs");
    const grad = document.createElementNS(ns, "linearGradient");
    grad.setAttribute("id", "wireFlowGrad");
    grad.setAttribute("x1", "0%");
    grad.setAttribute("y1", "0%");
    grad.setAttribute("x2", "100%");
    grad.setAttribute("y2", "100%");

    const s1 = document.createElementNS(ns, "stop");
    s1.setAttribute("offset", "0%");
    s1.setAttribute("stop-color", "#38bdf8");
    const s2 = document.createElementNS(ns, "stop");
    s2.setAttribute("offset", "100%");
    s2.setAttribute("stop-color", "#a855f7");
    grad.append(s1, s2);
    defs.appendChild(grad);

    const children = [defs];
    el.workflowWires.setAttribute("viewBox", `0 0 ${stageRect.width} ${stageRect.height}`);

    wirePairs.forEach(([fromIdx, toIdx], idx) => {
      const fromRect = el.nodes[fromIdx - 1].getBoundingClientRect();
      const toRect = el.nodes[toIdx - 1].getBoundingClientRect();

      const x1 = fromRect.left - stageRect.left + fromRect.width / 2;
      const y1 = fromRect.top - stageRect.top + fromRect.height / 2;
      const x2 = toRect.left - stageRect.left + toRect.width / 2;
      const y2 = toRect.top - stageRect.top + toRect.height / 2;

      const midX = (x1 + x2) / 2;
      const midY = (y1 + y2) / 2;
      const d =
        Math.abs(y1 - y2) < 12
          ? `M ${x1} ${y1} L ${x2} ${y2}`
          : `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;

      const basePath = document.createElementNS(ns, "path");
      basePath.setAttribute("d", d);
      basePath.setAttribute("class", "wire-base");

      const activePath = document.createElementNS(ns, "path");
      activePath.setAttribute("d", d);
      activePath.setAttribute("class", "wire-active");
      activePath.setAttribute("data-wire", String(idx + 1));

      children.push(basePath, activePath);
    });

    el.workflowWires.replaceChildren(...children);
    refreshWireStates();
  }

  function refreshWireStates() {
    const activeWires = el.workflowWires.querySelectorAll(".wire-active");
    activeWires.forEach((path, idx) => {
      const wireNum = idx + 1; // wire 1 connects 1-2, wire 5 connects 5-6
      path.classList.remove("is-lit", "is-flowing", "is-error");

      if (state.mode === "encrypt" && state.stepIndex > 1) {
        if (wireNum < state.stepIndex) {
          path.classList.add("is-lit");
        }
        if (wireNum === state.stepIndex - 1) {
          path.classList.add("is-flowing");
        }
      } else if (state.mode === "decrypt" && state.stepIndex >= 2) {
        // Reverse order: step 2 activates wire 5 (6->5), step 3 wire 4 (5->4), step 4 wires 3 & 2, step 5 wire 1
        const litMap = {
          2: [5],
          3: [5, 4],
          4: [5, 4, 3, 2],
          5: [5, 4, 3, 2, 1],
        };
        const list = litMap[state.stepIndex] || [];
        if (list.includes(wireNum)) {
          path.classList.add("is-lit");
          if (wireNum === list[list.length - 1]) {
            path.classList.add("is-flowing");
          }
        }
        if (state.decryptResult && !state.decryptResult.verified && state.stepIndex >= 2) {
          const failStage = state.decryptResult.failure_stage;
          if (
            (failStage === "rsa_decrypt" && wireNum === 5) ||
            (failStage === "aes_decrypt" && wireNum === 4) ||
            (failStage === "verify_signature" && (wireNum === 3 || wireNum === 2))
          ) {
            path.classList.add("is-error");
          }
        }
      }
    });
  }

  function clearTimers() {
    if (state.timerId !== null) {
      clearTimeout(state.timerId);
      state.timerId = null;
    }
    if (state.morphTimerId !== null) {
      clearInterval(state.morphTimerId);
      state.morphTimerId = null;
    }
  }

  function updatePlaybackButtons() {
    const hasActiveSequence = state.mode !== "idle";
    const canStartFromIdle = state.mode === "idle" && el.aliceMessage.value.trim().length > 0;
    const isAtEnd = hasActiveSequence && state.stepIndex >= state.totalSteps;
    const canStepIntoDecrypt =
      state.mode === "encrypt" && isAtEnd && Boolean(state.wirePacket) && !state.decryptResult;

    el.btnPause.disabled = !state.isPlaying;
    el.btnPlay.disabled = state.isPlaying || (!canStartFromIdle && (!hasActiveSequence || isAtEnd));
    el.btnStep.disabled = !canStartFromIdle && (!hasActiveSequence || (isAtEnd && !canStepIntoDecrypt));
  }

  function resetNodeClasses() {
    el.nodes.forEach((node) => {
      node.classList.remove("is-active", "is-done", "is-error");
    });
  }

  function renderKvList(items) {
    const frag = document.createDocumentFragment();
    for (const { label, value } of items) {
      const row = document.createElement("div");
      row.className = "kv-item";
      const lbl = document.createElement("span");
      lbl.className = "kv-label";
      lbl.textContent = label;
      const val = document.createElement("code");
      val.className = "kv-val mono";
      val.textContent = value;
      row.append(lbl, val);
      frag.appendChild(row);
    }
    el.spotlightKv.replaceChildren(frag);
  }

  function runPlaintextToCipherMorph(plaintext, ciphertextHex) {
    el.transformBox.hidden = false;
    el.transformLabel.textContent = "Plaintext → AES-256-GCM Ciphertext Transformation";
    const targetDisplay = `${shortHex(ciphertextHex, 28, 16)} (${ciphertextHex.length / 2} bytes)`;

    if (state.reducedMotion) {
      el.transformStream.textContent = targetDisplay;
      return;
    }

    const totalTicks = 14;
    let tick = 0;
    const sample = plaintext.slice(0, 48);

    clearInterval(state.morphTimerId);
    el.transformStream.textContent = sample;

    state.morphTimerId = setInterval(() => {
      tick += 1;
      if (tick >= totalTicks) {
        clearInterval(state.morphTimerId);
        state.morphTimerId = null;
        el.transformStream.textContent = targetDisplay;
        return;
      }
      const progress = tick / totalTicks;
      const hexTarget = ciphertextHex.slice(0, Math.max(36, sample.length));
      let frame = "";
      for (let i = 0; i < hexTarget.length; i += 1) {
        if (i / hexTarget.length < progress) {
          frame += hexTarget[i];
        } else {
          frame += HEX_CHARS[Math.floor(Math.random() * HEX_CHARS.length)];
        }
      }
      el.transformStream.textContent = frame;
    }, 65);
  }

  function renderBobReceivedPacket() {
    const packet = state.wirePacket;
    if (!packet) {
      const placeholder = document.createElement("span");
      placeholder.className = "placeholder-text";
      placeholder.textContent = "No encrypted payload received yet.";
      el.bobReceivedBox.replaceChildren(placeholder);
      el.bobPacketStatus.textContent = "Awaiting packet";
      return;
    }

    const lines = [
      ["Ciphertext+Tag", `${shortHex(packet.ciphertext_hex, 18, 12)} (${packet.ciphertext_hex.length / 2} B)`],
      ["Enc AES Key", `${shortHex(packet.encrypted_aes_key_hex, 16, 10)} (256 B)`],
      ["Nonce (IV)", packet.nonce_hex],
      ["RSA-PSS Sig", `${shortHex(packet.signature_hex, 16, 10)} (256 B)`],
    ];

    const frag = document.createDocumentFragment();
    for (const [k, v] of lines) {
      const span = document.createElement("span");
      span.className = "packet-line";
      const keyEl = document.createElement("span");
      keyEl.className = "packet-key";
      keyEl.textContent = `${k}: `;
      span.append(keyEl, document.createTextNode(v));
      frag.appendChild(span);
    }

    el.bobReceivedBox.replaceChildren(frag);
    el.bobPacketStatus.textContent = state.isTampered ? "Tampered Packet" : "Encrypted Bundle Ready";
  }

  function renderEncryptStep(step) {
    const c = state.cryptoData;
    el.workflowHeading.textContent = "Encryption Process";
    el.workflowSubtitle.textContent = "Alice → Hybrid Cryptography Pipeline";
    el.stepCounter.textContent = `Step ${step} / 6`;
    el.workflowProgress.classList.remove("is-error", "is-success");
    el.workflowProgress.style.inlineSize = `${(step / 6) * 100}%`;

    resetNodeClasses();
    for (let i = 1; i <= 6; i += 1) {
      if (i < step) el.nodes[i - 1].classList.add("is-done");
      if (i === step) el.nodes[i - 1].classList.add("is-active");
    }
    if (step === 6) {
      el.nodes[5].classList.remove("is-active");
      el.nodes[5].classList.add("is-done");
      el.workflowProgress.classList.add("is-success");
    }

    el.spotlightStepPill.className = "spotlight-pill mono";
    el.spotlightData.hidden = false;
    el.transformBox.hidden = true;
    el.step4Secrets.hidden = true;
    el.transitTrack.hidden = true;
    el.transitTrack.classList.remove("is-animating", "is-tampered");
    el.encryptSuccessBanner.hidden = true;

    updateInspectorFromState(step);

    if (step === 1) {
      setStatus("Step 1/6: Preparing Plaintext", "busy");
      el.spotlightStepPill.textContent = "STEP 1 · PLAINTEXT";
      el.spotlightAlgo.textContent = "UTF-8 Encoding";
      el.spotlightTitle.textContent = "Original Message Captured";
      el.spotlightDesc.textContent =
        "Alice's plaintext message enters the hybrid cryptography pipeline as UTF-8 bytes.";
      renderKvList([
        { label: "Alice's Original Message", value: c.plaintext },
        { label: "Payload Length", value: `${c.plaintext_bytes} bytes` },
      ]);
    } else if (step === 2) {
      setStatus("Step 2/6: Computing SHA-256", "busy");
      el.spotlightStepPill.textContent = "STEP 2 · SHA-256";
      el.spotlightAlgo.textContent = "256-bit Cryptographic Digest";
      el.spotlightTitle.textContent = "SHA-256 Message Hash Generated";
      el.spotlightDesc.textContent =
        "A deterministic 256-bit fingerprint of the plaintext is computed so any single-bit alteration can be detected.";
      renderKvList([
        { label: "SHA-256 Digest (Full 64 Hex Chars)", value: c.sha256_hex },
      ]);
    } else if (step === 3) {
      setStatus("Step 3/6: Signing with Alice's RSA Key", "busy");
      el.spotlightStepPill.textContent = "STEP 3 · DIGITAL SIGNATURE";
      el.spotlightAlgo.textContent = "RSA-2048-PSS + SHA-256";
      el.spotlightTitle.textContent = "Signed with Alice's RSA Private Key";
      el.spotlightDesc.textContent =
        "Alice signs the SHA-256 digest using RSA-PSS and her private key, proving message authenticity and non-repudiation.";
      renderKvList([
        { label: "Signing Key", value: "Alice RSA-2048 Private Key (Secret)" },
        { label: "Digital Signature (Shortened Hex)", value: `${shortHex(c.signature_hex, 20, 16)} (256 bytes)` },
      ]);
    } else if (step === 4) {
      setStatus("Step 4/6: AES-256-GCM Encrypting", "busy");
      el.spotlightStepPill.textContent = "STEP 4 · AES-256-GCM";
      el.spotlightAlgo.textContent = "Authenticated Symmetric Encryption";
      el.spotlightTitle.textContent = "Plaintext Encrypted with AES-256-GCM";
      el.spotlightDesc.textContent =
        "A fresh 256-bit AES session key and 96-bit random nonce encrypt the message and produce a 128-bit GCM authentication tag.";
      runPlaintextToCipherMorph(c.plaintext, c.ciphertext_hex);
      renderKvList([
        { label: "GCM Authentication Tag (128-bit)", value: c.gcm_tag_hex },
      ]);
      el.spotlightAesKey.textContent = c.aes_key_hex;
      el.spotlightNonce.textContent = c.nonce_hex;
      el.step4Secrets.hidden = false;
    } else if (step === 5) {
      setStatus("Step 5/6: RSA-OAEP Key Wrapping", "busy");
      el.spotlightStepPill.textContent = "STEP 5 · RSA-OAEP";
      el.spotlightAlgo.textContent = "RSA-2048-OAEP (SHA-256)";
      el.spotlightTitle.textContent = "AES Session Key Encrypted for Bob";
      el.spotlightDesc.textContent =
        "The 256-bit AES session key is encrypted with Bob's RSA-2048 public key so only Bob can unwrap it with his private key.";
      renderKvList([
        { label: "Wrapping Key", value: "Bob RSA-2048 Public Key (Public)" },
        { label: "Encrypted AES Key (Shortened Hex)", value: `${shortHex(c.encrypted_aes_key_hex, 20, 16)} (256 bytes)` },
      ]);
    } else if (step === 6) {
      setStatus("Message Encrypted & Sent", "ready");
      el.spotlightStepPill.textContent = "STEP 6 · TRANSMISSION";
      el.spotlightStepPill.classList.add("is-success");
      el.spotlightAlgo.textContent = "Ciphertext + Wrapped Key + Nonce + Signature";
      el.spotlightTitle.textContent = "Encrypted Packet Transmitted to Bob";
      el.spotlightDesc.textContent =
        "The sealed hybrid cryptographic bundle travels across the channel to Bob. Plaintext and secret keys never leave Alice.";
      renderKvList([
        { label: "Sealed Payload", value: `${c.ciphertext_hex.length / 2} B Ciphertext + 256 B Wrapped Key + 256 B Signature` },
      ]);
      el.transitTrack.hidden = false;
      void el.transitTrack.offsetWidth;
      el.transitTrack.classList.add("is-animating");

      el.encryptSuccessBanner.hidden = false;
      el.bobPanel.classList.remove("is-tampered");
      el.bobPanel.classList.add("is-receiving");
      setTimeout(() => el.bobPanel.classList.remove("is-receiving"), 1500);

      renderBobReceivedPacket();
      el.btnDecrypt.disabled = false;
      el.btnTamper.disabled = false;
    }

    el.techTiming.textContent = `${c.elapsed_ms} ms (Python cryptography)`;
    refreshWireStates();
  }

  function renderDecryptStep(step) {
    const r = state.decryptResult;
    const p = state.wirePacket;
    el.workflowHeading.textContent = "Decryption & Verification";
    el.workflowSubtitle.textContent = "Bob → Reverse Hybrid Verification Pipeline";
    el.stepCounter.textContent = `Step ${step} / 5`;
    el.workflowProgress.classList.remove("is-error", "is-success");
    el.workflowProgress.style.inlineSize = `${(step / 5) * 100}%`;

    resetNodeClasses();
    el.spotlightStepPill.className = "spotlight-pill mono";
    el.spotlightData.hidden = false;
    el.transformBox.hidden = true;
    el.step4Secrets.hidden = true;
    el.transitTrack.hidden = true;
    el.transitTrack.classList.remove("is-animating", "is-tampered");
    el.encryptSuccessBanner.hidden = true;

    if (step === 1) {
      setStatus("Decrypt 1/5: Receiving Packet", "busy");
      el.nodes[5].classList.add("is-active");
      el.spotlightStepPill.textContent = "DECRYPT 1 · RECEIVE";
      el.spotlightAlgo.textContent = "Hybrid Ciphertext Bundle";
      el.spotlightTitle.textContent = "Bob Receives the Encrypted Message";
      el.spotlightDesc.textContent = state.isTampered
        ? "Bob receives the intercepted (modified) packet from the channel and prepares cryptographic verification."
        : "Bob receives Alice's ciphertext, nonce, encrypted AES session key, and RSA-PSS signature.";
      renderKvList([
        { label: "Received Ciphertext", value: shortHex(p.ciphertext_hex, 20, 14) },
        { label: "Packet Integrity State", value: state.isTampered ? "Modified in transit (pending check)" : "Unmodified packet" },
      ]);
      if (state.isTampered) {
        el.transitTrack.hidden = false;
        el.transitTrack.classList.add("is-tampered");
        void el.transitTrack.offsetWidth;
        el.transitTrack.classList.add("is-animating");
      }
    } else if (step === 2) {
      el.nodes[5].classList.add("is-done");
      const ok = r.steps.rsa_decrypt.ok;
      el.nodes[4].classList.add(ok ? "is-active" : "is-error");
      setStatus(ok ? "Decrypt 2/5: RSA-OAEP Key Unwrapped" : "RSA-OAEP Key Unwrap Failed", ok ? "busy" : "error");
      el.spotlightStepPill.textContent = "DECRYPT 2 · RSA-OAEP";
      if (!ok) el.spotlightStepPill.classList.add("is-error");
      el.spotlightAlgo.textContent = "Bob RSA-2048 Private Key";
      el.spotlightTitle.textContent = ok
        ? "AES Session Key Decrypted via RSA-OAEP"
        : "RSA-OAEP Key Decryption Failed";
      el.spotlightDesc.textContent = r.steps.rsa_decrypt.detail;
      renderKvList([
        {
          label: "Recovered AES-256 Session Key",
          value: ok ? shortHex(r.steps.rsa_decrypt.aes_key_hex, 18, 12) : "FAILED (Corrupted Key Blob)",
        },
      ]);
    } else if (step === 3) {
      el.nodes[5].classList.add("is-done");
      el.nodes[4].classList.add(r.steps.rsa_decrypt.ok ? "is-done" : "is-error");
      const ok = r.steps.aes_decrypt.ok;
      el.nodes[3].classList.add(ok ? "is-active" : "is-error");
      setStatus(ok ? "Decrypt 3/5: AES-256-GCM Tag Valid" : "AES-GCM Tag Mismatch!", ok ? "busy" : "error");
      el.spotlightStepPill.textContent = "DECRYPT 3 · AES-256-GCM";
      if (!ok) el.spotlightStepPill.classList.add("is-error");
      el.spotlightAlgo.textContent = "AEAD Decryption + Tag Check";
      el.spotlightTitle.textContent = ok
        ? "AES-256-GCM Decrypted & Tag Verified"
        : "AES-256-GCM Authentication Tag Failed";
      el.spotlightDesc.textContent = r.steps.aes_decrypt.detail;
      renderKvList([
        {
          label: "GCM Integrity Status",
          value: ok ? "Authenticated (Tag Valid) — Held pending RSA-PSS check" : "InvalidTag — Ciphertext or Nonce Tampered!",
        },
      ]);
    } else if (step === 4) {
      el.nodes[5].classList.add("is-done");
      el.nodes[4].classList.add(r.steps.rsa_decrypt.ok ? "is-done" : "is-error");
      el.nodes[3].classList.add(r.steps.aes_decrypt.ok ? "is-done" : "is-error");

      const sigOk = r.steps.verify_signature.ok;
      if (!r.steps.aes_decrypt.ok) {
        el.nodes[2].classList.add("is-error");
        el.nodes[1].classList.add("is-error");
        setStatus("Verification Blocked", "error");
        el.spotlightStepPill.textContent = "DECRYPT 4 · ABORTED";
        el.spotlightStepPill.classList.add("is-error");
        el.spotlightTitle.textContent = "Signature Check Skipped After AEAD Failure";
        el.spotlightDesc.textContent = r.steps.verify_signature.detail;
        renderKvList([{ label: "Security Policy", value: "Plaintext withheld — integrity check failed" }]);
      } else {
        el.nodes[1].classList.add(sigOk ? "is-done" : "is-error");
        el.nodes[2].classList.add(sigOk ? "is-active" : "is-error");
        setStatus(sigOk ? "Decrypt 4/5: Signature Verified" : "RSA-PSS Signature Invalid!", sigOk ? "busy" : "error");
        el.spotlightStepPill.textContent = "DECRYPT 4 · RSA-PSS VERIFY";
        if (!sigOk) el.spotlightStepPill.classList.add("is-error");
        el.spotlightAlgo.textContent = "Alice RSA-2048 Public Key + SHA-256";
        el.spotlightTitle.textContent = sigOk
          ? "Alice's Digital Signature Verified"
          : "Digital Signature Verification Failed";
        el.spotlightDesc.textContent = r.steps.verify_signature.detail;
        renderKvList([
          { label: "Computed SHA-256", value: r.steps.verify_signature.computed_hash_hex || "—" },
          { label: "RSA-PSS Result", value: sigOk ? "Valid Signature (Authentic Sender)" : "InvalidSignature (Tampered or Forged!)" },
        ]);
      }
    } else if (step === 5) {
      const verified = Boolean(r.verified);
      if (verified) {
        el.nodes.forEach((n) => n.classList.add("is-done"));
        el.workflowProgress.classList.add("is-success");
        setStatus("Signature Verified", "ready");
        el.spotlightStepPill.textContent = "DECRYPT 5 · AUTHENTIC";
        el.spotlightStepPill.classList.add("is-success");
        el.spotlightTitle.textContent = r.status_message;
        el.spotlightDesc.textContent =
          "Both AES-256-GCM integrity and Alice's RSA-PSS signature passed. Plaintext is safely revealed to Bob.";
        renderKvList([
          { label: "Decrypted Plaintext", value: r.plaintext },
        ]);

        el.verifyResult.hidden = false;
        el.verifyResult.className = "verify-result is-valid";
        el.verifyIcon.textContent = "✓";
        el.verifyTitle.textContent = "Signature Verified — Message Authentic";
        el.verifyDetail.textContent = `AES-256-GCM tag valid · RSA-PSS SHA-256 verified (${r.elapsed_ms} ms)`;

        el.bobPanel.classList.remove("is-tampered");
        el.bobDecryptedBox.className = "decrypted-box is-authentic";
        el.bobDecryptedBox.textContent = r.plaintext;
        el.decryptedLockState.textContent = "Verified & Unlocked";
      } else {
        el.nodes[5].classList.add("is-done");
        el.nodes[4].classList.add(r.steps.rsa_decrypt.ok ? "is-done" : "is-error");
        el.nodes[3].classList.add(r.steps.aes_decrypt.ok ? "is-done" : "is-error");
        el.nodes[2].classList.add("is-error");
        el.nodes[1].classList.add("is-error");
        el.nodes[0].classList.add("is-error");

        el.workflowProgress.classList.add("is-error");
        setStatus("Verification Failed", "error");
        el.spotlightStepPill.textContent = "DECRYPT 5 · REJECTED";
        el.spotlightStepPill.classList.add("is-error");
        el.spotlightTitle.textContent = r.status_message;
        el.spotlightDesc.textContent =
          "Cryptographic authentication failed. Following secure messaging rules, the plaintext is NOT displayed.";
        renderKvList([
          { label: "Failure Reason", value: r.failure_reason },
          { label: "Decrypted Output", value: "WITHHELD (Authentication Failed)" },
        ]);

        el.verifyResult.hidden = false;
        el.verifyResult.className = "verify-result is-invalid";
        el.verifyIcon.textContent = "✕";
        el.verifyTitle.textContent = "Verification Failed — Message Tampered";
        el.verifyDetail.textContent = r.failure_reason;

        el.bobPanel.classList.add("is-tampered");
        el.bobDecryptedBox.className = "decrypted-box is-locked";
        el.bobDecryptedBox.textContent =
          "Access Denied: Original message is hidden because integrity/signature verification failed.";
        el.decryptedLockState.textContent = "Locked (Tampered)";
      }
    }

    el.techTiming.textContent = `${r.elapsed_ms} ms (Python cryptography)`;
    refreshWireStates();
  }

  function renderCurrentStep() {
    if (state.mode === "encrypt") {
      renderEncryptStep(state.stepIndex);
    } else if (state.mode === "decrypt") {
      renderDecryptStep(state.stepIndex);
    }
    updatePlaybackButtons();
  }

  function scheduleNextTick() {
    clearTimers();
    if (!state.isPlaying) return;
    if (state.stepIndex >= state.totalSteps) {
      state.isPlaying = false;
      updatePlaybackButtons();
      return;
    }

    state.timerId = setTimeout(() => {
      state.stepIndex += 1;
      renderCurrentStep();
      if (state.stepIndex < state.totalSteps && state.isPlaying) {
        scheduleNextTick();
      } else {
        state.isPlaying = false;
        updatePlaybackButtons();
      }
    }, STEP_DURATION_MS);
  }

  function resetBobOutputs() {
    el.verifyResult.hidden = true;
    el.verifyResult.className = "verify-result";
    el.bobDecryptedBox.className = "decrypted-box";
    const lockMsg = document.createElement("span");
    lockMsg.className = "placeholder-text";
    lockMsg.textContent = "Plaintext is revealed only after cryptographic verification succeeds.";
    el.bobDecryptedBox.replaceChildren(lockMsg);
    el.decryptedLockState.textContent = "Locked";
  }

  async function startEncryptionFlow({ autoPlay = true } = {}) {
    const message = el.aliceMessage.value;
    if (!message.trim()) {
      setStatus("Enter a message first", "warn");
      el.aliceMessage.focus();
      return;
    }

    clearTimers();
    state.isPlaying = false;
    setStatus("Encrypting on backend...", "busy");
    el.btnEncrypt.disabled = true;
    el.btnDecrypt.disabled = true;
    el.btnTamper.disabled = true;
    el.tamperWarningBanner.hidden = true;
    el.bobPanel.classList.remove("is-tampered");
    state.isTampered = false;
    state.tamperSummary = "";
    state.decryptResult = null;
    resetBobOutputs();

    try {
      const data = await apiJson("/api/encrypt", {
        method: "POST",
        body: JSON.stringify({ message }),
      });

      state.cryptoData = data;
      state.wirePacket = {
        ciphertext_hex: data.ciphertext_hex,
        nonce_hex: data.nonce_hex,
        encrypted_aes_key_hex: data.encrypted_aes_key_hex,
        signature_hex: data.signature_hex,
      };
      state.mode = "encrypt";
      state.totalSteps = 6;
      state.stepIndex = 1;
      state.isPlaying = autoPlay;

      renderCurrentStep();
      if (autoPlay) {
        scheduleNextTick();
      }
    } catch (err) {
      setStatus(err.message, "error");
    } finally {
      el.btnEncrypt.disabled = false;
      updatePlaybackButtons();
    }
  }

  async function startDecryptionFlow({ autoPlay = true } = {}) {
    if (!state.wirePacket) return;

    clearTimers();
    state.isPlaying = false;
    setStatus("Decrypting & verifying...", "busy");
    el.btnDecrypt.disabled = true;
    resetBobOutputs();

    try {
      const result = await apiJson("/api/decrypt", {
        method: "POST",
        body: JSON.stringify(state.wirePacket),
      });

      state.decryptResult = result;
      state.mode = "decrypt";
      state.totalSteps = 5;
      state.stepIndex = 1;
      state.isPlaying = autoPlay;

      renderCurrentStep();
      if (autoPlay) {
        scheduleNextTick();
      }
    } catch (err) {
      setStatus(err.message, "error");
    } finally {
      el.btnDecrypt.disabled = false;
      updatePlaybackButtons();
    }
  }

  async function applyTampering(mode, customHex = "") {
    if (!state.wirePacket) return;
    el.tamperDialogError.hidden = true;

    try {
      const tampered = await apiJson("/api/tamper", {
        method: "POST",
        body: JSON.stringify({
          ...state.wirePacket,
          mode,
          custom_ciphertext_hex: customHex,
        }),
      });

      state.wirePacket = {
        ciphertext_hex: tampered.ciphertext_hex,
        nonce_hex: tampered.nonce_hex,
        encrypted_aes_key_hex: tampered.encrypted_aes_key_hex,
        signature_hex: tampered.signature_hex,
      };
      state.isTampered = true;
      state.tamperSummary = tampered.tamper_summary;

      el.tamperDialog.close();
      el.tamperWarningBanner.hidden = false;
      el.tamperDiffText.textContent = tampered.tamper_summary;
      el.bobPanel.classList.add("is-tampered");

      renderBobReceivedPacket();
      updateInspectorFromState(6);
      setStatus("Message Tampered in Transit!", "warn");

      // Automatically animate modified packet reaching Bob and run real decryption/verification
      await startDecryptionFlow({ autoPlay: true });
    } catch (err) {
      el.tamperDialogError.textContent = err.message;
      el.tamperDialogError.hidden = false;
    }
  }

  async function handleResetDemo() {
    clearTimers();
    state.isPlaying = false;
    state.mode = "idle";
    state.stepIndex = 0;
    state.totalSteps = 0;
    state.cryptoData = null;
    state.wirePacket = null;
    state.decryptResult = null;
    state.isTampered = false;
    state.tamperSummary = "";

    resetNodeClasses();
    refreshWireStates();

    el.workflowHeading.textContent = "Encryption Process";
    el.workflowSubtitle.textContent = "Interactive Hybrid Cryptographic Pipeline";
    el.stepCounter.textContent = "Idle";
    el.workflowProgress.classList.remove("is-error", "is-success");
    el.workflowProgress.style.inlineSize = "0%";

    el.spotlightStepPill.className = "spotlight-pill mono";
    el.spotlightStepPill.textContent = "READY";
    el.spotlightAlgo.textContent = "AES-256-GCM + RSA-2048 + SHA-256";
    el.spotlightTitle.textContent = 'Click "Encrypt and Send" to begin';
    el.spotlightDesc.textContent =
      "Alice's message will be hashed with SHA-256, signed with her RSA-2048 private key, encrypted with a fresh 256-bit AES-GCM session key, and sealed using Bob's RSA-2048 public key.";
    el.spotlightData.hidden = true;
    el.transitTrack.hidden = true;
    el.transitTrack.classList.remove("is-animating", "is-tampered");
    el.encryptSuccessBanner.hidden = true;
    el.techTiming.textContent = "—";

    el.tamperWarningBanner.hidden = true;
    el.bobPanel.classList.remove("is-receiving", "is-tampered");
    el.btnDecrypt.disabled = true;
    el.btnTamper.disabled = true;

    renderBobReceivedPacket();
    resetBobOutputs();
    updateInspectorFromState(0);
    setStatus("Regenerating RSA-2048 keys...", "busy");

    try {
      const fresh = await apiJson("/api/reset", { method: "POST" });
      populateKeys(fresh);
      setStatus("System Ready", "ready");
    } catch (err) {
      setStatus(err.message, "error");
    } finally {
      updatePlaybackButtons();
    }
  }

  // Event listeners
  el.aliceMessage.addEventListener("input", () => {
    updateByteCounter();
    updatePlaybackButtons();
  });

  el.btnEncrypt.addEventListener("click", () => startEncryptionFlow({ autoPlay: true }));
  el.btnDecrypt.addEventListener("click", () => startDecryptionFlow({ autoPlay: true }));
  el.btnReset.addEventListener("click", handleResetDemo);

  el.btnPlay.addEventListener("click", () => {
    if (state.mode === "idle") {
      startEncryptionFlow({ autoPlay: true });
      return;
    }
    if (state.stepIndex < state.totalSteps) {
      state.isPlaying = true;
      setStatus("Playing Animation", "busy");
      updatePlaybackButtons();
      scheduleNextTick();
    }
  });

  el.btnPause.addEventListener("click", () => {
    clearTimers();
    state.isPlaying = false;
    setStatus(`Paused (Step ${state.stepIndex}/${state.totalSteps})`, "warn");
    updatePlaybackButtons();
  });

  el.btnStep.addEventListener("click", () => {
    clearTimers();
    state.isPlaying = false;

    if (state.mode === "idle") {
      startEncryptionFlow({ autoPlay: false });
      return;
    }
    if (state.stepIndex < state.totalSteps) {
      state.stepIndex += 1;
      renderCurrentStep();
      updatePlaybackButtons();
      return;
    }
    if (state.mode === "encrypt" && state.wirePacket && !state.decryptResult) {
      startDecryptionFlow({ autoPlay: false });
    }
  });

  el.btnTechDetails.addEventListener("click", () => {
    state.techDetailsOpen = !state.techDetailsOpen;
    el.btnTechDetails.setAttribute("aria-pressed", String(state.techDetailsOpen));
    el.techDetailsPanel.hidden = !state.techDetailsOpen;
  });

  el.btnTamper.addEventListener("click", () => {
    if (!state.wirePacket) return;
    el.tamperDialogError.hidden = true;
    el.tamperCiphertextInput.value = state.wirePacket.ciphertext_hex;
    el.tamperDialog.showModal();
  });

  el.presetFlipBit.addEventListener("click", () => applyTampering("flip_bit"));
  el.presetCorruptSig.addEventListener("click", () => applyTampering("modify_signature"));
  el.presetForgeMsg.addEventListener("click", () => applyTampering("forge_message"));
  el.btnApplyCustomTamper.addEventListener("click", () =>
    applyTampering("custom", el.tamperCiphertextInput.value)
  );

  // Copy & Expand delegation for inspector & key panels
  document.addEventListener("click", async (event) => {
    const copyBtn = event.target.closest(".copy-btn");
    if (copyBtn) {
      const targetEl = document.getElementById(copyBtn.dataset.copyTarget);
      if (!targetEl) return;
      const textToCopy = targetEl.dataset.full || targetEl.textContent || "";
      if (!textToCopy || textToCopy === "—") return;

      try {
        await navigator.clipboard.writeText(textToCopy);
        const prev = copyBtn.textContent;
        copyBtn.textContent = "Copied!";
        setTimeout(() => {
          copyBtn.textContent = prev;
        }, 1200);
      } catch {
        copyBtn.textContent = "Error";
      }
      return;
    }

    const expandBtn = event.target.closest(".toggle-expand-btn");
    if (expandBtn) {
      const targetEl = document.getElementById(expandBtn.dataset.target);
      if (!targetEl || !targetEl.dataset.full) return;
      const isExpanded = targetEl.dataset.expanded === "true";
      targetEl.dataset.expanded = String(!isExpanded);
      expandBtn.textContent = isExpanded ? "Expand" : "Collapse";
      setInspectorField(targetEl, targetEl.dataset.full);
    }
  });

  // Fallback light-dismiss for browsers without <dialog closedby="any">
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    el.tamperDialog.addEventListener("pointerdown", (e) => {
      pressedOutside = isOutside(e, el.tamperDialog);
    });
    el.tamperDialog.addEventListener("pointerup", (e) => {
      if (pressedOutside && isOutside(e, el.tamperDialog)) {
        el.tamperDialog.close();
      }
    });
  }

  // Initialization
  async function init() {
    updateByteCounter();
    updatePlaybackButtons();
    renderWorkflowWires();

    const observer = new ResizeObserver(() => renderWorkflowWires());
    observer.observe(el.workflowStage);

    try {
      const keys = await apiJson("/api/keys");
      populateKeys(keys);
      setStatus("System Ready", "ready");
    } catch (err) {
      setStatus(`Init Error: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
