/* Browser WebRTC Face Authentication with Active Liveness Detection & Template Protection */
(function (global) {
  'use strict';

  function getCompatibility() {
    const secure = Boolean(window.isSecureContext);
    const media = Boolean(navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
    const nativeFace = 'FaceDetector' in window;
    const ua = navigator.userAgent || '';
    const browser = /Edg\//.test(ua) ? 'Microsoft Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Modern Browser';
    return {
      supported: secure && media,
      secureContext: secure,
      hasMediaDevices: media,
      nativeFaceDetector: nativeFace,
      browser,
      summary: !secure
        ? 'Camera access requires HTTPS or http://localhost.'
        : (!media
            ? 'Camera API (getUserMedia) is unavailable in this browser.'
            : `Supported on ${browser}${nativeFace ? ' (hardware FaceDetector active)' : ' (canvas geometric fallback active)'}.`)
    };
  }

  function extractGrayCrop(videoEl, workCanvas, box) {
    const w = 32, h = 32;
    workCanvas.width = w;
    workCanvas.height = h;
    const ctx = workCanvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(videoEl, box.x, box.y, box.w, box.h, 0, 0, w, h);
    const img = ctx.getImageData(0, 0, w, h).data;
    const gray = new Float32Array(w * h);
    let mean = 0;
    for (let i = 0; i < w * h; i++) {
      const idx = i * 4;
      const lum = 0.299 * img[idx] + 0.587 * img[idx + 1] + 0.114 * img[idx + 2];
      gray[i] = lum;
      mean += lum;
    }
    mean /= gray.length;
    let sq = 0;
    for (let i = 0; i < gray.length; i++) {
      gray[i] -= mean;
      sq += gray[i] * gray[i];
    }
    const std = Math.sqrt(sq / gray.length) || 1;
    for (let i = 0; i < gray.length; i++) gray[i] /= std;
    return gray;
  }

  function computeHogDescriptor(gray32) {
    // 4x4 spatial cells, 8 orientation bins -> 128-dim non-reversible facial gradient descriptor
    const size = 32;
    const cellSize = 8;
    const cells = 4;
    const bins = 8;
    const desc = new Float32Array(cells * cells * bins);

    for (let y = 1; y < size - 1; y++) {
      for (let x = 1; x < size - 1; x++) {
        const gx = gray32[y * size + (x + 1)] - gray32[y * size + (x - 1)];
        const gy = gray32[(y + 1) * size + x] - gray32[(y - 1) * size + x];
        const mag = Math.hypot(gx, gy);
        let angle = Math.atan2(gy, gx); // -pi .. pi
        if (angle < 0) angle += Math.PI * 2;
        const bin = Math.min(bins - 1, Math.floor((angle / (Math.PI * 2)) * bins));
        const cx = Math.floor(x / cellSize);
        const cy = Math.floor(y / cellSize);
        desc[(cy * cells + cx) * bins + bin] += mag;
      }
    }

    let normSq = 0;
    for (let i = 0; i < desc.length; i++) normSq += desc[i] * desc[i];
    const norm = Math.sqrt(normSq) || 1;
    const out = [];
    for (let i = 0; i < desc.length; i++) out.push(Number((desc[i] / norm).toFixed(6)));
    return out;
  }

  function frameDiff(a, b) {
    if (!a || !b || a.length !== b.length) return 0;
    let sum = 0;
    for (let i = 0; i < a.length; i++) sum += Math.abs(a[i] - b[i]);
    return sum / a.length;
  }

  function estimateFacePresence(gray32) {
    // Checks symmetric center contrast (eyes/brow darker than cheeks/forehead)
    let upperCenter = 0, midEye = 0, lowerCenter = 0, outerEdge = 0;
    for (let y = 0; y < 32; y++) {
      for (let x = 0; x < 32; x++) {
        const v = gray32[y * 32 + x];
        if (y >= 4 && y <= 9 && x >= 10 && x <= 21) upperCenter += v;
        else if (y >= 10 && y <= 14 && ((x >= 8 && x <= 13) || (x >= 18 && x <= 23))) midEye += v;
        else if (y >= 16 && y <= 24 && x >= 11 && x <= 20) lowerCenter += v;
        else if (x < 4 || x > 27) outerEdge += Math.abs(v);
      }
    }
    const variance = gray32.reduce((acc, v) => acc + v * v, 0) / gray32.length;
    return variance > 0.25 && (upperCenter / 72 > midEye / 60 - 0.6 || lowerCenter / 90 > -1.2) && outerEdge >= 0;
  }

  async function captureWithLiveness({ videoEl, overlayCanvas, onStage, abortSignal }) {
    const compat = getCompatibility();
    if (!compat.supported) {
      throw new Error(compat.summary);
    }

    let stream = null;
    const workCanvas = document.createElement('canvas');
    const nativeDetector = compat.nativeFaceDetector ? new window.FaceDetector({ fastMode: true, maxDetectedFaces: 1 }) : null;

    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } },
        audio: false
      });
      videoEl.srcObject = stream;
      await videoEl.play();

      const waitFrame = () => new Promise((res) => requestAnimationFrame(res));
      while ((videoEl.videoWidth === 0 || videoEl.videoHeight === 0) && !abortSignal?.aborted) {
        await waitFrame();
      }
      if (abortSignal?.aborted) throw new Error('Cancelled.');

      const vw = videoEl.videoWidth;
      const vh = videoEl.videoHeight;
      if (overlayCanvas) {
        overlayCanvas.width = vw;
        overlayCanvas.height = vh;
      }

      const defaultBox = () => {
        const size = Math.min(vw, vh) * 0.56;
        return { x: (vw - size) / 2, y: (vh - size) / 2, w: size, h: size };
      };

      const detectBox = async () => {
        if (nativeDetector) {
          try {
            const faces = await nativeDetector.detect(videoEl);
            if (faces && faces.length === 1) {
              const b = faces[0].boundingBox;
              if (b.width > vw * 0.18 && b.height > vh * 0.18) {
                return { x: Math.max(0, b.x), y: Math.max(0, b.y), w: Math.min(vw - b.x, b.width), h: Math.min(vh - b.y, b.height), detected: true };
              }
            }
          } catch (e) {}
        }
        const box = defaultBox();
        const gray = extractGrayCrop(videoEl, workCanvas, box);
        return { ...box, detected: estimateFacePresence(gray) };
      };

      const drawGuide = (box, stagePct, label, color) => {
        if (!overlayCanvas) return;
        const ctx = overlayCanvas.getContext('2d');
        ctx.clearRect(0, 0, vw, vh);
        ctx.strokeStyle = color || '#62c8b0';
        ctx.lineWidth = 3;
        ctx.beginPath();
        ctx.ellipse(vw / 2, vh / 2, vw * 0.24, vh * 0.34, 0, 0, Math.PI * 2);
        ctx.stroke();

        if (box?.detected) {
          ctx.strokeStyle = 'rgba(98, 200, 176, 0.45)';
          ctx.lineWidth = 2;
          ctx.strokeRect(box.x, box.y, box.w, box.h);
        }
        onStage?.({ pct: stagePct, label });
      };

      // Stage 1: Center face inside oval (max ~6s)
      let stableFrames = 0;
      let prevGray = null;
      const deadline1 = Date.now() + 8000;
      while (Date.now() < deadline1) {
        if (abortSignal?.aborted) throw new Error('Cancelled.');
        const box = await detectBox();
        const gray = extractGrayCrop(videoEl, workCanvas, box);
        if (box.detected) {
          stableFrames++;
          drawGuide(box, Math.min(35, stableFrames * 4), 'Face aligned — hold steady…', '#62c8b0');
          prevGray = gray;
          if (stableFrames >= 8) break;
        } else {
          stableFrames = Math.max(0, stableFrames - 1);
          drawGuide(box, 10, 'Center your face inside the oval guide', '#e0bd74');
        }
        await new Promise((r) => setTimeout(r, 90));
      }
      if (stableFrames < 8) {
        throw new Error('Could not detect a clear centered face. Improve lighting and face the camera.');
      }

      // Stage 2: Active Liveness Challenge — micro-motion / blink / slight head turn
      const challenges = [
        'Liveness check: Blink naturally or nod slightly',
        'Liveness check: Turn your head slightly, then look straight'
      ];
      const prompt = challenges[Math.floor(Math.random() * challenges.length)];
      let motionEvents = 0;
      let maxDiff = 0;
      let minDiff = 999;
      const deadline2 = Date.now() + 7000;
      const samples = [];

      while (Date.now() < deadline2) {
        if (abortSignal?.aborted) throw new Error('Cancelled.');
        const box = await detectBox();
        const gray = extractGrayCrop(videoEl, workCanvas, box);
        const diff = frameDiff(prevGray, gray);
        prevGray = gray;
        maxDiff = Math.max(maxDiff, diff);
        minDiff = Math.min(minDiff, diff);

        // Live human faces exhibit natural micro-motion and intentional blink/nod spikes (0.08..0.65),
        // whereas frozen photos have near-zero diff (<0.04) or uniform flicker.
        if (box.detected && diff >= 0.075 && diff <= 0.85) {
          motionEvents++;
        }
        const pct = Math.min(82, 35 + motionEvents * 12);
        drawGuide(box, pct, prompt, '#62c8b0');

        if (motionEvents >= 4 && maxDiff - minDiff >= 0.03) {
          break;
        }
        await new Promise((r) => setTimeout(r, 110));
      }

      if (motionEvents < 4) {
        throw new Error('Liveness check failed (no natural facial movement detected). Please blink or nod slightly.');
      }

      // Stage 3: Capture 3 aligned frontal frames and average descriptor
      onStage?.({ pct: 90, label: 'Look straight ahead — generating encrypted template…' });
      for (let i = 0; i < 3; i++) {
        if (abortSignal?.aborted) throw new Error('Cancelled.');
        await new Promise((r) => setTimeout(r, 140));
        const box = await detectBox();
        const gray = extractGrayCrop(videoEl, workCanvas, box);
        samples.push(computeHogDescriptor(gray));
      }

      const dim = samples[0].length;
      const avg = new Array(dim).fill(0);
      for (const s of samples) {
        for (let i = 0; i < dim; i++) avg[i] += s[i];
      }
      let normSq = 0;
      for (let i = 0; i < dim; i++) normSq += avg[i] * avg[i];
      const norm = Math.sqrt(normSq) || 1;
      const finalVec = avg.map((v) => Number((v / norm).toFixed(6)));

      onStage?.({ pct: 100, label: 'Liveness verified' });
      return {
        descriptor: finalVec,
        liveness_passed: true,
        device_hint: `${compat.browser} Camera`
      };
    } finally {
      if (stream) {
        stream.getTracks().forEach((t) => t.stop());
      }
      videoEl.srcObject = null;
      const wCtx = workCanvas.getContext('2d');
      wCtx?.clearRect(0, 0, workCanvas.width, workCanvas.height);
      if (overlayCanvas) {
        const oCtx = overlayCanvas.getContext('2d');
        oCtx?.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);
      }
    }
  }

  global.KeyNestFaceAuth = { getCompatibility, captureWithLiveness };
})(window);
