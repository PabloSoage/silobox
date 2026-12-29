// Draws what the screen of a container shows, and tells it what is done with the keys and the mouse.
"use strict";
const canvas = document.getElementById("screen");
const note = document.getElementById("note");
const drawing = canvas.getContext("2d", { alpha: false });
let waiting = [];
let isSaying = false;

// All in the order in which it happened, with one trip for what happens during another.
async function flush() {
  if (isSaying) return;
  isSaying = true;
  while (waiting.length) {
    const all = waiting;
    waiting = [];
    try {
      const answer = await fetch("/say", { method: "POST", body: JSON.stringify(all) });
      if (!answer.ok) break;
    } catch {
      break;
    }
  }
  isSaying = false;
}
function say(...what) {
  const last = waiting.at(-1);
  // Only where the mouse ends matters, if nothing is pressed on the way.
  if (what[0] === "mouse" && last?.[0] === "mouse" && last[3] === what[3]) waiting.pop();
  waiting.push(what);
  flush();
}

function hear(kind, bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const number = (i) => view.getUint16(i * 2, true);
  switch (kind) {
    case 0:
      canvas.width = number(0);
      canvas.height = number(1);
      canvas.style.transform = `scale(${1 / devicePixelRatio})`;
      break;
    case 1: {
      const [x, y, width, height] = [0, 1, 2, 3].map(number);
      if (!width || !height) break;
      const points = new Uint8ClampedArray(bytes.slice(8).buffer);
      for (let i = 3; i < points.length; i += 4) points[i] = 255;
      drawing.putImageData(new ImageData(points, width, height), x, y);
      break;
    }
    case 2: {
      const [x, y, toX, toY, width, height] = [0, 1, 2, 3, 4, 5].map(number);
      if (width && height) drawing.drawImage(canvas, x, y, width, height, toX, toY, width, height);
      break;
    }
    case 3:
      // No faster than it can be seen, and nothing while the page is hidden.
      requestAnimationFrame(() => say("drawn"));
      break;
    case 4:
      navigator.clipboard?.writeText(new TextDecoder().decode(bytes)).catch(() => {});
      break;
  }
}

async function see() {
  const answer = await fetch("/see");
  if (!answer.ok) throw new Error("silobox does not answer");
  note.textContent = "";
  const reader = answer.body.getReader();
  // Pieces come cut anywhere.
  let pieces = [];
  let size = 0;
  const take = (count) => {
    const out = new Uint8Array(count);
    let at = 0;
    while (at < count) {
      const first = pieces[0];
      const part = first.subarray(0, count - at);
      out.set(part, at);
      at += part.length;
      if (part.length === first.length) pieces.shift();
      else pieces[0] = first.subarray(part.length);
    }
    size -= count;
    return out;
  };
  let wanted = null;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    pieces.push(value);
    size += value.length;
    for (;;) {
      if (wanted === null) {
        if (size < 4) break;
        wanted = new DataView(take(4).buffer).getUint32(0, true);
      }
      if (size < wanted) break;
      const whole = take(wanted);
      wanted = null;
      hear(whole[0], whole.slice(1));
    }
  }
}

let later;
function fit() {
  clearTimeout(later);
  later = setTimeout(() => {
    const [width, height] = [innerWidth, innerHeight].map((n) => Math.floor(n * devicePixelRatio));
    say("room", Math.min(width, 8192), Math.min(height, 8192));
  }, 150);
}
addEventListener("resize", fit);

// Keys. What is down is known by its place, as the letter may be another when it is let go.
const down = new Map();
const third = "@#€[]{}|\\~¬";
function letGo() {
  for (const name of down.values()) say("key", name, false);
  down.clear();
}
addEventListener("blur", letGo);
canvas.addEventListener("keydown", (event) => {
  const isPaste = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "v";
  // The browser gives what there is to paste after this.
  if (isPaste) return;
  event.preventDefault();
  if (event.isComposing || event.key === "Dead" || event.key === "Process") return;
  const name = event.key;
  if (name === "AltGraph") {
    // Windows says it as these two.
    for (const place of ["ControlLeft", "AltRight"]) {
      if (down.has(place)) {
        say("key", down.get(place), false);
        down.delete(place);
      }
    }
    return;
  }
  const isThird = name.length === 1 && third.includes(name) && event.getModifierState("AltGraph");
  if (isThird) say("key", "AltGraph", true);
  say("key", name, true);
  down.set(event.code, name);
  if (isThird) down.set(event.code + "+", "AltGraph");
});
canvas.addEventListener("keyup", (event) => {
  event.preventDefault();
  for (const place of [event.code, event.code + "+"]) {
    if (down.has(place)) {
      say("key", down.get(place), false);
      down.delete(place);
    }
  }
});
addEventListener("paste", (event) => {
  event.preventDefault();
  const text = event.clipboardData.getData("text/plain");
  if (!text) return;
  say("paste", text);
  // Programs have to know first that there is something.
  setTimeout(() => {
    const hasControl = [...down.values()].includes("Control");
    if (!hasControl) say("key", "Control", true);
    say("key", "v", true);
    say("key", "v", false);
    if (!hasControl) say("key", "Control", false);
  }, 200);
});

// The mouse. X has the second button and the third the other way round.
function mouse(event, more = 0) {
  const at = (n) => Math.max(0, Math.round(n * devicePixelRatio));
  const place = [Math.min(at(event.clientX), canvas.width - 1), Math.min(at(event.clientY), canvas.height - 1)];
  const buttons = (event.buttons & 1) | ((event.buttons & 4) >> 1) | ((event.buttons & 2) << 1);
  say("mouse", ...place, buttons | more);
}
canvas.addEventListener("pointerdown", (event) => {
  canvas.focus();
  canvas.setPointerCapture(event.pointerId);
  mouse(event);
});
canvas.addEventListener("pointermove", (event) => mouse(event));
canvas.addEventListener("pointerup", (event) => mouse(event));
canvas.addEventListener("contextmenu", (event) => event.preventDefault());
let turned = 0;
canvas.addEventListener("wheel", (event) => {
  event.preventDefault();
  turned += event.deltaMode ? event.deltaY * 40 : event.deltaY;
  while (Math.abs(turned) >= 50) {
    mouse(event, turned > 0 ? 16 : 8);
    mouse(event);
    turned -= Math.sign(turned) * 100;
    if (Math.abs(turned) < 100) turned = 0;
  }
}, { passive: false });

canvas.focus();
fit();
see()
  .then(() => (note.textContent = "The screen has ended."))
  .catch((error) => (note.textContent = `The screen cannot be seen: ${error.message}`));
