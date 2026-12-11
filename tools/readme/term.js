// Draws what the terminal showed, from screen-run.json (written by record_dashboard.py; the capture scripts hand it to the page).
// A screen is a list of rows; a row is runs of [text, colour]. Every character is drawn in its own cell, so columns stay in
// line whatever the typeface does. Lines and blocks (the frames of the panels, the big letters of the intro) are drawn as
// shapes, the way a terminal draws them, because DM Mono has no such characters.

export const run = await (await fetch('screen-run.json')).json();

// the screen at picture k: the file holds only the rows that changed, so walk up to it
const kept = { k: -1, rows: Array.from({ length: run.rows }, () => []) };
export function screenAt(k) {
  if (k < kept.k) { kept.k = -1; kept.rows = Array.from({ length: run.rows }, () => []); }
  while (kept.k < k) { kept.k++; for (const [y, row] of Object.entries(run.frames[kept.k][1])) kept.rows[+y] = row; }
  return kept.rows;
}
export const mark = name => { if (!(name in run.marks)) throw new Error('the recording has no moment called ' + name); return run.marks[name]; };

const LINES = {                     // which half-lines a frame character has: [left, right, up, down], 1 = single, 2 = double
  '─': [1, 1, 0, 0], '│': [0, 0, 1, 1], '┌': [0, 1, 0, 1], '┐': [1, 0, 0, 1], '└': [0, 1, 1, 0], '┘': [1, 0, 1, 0],
  '═': [2, 2, 0, 0], '║': [0, 0, 2, 2], '╔': [0, 2, 0, 2], '╗': [2, 0, 0, 2], '╚': [0, 2, 2, 0], '╝': [2, 0, 2, 0],
};

function frameChar(ctx, c, left, top, cw, ch, w, gap) {
  const [L, R, U, D] = LINES[c], mx = Math.round(left + cw / 2), my = Math.round(top + ch / 2);
  const x0 = Math.floor(left), x1 = Math.ceil(left + cw), y0 = Math.floor(top), y1 = Math.ceil(top + ch);
  const h = (y, a, b) => ctx.fillRect(Math.min(a, b), y - w / 2, Math.abs(b - a), w);
  const v = (x, a, b) => ctx.fillRect(x - w / 2, Math.min(a, b), w, Math.abs(b - a));
  if (Math.max(L, R, U, D) === 1) {
    if (L) h(my, x0, mx + w / 2); if (R) h(my, mx - w / 2, x1); if (U) v(mx, y0, my + w / 2); if (D) v(mx, my - w / 2, y1);
    return;
  }
  if (L && R) { h(my - gap, x0, x1); h(my + gap, x0, x1); return; }
  if (U && D) { v(mx - gap, y0, y1); v(mx + gap, y0, y1); return; }
  const hx = R ? 1 : -1, vy = D ? 1 : -1;                        // a corner of two lines: an outer and an inner angle
  for (const s of [-1, 1]) {
    const y = my + s * gap, x = mx + hx * vy * s * gap;
    h(y, x - hx * w / 2, hx > 0 ? x1 : x0); v(x, y - vy * w / 2, vy > 0 ? y1 : y0);
  }
}

// Draws the part of a screen that starts at column x0, row y0 and is cols wide and lines high, with cells of cw x ch pixels.
export function draw(ctx, rows, { x0 = 0, y0 = 0, cols = run.cols, lines = run.rows, cw, ch, ox = 0, oy = 0, weight = 400 }) {
  const size = cw / 0.6, w = Math.max(1, Math.round(cw / 6)), gap = Math.max(1, Math.round(cw / 5));
  ctx.font = `${weight} ${size}px "DM Mono"`; ctx.textAlign = 'center'; ctx.textBaseline = 'alphabetic';
  for (let y = Math.max(0, y0); y < Math.min(y0 + lines, rows.length); y++) {
    let x = 0;
    const top = oy + (y - y0) * ch;
    for (const [text, colour] of rows[y]) {
      ctx.fillStyle = '#' + colour;
      for (const c of text) {
        const col = x++;
        if (c === ' ' || col < x0 || col >= x0 + cols) continue;
        const left = ox + (col - x0) * cw;
        if (c === '█') ctx.fillRect(Math.floor(left), Math.floor(top), Math.ceil(left + cw) - Math.floor(left), Math.ceil(top + ch) - Math.floor(top));
        else if (LINES[c]) frameChar(ctx, c, left, top, cw, ch, w, gap);
        else ctx.fillText(c, left + cw / 2, top + ch * 0.74);
      }
    }
  }
}

// A canvas of exactly that part, sharp at the given pixel ratio.
export function canvasOf(rows, part, ratio = 2) {
  const c = document.createElement('canvas'), wide = part.cols * part.cw, high = part.lines * part.ch;
  c.width = Math.round(wide * ratio); c.height = Math.round(high * ratio); c.style.width = wide + 'px'; c.style.height = high + 'px';
  const ctx = c.getContext('2d'); ctx.scale(ratio, ratio); draw(ctx, rows, part);
  return c;
}
