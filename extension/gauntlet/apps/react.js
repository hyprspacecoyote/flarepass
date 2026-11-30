import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { attrsOf, record } from "./shared.js";
const h = React.createElement;
const MAP = { autocomplete: "autoComplete", maxlength: "maxLength", inputmode: "inputMode", class: "className", for: "htmlFor" };
function reactAttrs(f) {
  const out = {};
  for (const [k, v] of Object.entries(attrsOf(f))) out[MAP[k] || k] = v;
  return out;
}
function App({ spec }) {
  const [vals, setVals] = useState({});
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  if (done) return h("h1", null, "Welcome back");
  if (busy) return h("p", null, "Loading…");
  const s = spec.steps[step];
  const last = step === spec.steps.length - 1;
  const submit = (e) => {
    e.preventDefault();
    record(step, vals, last);
    if (last) { setDone(true); return; }
    setBusy(true);
    setTimeout(() => { setBusy(false); setStep(step + 1); }, spec.delayMs ?? 120);
  };
  const fields = s.fields.map((f) =>
    h("label", { key: `${step}-${f.key}`, style: { display: "block", margin: "8px 0" } }, f.label ?? "",
      h("input", {
        ...reactAttrs(f),
        value: vals[f.key] ?? "",
        onChange: (e) => { const v = e.target.value; setVals((o) => ({ ...o, [f.key]: v })); },
      })),
  );
  const title = h("h2", null, s.title ?? spec.title);
  if (spec.formless) {
    return h("div", { className: "card", key: step }, title, fields,
      h("div", { role: "button", tabIndex: 0, className: "btn", onClick: submit, style: { padding: "6px", border: "1px solid #999", width: "120px" } }, s.button));
  }
  return h("form", { onSubmit: submit, key: step }, title, fields, h("button", { type: "submit" }, s.button));
}
window.VW_mount = (sel, spec) => createRoot(document.querySelector(sel)).render(h(App, { spec }));
