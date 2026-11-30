// Shared flow-spec helpers for the framework fixture apps.
// A FlowSpec is { title, steps: [{ fields: FieldSpec[], button }], formless?, delayMs? }.
// Every app records the *framework's own state* (never DOM .value) into window.__submitted
// when the final step is submitted, and per-step snapshots into window.__steps.
export function attrsOf(f) {
  const a = { ...(f.attrs || {}) };
  if (f.type) a.type = f.type;
  if (f.name) a.name = f.name;
  if (f.id) a.id = f.id;
  if (f.autocomplete) a.autocomplete = f.autocomplete;
  if (f.placeholder) a.placeholder = f.placeholder;
  return a;
}
export function record(stepIndex, vals, isLast) {
  window.__steps = window.__steps || [];
  window.__steps.push({ step: stepIndex, vals: { ...vals } });
  if (isLast) window.__submitted = { ...vals };
}
