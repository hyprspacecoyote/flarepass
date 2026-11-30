import { createApp, h, reactive, ref, withDirectives, vModelText } from "vue";
import { attrsOf, record } from "./shared.js";
window.VW_mount = (sel, spec) => {
  createApp({
    setup() {
      const vals = reactive({});
      const step = ref(0);
      const busy = ref(false);
      const done = ref(false);
      return () => {
        if (done.value) return h("h1", "Welcome back");
        if (busy.value) return h("p", "Loading…");
        const s = spec.steps[step.value];
        const last = step.value === spec.steps.length - 1;
        const submit = (e) => {
          e.preventDefault();
          record(step.value, vals, last);
          if (last) { done.value = true; return; }
          busy.value = true;
          setTimeout(() => { busy.value = false; step.value++; }, spec.delayMs ?? 120);
        };
        const fields = s.fields.map((f) =>
          h("label", { key: `${step.value}-${f.key}`, style: "display:block;margin:8px 0" }, [
            f.label ?? "",
            // Real v-model directive (vModelText), optionally .lazy (listens to `change`).
            withDirectives(
              h("input", { ...attrsOf(f), "onUpdate:modelValue": (v) => { vals[f.key] = v; } }),
              [[vModelText, vals[f.key], undefined, spec.lazy ? { lazy: true } : {}]],
            ),
          ]),
        );
        if (spec.formless) {
          return h("div", { key: step.value }, [h("h2", s.title ?? spec.title), ...fields, h("button", { type: "button", onClick: submit }, s.button)]);
        }
        return h("form", { onSubmit: submit, key: step.value }, [h("h2", s.title ?? spec.title), ...fields, h("button", { type: "submit" }, s.button)]);
      };
    },
  }).mount(sel);
};
