import "@angular/compiler";
import { ChangeDetectorRef, Component, inject, provideExperimentalZonelessChangeDetection } from "@angular/core";
import { bootstrapApplication } from "@angular/platform-browser";
import { FormsModule } from "@angular/forms";
import { record } from "./shared.js";

// Real Angular (JIT) with [(ngModel)] / DefaultValueAccessor. Decorator applied manually (no TS).
const AppCmp = Component({
  selector: "vw-app",
  standalone: true,
  imports: [FormsModule],
  template: `
    @if (done) { <h1>Welcome back</h1> }
    @else if (busy) { <p>Loading…</p> }
    @else {
      <form (ngSubmit)="submit()">
        <h2>{{ spec.steps[step].title ?? spec.title }}</h2>
        @for (f of spec.steps[step].fields; track f.key) {
          <label style="display:block;margin:8px 0">{{ f.label ?? '' }}
            <input [attr.type]="f.type ?? null" [attr.name]="f.name ?? null" [attr.id]="f.id ?? null"
                   [attr.autocomplete]="f.autocomplete ?? null" [attr.placeholder]="f.placeholder ?? null"
                   [(ngModel)]="vals[f.key]" [ngModelOptions]="{ standalone: true }" />
          </label>
        }
        <button type="submit">{{ spec.steps[step].button }}</button>
      </form>
    }`,
})(class {
  constructor() {
    this.spec = window.__VW_SPEC;
    this.vals = {};
    this.step = 0;
    this.busy = false;
    this.done = false;
    this.cdr = inject(ChangeDetectorRef);
  }
  submit() {
    const last = this.step === this.spec.steps.length - 1;
    record(this.step, this.vals, last);
    if (last) { this.done = true; return; }
    this.busy = true;
    setTimeout(() => { this.busy = false; this.step++; this.cdr.markForCheck(); }, this.spec.delayMs ?? 120);
  }
});

window.VW_mount = (sel, spec) => {
  window.__VW_SPEC = spec;
  document.querySelector(sel).appendChild(document.createElement("vw-app"));
  bootstrapApplication(AppCmp, { providers: [provideExperimentalZonelessChangeDetection()] });
};
