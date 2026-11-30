import { LitElement, html } from "lit";
import { record } from "./shared.js";
// Web Components (Lit) rendering the login form inside an open or closed shadow root.
class VwLogin extends LitElement {
  static properties = { user: { state: true }, pass: { state: true }, done: { state: true } };
  constructor() { super(); this.user = ""; this.pass = ""; this.done = false; }
  createRenderRoot() {
    const mode = this.getAttribute("mode") === "closed" ? "closed" : "open";
    const root = this.attachShadow({ mode });
    // Test-only handle so the harness can find fields in closed roots. Flarepass never sees this (MAIN world).
    window.__vwRoots = window.__vwRoots || [];
    window.__vwRoots.push(root);
    return root;
  }
  submit(e) { e.preventDefault(); record(0, { user: this.user, pass: this.pass }, true); this.done = true; }
  render() {
    if (this.done) return html`<h1>Welcome back</h1>`;
    return html`<form @submit=${this.submit}>
      <h2>Sign in</h2>
      <label>Email <input type="email" name="email" autocomplete="username" .value=${this.user} @input=${(e) => (this.user = e.target.value)} /></label>
      <label>Password <input type="password" name="password" autocomplete="current-password" .value=${this.pass} @input=${(e) => (this.pass = e.target.value)} /></label>
      <button type="submit">Sign in</button>
    </form>`;
  }
}
customElements.define("vw-login", VwLogin);
