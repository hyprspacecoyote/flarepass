import { mount } from "svelte";
import App from "./App.svelte";
window.VW_mount = (sel, spec) => mount(App, { target: document.querySelector(sel), props: { spec } });
