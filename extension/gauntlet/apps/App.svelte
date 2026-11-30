<script>
  import { attrsOf, record } from "./shared.js";
  let { spec } = $props();
  let vals = $state({});
  let step = $state(0);
  let busy = $state(false);
  let done = $state(false);
  function submit(e) {
    e.preventDefault();
    const last = step === spec.steps.length - 1;
    record(step, $state.snapshot(vals), last);
    if (last) { done = true; return; }
    busy = true;
    setTimeout(() => { busy = false; step++; }, spec.delayMs ?? 120);
  }
</script>
{#if done}
  <h1>Welcome back</h1>
{:else if busy}
  <p>Loading…</p>
{:else}
  {#key step}
    <form onsubmit={submit}>
      <h2>{spec.steps[step].title ?? spec.title}</h2>
      {#each spec.steps[step].fields as f (f.key)}
        <label style="display:block;margin:8px 0">{f.label ?? ""}<input {...attrsOf(f)} bind:value={vals[f.key]} /></label>
      {/each}
      <button type="submit">{spec.steps[step].button}</button>
    </form>
  {/key}
{/if}
