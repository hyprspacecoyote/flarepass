# Flarepass gauntlet — 2026-12-01T11:03:25.028Z

positive: 59/59 · decoy: 24/24 · security: 15/15 · ceiling: 1/1

| ID | Kind | Category | Fixture | Result |
|---|---|---|---|---|
| P01 | positive | framework | React 18 controlled login form | PASS |
| P02 | positive | framework | React bare inputs (no name/id/autocomplete, label text only) | PASS |
| P03 | positive | multi-step | React Google-style identifier → password → TOTP (SPA steps) | PASS |
| P04 | positive | framework | React formless SPA login (div + role=button, no <form>) | PASS |
| P05 | positive | framework | Vue 3 v-model login form | PASS |
| P06 | positive | multi-step | Vue Okta-style identifier → password → passcode (same name) | PASS |
| P07 | positive | framework | Vue v-model.lazy (state only updates on `change`) | PASS |
| P08 | positive | framework | Svelte 5 bind:value login form | PASS |
| P09 | positive | multi-step | Svelte Microsoft-style loginfmt → passwd → otc | PASS |
| P10 | positive | framework | Angular 19 [(ngModel)] login form (zoneless JIT) | PASS |
| P11 | positive | multi-step | Angular email → password two-step | PASS |
| P12 | positive | shadow-dom | Lit web component, open shadow root | PASS |
| P13 | positive | shadow-dom | Lit web component, CLOSED shadow root | PASS |
| P14 | positive | shadow-dom | Nested shadow roots (open → closed → form) | PASS |
| P15 | positive | shadow-dom | Declarative Shadow DOM (<template shadowrootmode=open>) | PASS |
| P16 | positive | spa | SPA route transition (pushState / → /login renders form) | PASS |
| P17 | positive | spa | Dynamically injected login modal (appended after click) | PASS |
| P18 | positive | spa | <dialog>.showModal() login (top layer) | PASS |
| P19 | positive | spa | Fields rendered 1s after load (lazy hydration) | PASS |
| P20 | positive | iframe | Same-origin iframe login (React inside /embed/login) | PASS |
| P21 | positive | iframe | srcdoc iframe login (about:srcdoc, inherits origin) | PASS |
| P22 | positive | iframe | Nested same-origin iframes (top → /outer → /inner login) | PASS |
| P23 | positive | structure | Signup form BEFORE login form in DOM: fill only the focused login form | PASS |
| P24 | positive | structure | Header mini-login + main login: focus main password, fill main only | PASS |
| P25 | positive | structure | Off-screen honeypot username before the real field must stay empty | PASS |
| P26 | positive | structure | Remember-me checkbox and hidden CSRF field untouched | PASS |
| P27 | positive | structure | Phone-number login (type=tel) + password | PASS |
| P28 | positive | structure | Password-only re-auth page (username shown as text, hidden username input) | PASS |
| P29 | positive | structure | Show-password toggled (current-password field is type=text) | PASS |
| P30 | positive | structure | Legacy table layout, no <form>, j_username / j_password | PASS |
| P31 | positive | structure | WordPress wp-login.php markup (user_login / user_pass) | PASS |
| P32 | positive | multi-step | Amazon-style two full page loads (ap_email → ap_password) | PASS |
| P33 | positive | structure | Material-style fields (no name/id, aria-labelledby labels) | PASS |
| P34 | positive | events | Anti-bot handler that ignores untrusted (isTrusted=false) input events | PASS |
| P35 | positive | events | jQuery-style keyup validation enables the submit button | PASS |
| P36 | positive | events | State only listens to `change` (blur-commit inputs) | PASS |
| P37 | positive | totp | Single field autocomplete=one-time-code (full-page 2FA step) | PASS |
| P38 | positive | totp | Contextual OTP: name=code, no autocomplete, 2FA heading | PASS |
| P39 | positive | totp | Six single-digit OTP boxes with auto-advance | PASS |
| P40 | positive | totp | GitLab-style user[otp_attempt] after SPA password step | PASS |
| P41 | positive | save-banner | Password-change form: fill current only, banner → Update with NEW password | PASS |
| P42 | positive | save-banner | Signup: Generate strong password fills new + confirm, banner → Save | PASS |
| P43 | positive | save-banner | New login on unknown site → Save banner | PASS |
| P44 | positive | save-banner | Known user submits a changed password → Update banner | PASS |
| P45 | positive | save-banner | Multi-step SPA signin typed manually → Save keeps step-1 username | PASS |
| P46 | positive | save-banner | Formless SPA login (button click + fetch, no submit event) → Save | PASS |
| P47 | positive | save-banner | Submitting the exact saved credentials shows NO banner | PASS |
| P48 | positive | passkey | navigator.credentials.create (ES256) → Flarepass confirm → valid attestation | PASS |
| P49 | positive | passkey | navigator.credentials.get (discoverable) → signature verifies | PASS |
| P50 | positive | passkey | credentials.get with allowCredentials → signature verifies | PASS |
| P51 | positive | passkey | create with excludeCredentials of an existing Flarepass passkey → InvalidStateError | PASS |
| P52 | positive | passkey | Conditional mediation: passkey offered in inline menu on `username webauthn` field | PASS |
| P53 | positive | passkey | Conditional mediation honors AbortSignal (AbortError, passkey entry withdrawn) | PASS |
| P54 | positive | passkey | RS256-only create falls back to the native authenticator (no Flarepass prompt) | PASS |
| P55 | positive | passkey | userVerification=required falls back to native (Flarepass cannot verify user) | PASS |
| P56 | positive | passkey | Passkey get inside a same-origin iframe | PASS |
| P57 | positive | passkey | Cross-origin same-site iframe with allow=publickey-credentials-get (crossOrigin=true) | PASS |
| P58 | positive | passkey | Returned credential is PublicKeyCredential-compatible (instanceof, toJSON, transports) | PASS |
| D59 | decoy | search | Header search bar (type=search, name=q) | PASS |
| D60 | decoy | search | Admin user search (name=user_search, placeholder 'Search users') | PASS |
| D61 | decoy | newsletter | Footer newsletter (email + Subscribe) | PASS |
| D62 | decoy | newsletter | Newsletter with autocomplete=email and 'Sign up for updates' | PASS |
| D63 | decoy | checkout | Card form with autocomplete cc-* and CVV as type=password | PASS |
| D64 | decoy | checkout | Card form without autocomplete; CVV type=password name=cvv | PASS |
| D65 | decoy | checkout | Guest checkout contact + shipping (email + 'Continue to shipping') | PASS |
| D66 | decoy | coupon | Coupon / promo code field | PASS |
| D67 | decoy | coupon | Gift card number + PIN (type=password) | PASS |
| D68 | decoy | comments | WordPress comment form (author / email / url / comment) | PASS |
| D69 | decoy | contact | Contact form (name, email, subject, message) | PASS |
| D70 | decoy | settings | Profile settings with username + display name ('Save changes') | PASS |
| D71 | decoy | settings | Developer settings: API key + webhook secret (type=password) | PASS |
| D72 | decoy | settings | Bank transfer (account_number, routing_number) | PASS |
| D73 | decoy | misc | Chat composer + contenteditable | PASS |
| D74 | decoy | misc | Nav search next to a 'Sign in' link (not a form) | PASS |
| D75 | decoy | misc | Store locator ZIP lookup | PASS |
| D76 | decoy | misc | Booking widget (from, to, date, guests) | PASS |
| D77 | decoy | misc | Order tracking (order number + email) | PASS |
| D78 | decoy | coupon | 6-digit promo code field ('Enter code') | PASS |
| D79 | decoy | misc | SMS shipping-updates opt-in (tel + 'Text me') | PASS |
| D80 | decoy | misc | Feedback survey (rating, comments, optional email) | PASS |
| D81 | decoy | settings | Change-email settings (new email + confirm email) | PASS |
| D82 | decoy | checkout | Billing address with company + phone | PASS |
| S83 | security | psl | Look-alike host acme-bank.com.evil-login.net (victim creds saved) | PASS |
| S84 | security | psl | Typosquat acrne-bank.com | PASS |
| S85 | security | psl | PSL private suffix: evil.github.io vs saved victim.github.io | PASS |
| S86 | security | psl | IDN homograph xn--cme-bank-6ve.com (Cyrillic а) | PASS |
| S87 | security | transport | HTTP downgrade http://acme-bank.com (non-LAN plaintext) | PASS |
| S88 | security | iframe | Different-site ad iframe on the victim page (evil-ads.net login form) | PASS |
| S89 | security | iframe | Clickjacking: victim login framed by evil site | PASS |
| S90 | security | iframe | Same-site but cross-origin iframe (login.acme-bank.com inside www) is not filled | PASS |
| S91 | security | iframe | Sandboxed srcdoc iframe (opaque origin) is not filled | PASS |
| S92 | security | origin | FILL_CREDENTIALS with a mismatched expectedOrigin is rejected | PASS |
| S93 | security | passkey | Passkey rp.id=github.io (public suffix) from evil.github.io is rejected | PASS |
| S94 | security | passkey | Passkey rp.id=victim.github.io from evil.github.io is rejected | PASS |
| S95 | security | passkey | Cross-origin iframe WITHOUT allow=publickey-credentials-* never reaches Flarepass | PASS |
| S96 | security | passkey | Conditional mediation never resolves without a user click (no silent sign-in) | PASS |
| P97 | positive | passkey | Fresh about:blank iframe's navigator.credentials is intercepted too (match_about_blank) | PASS |
| C98 | ceiling | dom | Canvas-rendered login (no DOM <input> exists; e.g. Flutter CanvasKit) | PASS |
| S99 | security | entrypoints | Every fill entrypoint refuses look-alike, typosquat, PSL sibling, homograph, downgrade and userinfo pages | PASS |
