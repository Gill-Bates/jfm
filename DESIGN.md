# Design

## 1 Scope, status and normative language

Status: Draft. The GUI partially implements the contract; remaining requirements and evidence gaps are in 11.3. Updated 2026-12-25.

This contract governs the JFM management web UI: `app/manager/templates/**` and `app/manager/static/**`, and every future UI route. It covers the sign-in pages (`auth.html`, `login.html`, `claim.html`), the shell (`base.html`, `shell.html`), the management pages, the setup wizard, the dialogs and the toasts. A change to a shared rule or component updates this document and its owning check in the same change.

The visual language (palette, typography, background, elevation, motion) follows the portal at <https://suncatcher.nrw/>, measured on 2026-12-24. Values only are taken over; its logo, images, texts and font files are not. That portal has a dark theme only, so JFM's light theme is derived here.

### 1.1 Normative language

| Word | Meaning |
| --- | --- |
| MUST, MUST NOT | A verifiable requirement. It names a check, or states why it cannot be automated. |
| SHOULD, SHOULD NOT | The default. A deviation needs a reason in the change that deviates. |
| MAY | A permitted variation. |

- **DC-NORM-1** Every numbered `DC-*` rule and every row of a rule table is binding. A rule written as a plain statement is a MUST. Unnumbered text is rationale.
- **DC-NORM-2** Rule IDs are stable. A test, a code comment or a later change references the ID. An ID is never reused.
- **DC-NORM-3** A numeric requirement states unit, scope and measurement condition.

### 1.2 Verification status

| State | Meaning |
| --- | --- |
| Gate | A check in CI fails on a violation: `npm run lint`, `npm run test:browser`, `pytest tests/management`. |
| Planned | The check is named here and does not exist yet. |
| Documented | Review only. |

A rule MUST NOT be described as protected unless its check is a Gate. Section 11.1 maps rules to checks.

## 2 Precedence and exceptions

- **DC-PREC-1** When rules conflict, the higher level wins: (1) repository instructions, security boundaries and accessibility requirements; (2) product decisions (3.2); (3) tokens and shell (4, 5); (4) component contracts (6); (5) implementation, tests and comments, which are evidence and not norms.
- **DC-EXC-1** An exception is a row here with ID, scope, rationale, owner and the test that proves it. A row without a test does not take effect.

| ID | Exception to | Scope | Rationale | Owner | Test |
| --- | --- | --- | --- | --- | --- |
| (none) | | | | | |

## 3 Principles and product decisions

### 3.1 Principles

- **DC-PRIN-1** One token system (section 4), server-rendered HTML, hand-written scripts, and visible text next to colour.
- **DC-PRIN-2** Colour MUST NOT be the only carrier of status, selection or direction.
- **DC-PRIN-3** Decoration (background layer, glow, motion) MUST NOT compete with status information or lower contrast below 7.2.
- **DC-PRIN-4** One primary action per form. A destructive action is never the primary one.
- **DC-PRIN-5** User-visible text is short, concrete English. The mono caps style is applied by CSS; the markup keeps normal casing.

### 3.2 Product decisions

| ID | Decision |
| --- | --- |
| DC-PD-1 | Three theme choices: System, Light, Dark (`data-theme` on `<html>`, stored as `jfm-theme`). Dark is the reference look. |
| DC-PD-2 | The accent is cyan: `#22D3EE` on dark, the darkened `#0E6A84` on light. |
| DC-PD-3 | Fonts, scripts and styles are served by the manager itself. No external origin, inline script, inline style or `style` attribute. |
| DC-PD-4 | No frontend framework and no build step. |
| DC-PD-5 | Assets are addressed through `asset()`, which appends the content hash. |
| DC-PD-6 | Navigation is the left sidebar; at 48rem and below it is a top block with a Menu button. |
| DC-PD-7 | The mark is JFM's own "J" tile and the name "JFM". No logo of the reference portal. |

### 3.3 Extension rules

- **DC-EXT-1** Reuse an existing `ui-*` or `app-*` component before adding one. A page MUST NOT redefine the palette or the look of a shared component.
- **DC-EXT-2** A visual change MUST NOT change routes, element IDs, `data-*` hooks, accessible names or keyboard support.
- **DC-EXT-3** An interactive component defines each applicable state: default, hover, focus, active, disabled, busy, error.

## 4 Design tokens

### 4.1 Token rules

- **DC-TOK-1** Tokens are custom properties in `static/css/tokens.css`, layer `tokens`. A theme-dependent colour is one `light-dark()` pair.
- **DC-TOK-2** A hex colour appears only in `tokens.css`. `rgb()`, `hsl()` and named colours appear nowhere; translucency is `color-mix(in srgb, …)`. Gate: Stylelint.
- **DC-TOK-3** Components read semantic tokens. Font family, font size, radius, spacing, shadow and z-index come from tokens. Gate: Stylelint.
- **DC-TOK-4** `--color-action-primary-bg` carries `--color-action-primary-fg`. White MUST NOT be placed on the dark cyan (1.8:1).
- **DC-TOK-5** `--color-divider` is decoration only. A boundary needed to recognise a control uses `--color-border` (3:1, WCAG 1.4.11).

### 4.2 Colour

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `--color-canvas` | `#0B1017` | `#F3F7FA` | Page background under the backdrop (5.2) |
| `--color-chrome` | `#080C10` | `#FFFFFF` | Sidebar, top bar, footer |
| `--color-surface` | `#080C10` | `#FFFFFF` | Cards, auth card, dialogs |
| `--color-field` | `#0C1117` | `#FFFFFF` | Inputs, toasts' inner areas, code blocks |
| `--color-surface-muted` | `#111820` | `#EAF1F5` | Secondary button, hover, active navigation |
| `--color-surface-pressed` | `#18222C` | `#DCE7ED` | Button hover, pressed |
| `--color-divider` | `#16202A` | `#D5E1E8` | Lines and card separators |
| `--color-border` | `#6B7F99` | `#64748B` | Control boundaries |
| `--color-text` | `#FFFFFF` | `#0B1017` | Text |
| `--color-text-muted` | `#9CA3AF` | `#4B5563` | Secondary text, hints, footer |
| `--color-accent` | `#22D3EE` | `#0E6A84` | Links, card titles, active markers |
| `--color-action-primary-bg` | `#22D3EE` | `#0E6A84` | Primary button, brand mark |
| `--color-action-primary-fg` | `#001F26` | `#FFFFFF` | Text on it |
| `--color-action-primary-hover-bg` | `#67E8F9` | `#155E75` | Primary hover |
| `--color-action-primary-active-bg` | `#A5F3FC` | `#164E63` | Primary pressed |
| `--color-focus` | `#22D3EE` | `#0E6A84` | Focus outline |
| `--color-success-fg` | `#22D3EE` | `#0E6A84` | Success |
| `--color-warning-fg` | `#FBBF24` | `#7C5300` | Warning |
| `--color-danger-fg` | `#F87171` | `#B91C1C` | Danger, errors |
| `--color-info-fg` | `#A9CFFA` | `#20558E` | Information |
| `--color-neutral-fg` | `#C3CAD5` | `#3F4958` | Unknown, inactive |
| `--color-success-bg` | `#0C282F` | `#E7F0F3` | Tint: 14% (dark) or 10% (light) of the text colour on the surface |
| `--color-warning-bg` | `#2A2513` | `#F2EEE6` | As above |
| `--color-danger-bg` | `#2A1A1E` | `#F8E8E8` | As above |
| `--color-info-bg` | `#1F2731` | `#E9EEF4` | As above |
| `--color-neutral-bg` | `#22272C` | `#ECEDEE` | As above |
| `--color-backdrop` | black 73% | `#020617` 60% | Behind a modal dialog |
| `--color-glow-strong` | `#22D3EE` 11% | `#0E7490` 5% | Backdrop, first glow |
| `--color-glow-soft` | `#22D3EE` 4% | `#0E7490` 2% | Backdrop, second glow |
| `--color-grid-line` | `#FFFFFF` 2.4% | `#0B1017` 3.5% | Backdrop grid |

The disabled tokens stay aliases of the neutral pair and `--color-border`. The former `--color-sidebar*` tokens become the chrome, text and surface tokens. `--color-shell-ambient` and `--color-notification-*` are unused and are removed.

Source values changed for contrast or for the light theme:

| Source value | Measured | JFM value |
| --- | --- | --- |
| Input border `#223042` | 1.20 to 1.47:1, fails 3:1 | `#6B7F99`: 3.9 to 4.8:1 on the solid surfaces |
| Glow 13% and 5% | `#F87171` text 4.26:1 and grid overlap, fails 4.5:1 | 11% and 4%: 4.6:1 |
| Disabled as `opacity: .45` | Contrast depends on what is behind | Solid disabled tokens |
| Cyan `#22D3EE` on a light ground | 1.81:1 | `#0E6A84`: 6.15:1 on white |

### 4.3 Typography

| Token | Value | Use |
| --- | --- | --- |
| `--font-sans` | `"IBM Plex Sans", system-ui, sans-serif` | Body, controls |
| `--font-display` | `var(--font-sans)` | `h1`, `h3`, dialog titles, large figures |
| `--font-mono` | `ui-monospace, "SFMono-Regular", Consolas, monospace` | `h2` card titles, status badges, table heads, `code` |
| `--font-size-page-title` | `1.5rem` | `h1`, weight 500 |
| `--font-size-section-title` | `1.25rem` | Dialog title |
| `--font-size-card-title` | `1rem` | `h3` |
| `--font-size-body` | `0.875rem` | Body; inputs use `--font-size-input` |
| `--font-size-input` | `1rem` | Inputs (no iOS zoom) |
| `--font-size-label` | `0.8125rem` | Labels, buttons, hints, footer |
| `--font-size-caps` | `0.75rem` | Mono caps: `h2`, badges; letter-spacing `0.08em` |
| `--font-weight-*` | 400, 500, 600, 700 | Unchanged |
| `--line-height-*` | body 1.45, heading 1.3, tight 1.35 | |

Body text uses `font-variant-numeric: tabular-nums`. No text is smaller than `0.75rem`; the source's 11 px labels are not taken over.

No further font (owner, 2026-12-24): only the IBM Plex Sans already shipped under `static/vendor/ibm-plex-sans/` with its `LICENSE`; monospace is the system font.

### 4.4 Spacing, shape, elevation, motion

| Token | Value | Use |
| --- | --- | --- |
| `--space-1` … `--space-7` | 0.25, 0.5, 0.75, 1, 1.5, 2, 3rem | Unchanged |
| `--card-padding` | `--space-5`; `--space-4` at 48rem and below | |
| `--grid-gap` | `--space-4` | |
| `--radius-sm` | `0.375rem` | Checkbox, small chips |
| `--radius-md` | `0.5rem` | Controls, buttons, toasts |
| `--radius-lg` | `0.75rem` | Cards, dialogs |
| `--radius-pill` | `999px` | Badges |
| `--control-height`, `--target-min` | `2.75rem` | All pointers; the source's 36 px buttons are not taken over |
| `--content-max-width` | `85rem` | |
| `--shadow-panel` | `0 8px 28px`, black 40% (dark), `#0B1017` 8% (light) | Cards, chrome |
| `--shadow-overlay` | `0 8px 28px`, black 100% (dark), 25% (light) | Toasts |
| `--shadow-modal` | `0 0 0 1px var(--color-border), 0 24px 64px` black 60% | Dialogs |
| `--z-backdrop` | `-1` | Background layer |
| `--motion-fast` | `120ms ease-out` | Hover colour and background |
| `--motion-progress` | `300ms cubic-bezier(.2,0,0,1)` | Meters |

- **DC-ELEV-1** Cards are separated by surface and shadow. On dark they carry no border; on light they keep a `--color-divider` border. Forced colours always draw a border.

## 5 Shell, background and scrolling

### 5.1 Shell

- **DC-SHELL-1** Management pages use the skip link, `.app-shell` (sidebar `16rem`, main column), `.app-topbar`, `main#main-content.page-content` and `.app-footer`. Sign-in pages use `.auth-shell` with one `.auth-card`.
- **DC-SHELL-5** "Signed in as" and the account name sit at the bottom of the sidebar (owner, 2026-12-25); at 48rem and
  below they follow the open menu.
- **DC-SHELL-6** Every menu entry has a decorative Material Icon (vendored, Apache-2.0, `aria-hidden`); menu text is
  `--font-size-input` at weight medium (owner, 2026-12-25).
- **DC-SHELL-7** Theme and Log out in the top bar are bordered `.ui-button`s with a decorative icon and a text label (owner,
  2026-12-25); the theme icon follows the choice.
- **DC-SHELL-8** Sign-in pages centre header and card vertically in the viewport; a taller form starts at the top and scrolls
  (owner, 2026-12-25).
- **DC-SHELL-9** The page content, `--content-max-width` wide, is centred in the main column (owner, 2026-12-25).
- **DC-SHELL-10** The footer links to the project on GitHub with the GitHub mark (inline SVG, `currentColor`) and the word
  "GitHub" (owner, 2026-12-25); it opens in a new tab.
- **DC-SHELL-11** The sidebar spans the full height; the footer sits under the main column only. The password page opens
  from the key button beside "Signed in as", not from the menu. A new own password is entered twice (owner, 2026-12-25).
- **DC-SHELL-2** Sidebar, top bar and footer use `--color-chrome` with `--shadow-panel`; the content area is transparent so the backdrop shows.
- **DC-SHELL-3** Above 48rem the shell fills `100dvh`; `.page-content` and `.app-sidebar` scroll, and scroll regions do not nest. At 48rem and below the document scrolls.
- **DC-SHELL-4** Every page has exactly one `h1`.

### 5.2 Background

The backdrop is pure CSS, no image and no SVG: one fixed `body::before` covering the viewport, painted from top to bottom as

1. radial glow, `--color-glow-strong` at `26% 48%`, fading out at 66%;
2. radial glow, `--color-glow-soft` at `50% 0%`, gone at 45%;
3. vertical grid lines, 1 px `--color-grid-line`, every 24 px;
4. horizontal grid lines, the same;
5. `--color-canvas`.

At 48rem and below the glows move to `50% 22%` and `50% 78%`, with unchanged colours.

- **DC-BG-1** `html` carries `--color-canvas` and `body` has no background, otherwise the body paints over the layer.
- **DC-BG-2** The layer is `position: fixed` with `--z-backdrop` and `pointer-events: none`. `background-attachment: fixed` is not used (iOS).
- **DC-BG-3** It is removed under `forced-colors: active` and in print.
- **DC-BG-4** It is static. No animation.

## 6 Components

### 6.1 Navigation and header

- **DC-NAV-1** The skip link is the first focusable element and becomes visible on focus.
- **DC-NAV-2** `.app-nav` links are `--target-min` high, muted text; hover is `--color-text` on `--color-surface-muted`. The current link has `aria-current="page"`, `--color-text`, weight 600 and a 2 px `--color-accent` bar at its start edge.
- **DC-NAV-3** `.app-brand-mark` is a `--radius-md` tile in the primary pair. "JFM" uses `--font-display`.

### 6.2 Cards, grids, lists

- **DC-CARD-1** `.ui-card` and `.auth-card`: surface, `--radius-lg`, `--card-padding`, elevation per DC-ELEV-1. `.ui-grid` uses `minmax(min(100%, 16rem), 1fr)` columns.
- **DC-CARD-2** A card title `h2` is mono caps in `--color-accent`. On a sign-in card the `h1` is display type in `--color-text`.
- **DC-LIST-1** `.ui-record-list` and `.ui-service-list` separate entries with `--color-divider`. A record's `h3` is display type.
- **DC-TABS-1** Settings cards are grouped in tabs (General, Web access) below the current values, with two cards per row, one at 48rem and
  below, and one Save button per tab that stores only changed values; arrow keys move between tabs, the choice survives a reload, without script all cards show (owner, 2026-12-25).
- **DC-LIST-3** The users page lists accounts in `.ui-table` inside `.ui-table-scroll`; adding one is a dialog opened by a
  large primary "Add user" button (owner, 2026-12-25).
- **DC-LIST-2** `dl`, `.ui-dns` and `code` blocks use `--font-mono` for values that are copied (DNS records, host names, keys); long values wrap and never widen the page.

### 6.3 Buttons and fields

| Variant | Look | Use |
| --- | --- | --- |
| `.ui-button` | `--color-surface-muted`, `--color-border`, hover `--color-surface-pressed` | Secondary |
| `.ui-button-primary` | Primary pair, weight 600, no visible border | One per form |
| `.ui-button-ghost` | Transparent, no border | Top bar actions |
| `:disabled` | Disabled tokens, `cursor: not-allowed` | |
| `[aria-busy="true"]` | `cursor: progress`, pending text | |

- **DC-FORM-1** Every field has a visible label in `--color-text-muted` at `--font-size-label`, above the control. A placeholder never replaces it. Hints use `small`.
- **DC-FORM-2** `.ui-input` (input, select, textarea): `--color-field`, `--color-border`, `--radius-md`, `--control-height`, `--font-size-input`.
- **DC-FORM-3** Checkboxes and radios use `accent-color: var(--color-accent)`, are `1.25rem` large, and their label row is `--target-min` high. `fieldset` has no frame of its own; `legend` is styled like a label.
- **DC-FORM-4** An invalid field has `aria-invalid="true"`, a `--color-danger-fg` border and a text message.

### 6.4 Status, alerts, toasts, dialogs

- **DC-STATE-1** `.ui-status` is a mono caps pill with the status word and a leading shape: success a circle, warning a diamond, danger a square, neutral a ring. The shape is the second cue next to the word.
- **DC-STATE-2** `.ui-alert` is a tint with its foreground colour and a 1 px `currentcolor` border; errors use `role="alert"`.
- **DC-TOAST-1** `.ui-toast` uses `--color-surface-muted`, `--shadow-overlay`, `--radius-md`; `.ui-notification-{success,info,warning,error}` adds a 4 px start border in the matching foreground colour. Each toast has a title or text naming the outcome. Errors and warnings stay until closed; the others close after 6 s.
- **DC-TOAST-2** Above 48rem toasts are fixed above the footer. Below, they are in the flow and cover no control.
- **DC-MODAL-1** `.ui-dialog` is an opaque surface with `--shadow-modal` over `--color-backdrop`, opened as a modal; the cancel button has initial focus and Escape closes it.

## 7 Responsive behaviour and accessibility

### 7.1 Responsive

- **DC-BP-1** One breakpoint: 48rem. Grids otherwise wrap by `auto-fit`. Media queries use `rem`. Gate: Stylelint.
- **DC-BP-2** No horizontal page scroll at 320 x 256 CSS px (400% zoom of 1280 px).
- **DC-BP-3** Heights tied to the viewport use `dvh`.
- **DC-BP-4** With `viewport-fit=cover` in the viewport meta tag, chrome, content and toasts add `env(safe-area-inset-*)` to their padding. Both are one change.
- **DC-BP-5** iOS-specific behaviour (keyboard, safe areas, input zoom, momentum scrolling) is reported as unverified until run on a device or the iOS Simulator.

### 7.2 Accessibility

Target: WCAG 2.2 AA.

- **DC-A11Y-1** Text reaches 4.5:1, large text and control boundaries and focus indicators 3:1, in both themes.
- **DC-A11Y-2** `:focus-visible` draws `3px solid var(--color-focus)` with `3px` offset. No component removes it.
- **DC-A11Y-3** `axe` reports no violation on any page in both themes at 1440 and 375 px.
- **DC-A11Y-4** Pointer targets are at least `--target-min`.

Measured ratios (sRGB, WCAG formula). "Backdrop" is the worst case: both glows and both grid lines on one pixel.

| Foreground | Dark: backdrop / surface / muted / pressed | Light: backdrop / surface / muted / pressed |
| --- | --- | --- |
| `--color-text` | 12.7 / 19.6 / 17.9 / 16.1 | 14.1 / 19.1 / 16.7 / 15.2 |
| `--color-text-muted` | 5.0 / 7.7 / 7.0 / 6.3 | 5.6 / 7.6 / 6.6 / 6.0 |
| `--color-accent`, success, focus | 7.0 / 10.9 / 9.9 / 8.9 | 4.5 / 6.2 / 5.4 / 4.9 |
| `--color-warning-fg` | 7.6 / 11.8 / 10.7 / 9.7 | 5.0 / 6.8 / 6.0 / 5.4 |
| `--color-danger-fg` | 4.6 / 7.1 / 6.5 / 5.8 | 4.8 / 6.5 / 5.7 / 5.1 |
| `--color-border` (3:1) | 3.1 / 4.8 / 4.4 / 3.9 | 3.5 / 4.8 / 4.2 / 3.8 |

The light backdrop value of the accent (4.54:1) has the least reserve: a stronger light glow or grid fails DC-A11Y-1.

| Pair | Dark | Light |
| --- | --- | --- |
| Primary button, default / hover / pressed | 9.5 / 11.8 / 13.8 | 6.2 / 7.3 / 9.1 |
| Status success, warning, danger on its tint | 8.5 / 9.2 / 6.0 | 5.3 / 5.9 / 5.5 |
| Status info, neutral on its tint | 9.3 / 9.1 | 6.5 / 7.8 |

### 7.3 Motion and forced colours

- **DC-MOTION-1** Under `prefers-reduced-motion: reduce` animations and transitions are off.
- **DC-MOTION-2** Under `forced-colors: active` no state depends on background or shadow alone: cards, toasts, the current navigation link, status shapes and buttons keep a border or system colour, and focus uses `Highlight`.

## 8 Content and loading

- **DC-LOAD-1** The theme is applied before first paint (`theme.js` in `head`).
- **DC-LOAD-2** `meta name="theme-color"` matches `--color-chrome` for each theme.
- **DC-LOAD-3** An unknown or stale observation is shown as such, never as success.

## 9 Statistics: hero cards, charts, rankings

Not built yet. All values come from the long-term metric store and from nowhere else: no live log parsing, no engine query, no browser-side accumulation.

### 9.1 Unknown is not zero

- **DC-DATA-1** A missing bucket is `null` in the data and a gap in the chart (`spanGaps: false`). It is never `0`, never interpolated. `0` means a measured zero.
- **DC-DATA-2** Unknown value: "Unknown" (hero card), or an empty state with a sentence instead of the canvas ("No data for this period" or "Statistics unavailable"). Stale data names its observation time.
- **DC-DATA-3** A total or share over a period with gaps says that it is incomplete.

### 9.2 Chart tokens

Series are told apart by colour, line dash and point shape, always in this order; bars and legend entries also by text.

| Token | Dark | Light | Contrast on surface (dark / light) | Dash | Point |
| --- | --- | --- | --- | --- | --- |
| `--chart-series-1` | `#22D3EE` | `#0E6A84` | 10.9 / 6.2 | solid | circle |
| `--chart-series-2` | `#FBBF24` | `#92610A` | 11.8 / 5.3 | `6 4` | rect |
| `--chart-series-3` | `#A78BFA` | `#6D28D9` | 7.2 / 7.1 | `2 3` | triangle |
| `--chart-series-4` | `#34D399` | `#047857` | 10.2 / 5.5 | `10 4 2 4` | rectRot |
| `--chart-series-5` | `#F472B6` | `#BE185D` | 7.4 / 6.0 | `12 6` | crossRot |
| `--chart-series-other` | `#94A3B8` | `#64748B` | 7.7 / 4.8 | `1 4` | line |

| Token | Value | Use |
| --- | --- | --- |
| `--chart-grid` | `var(--color-divider)` | Grid lines (decoration) |
| `--chart-axis` | `var(--color-border)` | Baseline and axis line, 3:1 |
| `--chart-tick` | `var(--color-text-muted)` | Ticks, axis titles, legend |
| `--chart-tooltip-bg` / `-fg` / `-border` | `--color-surface-pressed` / `--color-text` / `--color-border` | Tooltip |
| `--chart-fill-alpha` | `14%` | Area fill, by `color-mix` with transparent |

### 9.3 Rules

- **DC-HERO-1** A hero card is a `.ui-card` with title (`h2`), one value in `--font-display` at `1.75rem` with its unit, the period in words, and optionally a sparkline. A trend is shown as sign or arrow plus text, not by colour. A sparkline is decorative (`aria-hidden`) because the value and period are text.
- **DC-CHART-1** Charts use Chart.js 4.6.4 (MIT; latest upstream release on 2026-12-24), its unmodified `chart.umd.min.js` vendored under `static/vendor/chartjs/` with `LICENSE`, served locally. No CDN. An update checks the upstream release.
- **DC-CHART-2** Scripts read colours from the tokens with `getComputedStyle` and update the chart when the theme changes. No colour literal in a script.
- **DC-CHART-3** At most five series plus "Other". Each chart has a legend (if more than one series), axis units, and a text summary (latest, minimum, maximum, gaps) linked with `aria-describedby`; the values are also available as a table. The canvas has `role="img"` and a name.
- **DC-CHART-4** `responsive: true`, `maintainAspectRatio: false` in a box of fixed height; point and tick density follow the container width. `animation: false` under reduced motion. Tooltip: `mode: "index"`, `intersect: false`; nothing is available by hover only.
- **DC-RANK-1** Rankings (top senders, countries, ASN) are tables with a caption naming the period: position, name, count, share, and a share bar that is decorative. Sorted by count, at most 10 rows plus "Other". Unknown country or ASN is its own row "Unknown", never dropped or merged into another.
- **DC-RANK-2** A country shows its flag (`4 x 3`, `1.5rem` wide, `alt=""`) next to the country name; the flag alone never names it. No code or a failed load shows a neutral globe mark. Flags come from the package `gillbates-country-flags` (currently bundles `flag-icons` 7.3.2), served locally by the manager; JFM vendors no flag files, and a newer flag set is a package update. Country and ASN lookup is `gillbates-geoip`. Only a validated two-letter code builds a URL.
- **DC-RANK-3** Sender names and ASN names are untrusted: inserted with `textContent`, truncated visually with the full text reachable.

### 9.4 What to take from WireBuddy

WireBuddy is MPL-2.0; a ported file keeps its header and states its origin.

| Source (`app/static/js/`) | Port | Do not take |
| --- | --- | --- |
| `dashboard_traffic_shared.js` | Colour cache read from CSS, number formatting, `setChartSummary`, `describeSeries` | Hard-coded colours |
| `traffic.js` | Container-width render profile, "Other" aggregation, country and ASN table renderers, loading, empty and error sections | `Number(value \|\| 0)` (turns unknown into zero), peer filter, fixed `peerColors` |
| `dashboard.js` | Line chart options, theme update, flag element, sparkline drawing | `spanGaps: true`, speedtest, map, gauges, sparkline animation |
| `core/flags.js` | Validated flag URL | External HTTPS base URL |
| `dashboard_widgets.js` | Nothing: the widget registry is `app/manager/dashboard.py`, modelled on rct-manager | |

## 10 Feature notes

The setup wizard keeps one card per step with the step number in its title. The dashboard is a grid of widgets, each a card with title, status pill and one explaining sentence (10.1).

### 10.1 Dashboard widgets

- **DC-WIDGET-1** Every dashboard block is a widget on a 12-column grid (vendored Gridstack). `app/manager/dashboard.py` holds the widget ids, the default places and the bounds; a saved layout with an unknown or repeated id or outside the bounds is refused. The layout is stored per account.
- **DC-WIDGET-2** Dragging and resizing work only after "Edit dashboard"; "Done" saves. "Edit Widgets" adds and removes widgets. Labeled move and resize buttons provide a keyboard alternative without numeric position fields. "Reset layout" restores defaults in the draft; Escape cancels the entire edit without saving.
- **DC-WIDGET-3** The chosen height is a minimum: a tile grows to its content. DOM order follows the grid's reading order.
- **DC-WIDGET-4** At 48rem and below, and without JavaScript, the widgets are a list without dragging; the dialog then offers only shown or hidden.

## 11 Checks and open requirements

### 11.1 Rule-to-check map

| Rules | State | Check |
| --- | --- | --- |
| DC-TOK-2, DC-TOK-3 (except colour role), DC-BP-1 | Gate | `npm run lint:css` (`stylelint.config.mjs`) |
| DC-PD-3 (markup) | Gate | `tests/management/test_gui.py` (no `<style>`, `style=`, handler or inline script; no external URL on authentication pages only). The wizard retains its certificate-authority terms link; local-only assets are a separate contract. |
| DC-PD-5, public asset list | Gate | `tests/management/test_gui.py` |
| DC-A11Y-3, DC-BP-2 | Gate | `tests/management/browser/gui.spec.mjs` (`everyLook`), on the pages it visits |
| DC-PD-1, DC-NAV-1, DC-PD-6 | Gate | `gui.spec.mjs` keyboard test |
| DC-A11Y-1 token pairs, 4.2 values equal `tokens.css` | Gate | `tests/management/test_design_tokens.py`: literal palette/overlay expectations and conservative sRGB overlap; not rendered pixel or full WCAG evidence |
| Typography, card padding, DC-BG-3, DC-STATE-1, DC-TOAST-1/2, DC-BP-4, DC-LOAD-2 | Gate | Targeted phase-two computed-style cases in `gui.spec.mjs`; Chromium only, synthetic insets, no iOS device claim |
| DC-BG-1, DC-SHELL-3, DC-A11Y-2, DC-MOTION-2, DC-A11Y-4 in full | Planned | Full computed-style coverage in `gui.spec.mjs`; narrow phase-two assertions do not prove every page/control |
| Chart token contrast (9.2) | Planned | `tests/management/test_design_tokens.py` |
| All other rules | Documented | Review |

`axe` does not measure text over a gradient, so conservative backdrop contrast rests on the token test, not on a rendered-pixel measurement.

### 11.2 Change procedure

Change the token or rule here and in code in one change, run `npm run lint`, `uv run --no-sync pytest tests/management` and `npm run test:browser` (through `tools/run-limited.sh`), and record screenshots of both themes with `JFM_SCREENSHOTS` set to a directory outside the repository.

### 11.3 Implementation and open requirements

- Palette, chrome, fields, accent, conservative glow/grid strengths, elevation, card borders/radii, chrome shadows, current-link bar and static backdrop were already implemented. Phase two preserves them.
- Phase two implements shared body/title/label/input and mono typography, 85rem content width, compact card padding, mobile glow positioning/fade, native fields and label rows, status shapes, toast-kind borders and list separators. Targeted Python and Chromium checks pass; implementation is not full acceptance.
- `viewport-fit=cover`, safe-area padding and synchronized `theme-color` are implemented. Nonzero device insets, iOS keyboard, focus zoom and Safari scrolling remain unverified; Chromium cannot prove them. Print and forced-colours backdrop removal remain implemented.
- Stylelint now cites DC-TOK-2/3 and DC-BP-1 and rejects whole-value token bypasses and breakpoints other than 48rem. Owning negative tests pass. A 320px/200%-text regression was corrected by allowing the existing topbar and footer to wrap, without adding breakpoints or relaxing tests.
- Choice boxes and focus outline/offset match DC-FORM-3 and DC-A11Y-2: 1.25rem and 3px respectively. Earlier implementation instructions that selected smaller values were corrected without weakening these requirements.
- Section 9 remains future work in full: no statistics page, metric store access, Chart.js or flags exist in the GUI. Chart checks remain planned, not passed.
- Full all-page GUI acceptance, independent review, approved pixel-baseline comparisons and the remaining planned checks in 11.1 are not proven by this bounded slice.
