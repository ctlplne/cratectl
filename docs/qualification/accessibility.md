# Accessibility of the console

The console aims at WCAG 2.2, levels A and AA. This page lists every criterion of these
levels, whether it applies, and what checks it. All journeys run in Chromium, Firefox and
WebKit against a real server.

- **Scan**: axe looks at each view and dialog in more than 200 states, with its rules for
  WCAG 2.0 to 2.2, A and AA.
- **Use**: `web/tests/accessibility-use.spec.mjs` goes through every view and every dialog
  that a button opens, with the keyboard alone, at 320 pixels, at a zoom of 200 percent and
  with wider spacing.
- **Names**: every journey finds controls by their role and name, as assistive technology
  does. A control without them cannot be used by a journey either.
- **Styles**: `web/unit/styles.test.mjs` measures contrasts and reads the style sheet.

No person who depends on a screen reader has tried the console yet.

| Criterion | Applies | Checked by |
| --- | --- | --- |
| 1.1.1 Non-text content | Symbols beside words are hidden from assistive technology. There are no images. | Scan |
| 1.2.1 to 1.2.5 Audio and video | No, there is none. | |
| 1.3.1 Information and relationships | Yes | Scan, names |
| 1.3.2 Meaningful sequence | Yes | Use (the order of the focus is the order of the page), styles (nothing changes the order) |
| 1.3.3 Sensory characteristics | Yes. Texts name controls by their words, never by place or color. | Reading |
| 1.3.4 Orientation | Yes | Use (upright and wide windows), styles (nothing locks it) |
| 1.3.5 Purpose of fields | No, the console asks for nothing about the person. | |
| 1.4.1 Use of color | Yes. States have words. | Scan (links in text), names |
| 1.4.2 Audio control | No | |
| 1.4.3 Contrast of text | Yes | Scan |
| 1.4.4 Resizing text | Yes | Use, at 200 percent |
| 1.4.5 Images of text | No | |
| 1.4.10 Reflow | Yes. Tables scroll inside a region of their own, which the criterion allows. | Use, at 320 pixels |
| 1.4.11 Contrast of what is not text | Yes | Styles |
| 1.4.12 Spacing of text | Yes | Use |
| 1.4.13 Content on hover or focus | No, nothing appears that way. | |
| 2.1.1 Keyboard, 2.1.2 No trap | Yes | Use |
| 2.1.4 Single-key shortcuts | No, there are none. | |
| 2.2.1 Time limits | The credential ends at the time that its administrator chose, which is a matter of security. Nothing else ends, and a request that was not confirmed can be repeated. | The operator journey |
| 2.2.2 Moving content | No | |
| 2.3.1 Flashes | No | |
| 2.4.1 Skipping blocks | Yes | The operator journey uses the link to the content |
| 2.4.2 Titles | Yes, each view has its own. | Use |
| 2.4.3 Order of the focus | Yes. A new view begins at its title, unless somebody is in it already, and a dialog gives the focus back. | Use, the operator journey |
| 2.4.4 Purpose of links | Yes | Scan, names |
| 2.4.5 Several ways | Navigation, search and addresses that can be kept | The operator and pagination journeys |
| 2.4.6 Headings and labels | Yes | Scan, names |
| 2.4.7 Visible focus | Yes | Use, styles |
| 2.4.11 Focus not covered | Yes | Use |
| 2.5.1 Gestures, 2.5.4 Motion, 2.5.7 Dragging | No, a click or a key does everything. | |
| 2.5.2 Cancelling a click | Yes. Buttons act when the pointer is released. | The browser's own controls |
| 2.5.3 Label in the name | Yes | Names |
| 2.5.8 Size of targets | Yes | Scan |
| 3.1.1 Language, 3.1.2 Parts | The page is in English and says so. | Scan |
| 3.2.1 On focus, 3.2.2 On input | Nothing changes when the focus moves. The choice of a repository changes the list below it and keeps the focus. | Use, the pagination journey |
| 3.2.3, 3.2.4 Consistency | Every view has the same navigation and the same words. | Use |
| 3.2.6 Consistent help | No, there is no help page in the console. | |
| 3.3.1 Errors, 3.3.3 Suggestions | Each error says what was wrong and what to do next. | The operator journey, recovery journeys |
| 3.3.2 Labels | Yes | Scan |
| 3.3.4 Preventing errors | Changes that cannot be undone show a preview and ask. | The journeys for retention, purges, holds and repair |
| 3.3.7 Asking twice | The console keeps what somebody typed when a request fails. | The operator journey |
| 3.3.8 Signing in | A credential is pasted or read from a file, or a passkey is used. Nothing has to be remembered or solved. | The operator journey |
| 4.1.2 Name, role, value | Yes | Scan, names |
| 4.1.3 Status messages | Yes, results and errors are announced. | Scan, names |
