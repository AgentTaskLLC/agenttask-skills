# Creative: what to say, show and hand over

Read this for copy, placement specifications or a new creative test. Working dimensions and visible lengths below are unverified planning estimates recorded on 2026-12-30. For every placement check the current platform documentation and preview before production.

## 1. Find the angles in the brief

Write one opening for each line where the brief has real material. Skip a line rather than invent it.

| From the brief | The opening does this | Bakery example |
|---|---|---|
| Pain | Shows the annoying moment | Three identical supermarket cakes in a row |
| Aspiration | Shows the moment they want | The cake arriving at the table |
| Trigger | Names the moment buying starts | "Birthday coming up next week?" |
| Belief | Corrects something they assume | "Made to order does not mean months ahead" |
| Fear | Answers a worry with evidence | The order photo beside the finished cake |
| Result | Shows the finished job | Collected, boxed, on time |
| Comparison | Is fair about the alternative | "Baking it yourself: an evening. Ordering: three steps" |
| Objection | Answers the last question | "What size cake feeds 14 people?" |

Match the angle to what people know. **Unaware:** start with the moment, not the product. **Aware of the problem:** show another way. **Comparing:** proof, price, and what switching costs them in time, data or habit, and how you reduce it. **Ready:** the last objection and the next step.

For each viable angle write the observed situation, first line or frame, one benefit, evidence the viewer can inspect, one action and the reason to reject the hypothesis. Rank by relevance to this audience, strength of evidence and whether the product can demonstrate it. Pick two contrasting openings for the same promise.

For a software switch, ask what breaks during migration, what must be learned and what must be preserved. Show an actual import preview or reversible trial only where supported. For a service, show what happens after booking and who handles a reschedule. For a shop, show scale, choice and receipt of the real product. The opening is the first thing to test, because everyone sees it and most people see nothing else.

**See what others show.** The platform keeps a public library of running ads. The owner can search it for three to five competitors and note, for each: the opening, the promise, the proof, the format, and how long it has been running. Use it to find what everyone says, so that you can say something else, and which worry nobody answers. An ad that has run for months *may* work; the library does not show results or profit. Never copy text, pictures or ideas that belong to someone.

## 2. Write the copy

- **First sentence:** earns the second one. State the benefit before the text is cut off (working estimate of 125 characters, check the current platform documentation and preview).
- **One offer, one action.** The button and the page say the same thing.
- **Headline:** the offer in plain words, short enough to show in full.
- Write each version for the ear: read it aloud, cut what you would not say.

**Do not write:**

- Anything that suggests you know something private about the viewer: health, weight, money trouble, religion, origin, age, sexuality, family situation. That includes speaking to a group ("Muslims: …", "As a single mum you …", "You people over 50"). "Struggling with debt?" becomes "A monthly plan that shows where money goes".
- False hurry: invented deadlines, "only 3 left" when it is not true.
- Numbers, "best" or "guaranteed" without proof you can show today.
- Before-and-after pictures or promises about a body, looks or income ("lose 10 kg in 4 weeks"). They are often restricted even when true: check the current policy.
- A named competitor unless the comparison is fair, current and provable.

List every factual claim with its proof. No proof, no claim.

## 3. Specify the pictures

| Shape | Where it fits | Make at least |
|---|---|---|
| 9:16 vertical | Stories, Reels | 1080 × 1920 |
| 4:5 portrait | Feed | 1080 × 1350 |
| 1:1 square | Feed, carousel cards | 1080 × 1080 |

These are common working sizes, kept in [creative-limits.json](creative-limits.json) with their date. Check the current platform documentation for file types, file sizes and lengths before production.

- **One focal point**, visible at phone size at arm's length.
- **Vertical video:** keep faces, product and text away from the top (profile name) and the lower part and right side (caption and buttons). Check the preview for each placement.
- **Sound off:** captions on every video; the message must work silent. Use sound as an extra.
- **First two seconds:** movement or the product, not a logo.
- **Length:** 10 to 20 seconds is a sensible first test.
- **Overlay text:** one short line, large, high contrast.
- **Rights:** written permission for people, music, fonts, reviews and customer photos.

### Specify delivery files

Use `image`, `video` or `carousel`. Enter aspect ratios as `shapes` and corresponding pixel dimensions as `file_sizes` (for example `1080x1920`). Supply one size per planned shape. That field measures pixels only. The checker reads metadata and cannot inspect exports, file weight, rights, safe zones or product truth.

| Placement | Production brief | Acceptance check |
|---|---|---|
| Feed | Portrait or square still, or short captioned demonstration. Open on the product in use | Benefit and price remain together when text collapses. Check square fallback crop |
| Stories | Vertical still or short, single-scene clip with one action | Leave top and bottom controls clear. Confirm any card split preserves meaning |
| Reels | Vertical motion, action in opening frame, subtitles above controls | Keep the right edge clear. Watch with sound off and check final frame |
| Carousel | Same shape across cards. First card names the job, later cards show steps, last answers one objection | Each card works independently if order changes. Preview every link and any automatic reordering |

For each placement record **file type, maximum bytes, duration range, safe-zone template, source and date**. Use [creative-limits.json](creative-limits.json) for draft estimates. As internal delivery targets request JPG or PNG up to 5 MB per still and MP4 up to 20 MB per short clip. These are packaging choices. Use the stricter of the production target and the current platform maximum. Have the owner check the current platform documentation per placement and record the actual limit before export. If unknown mark final delivery pending. Do the same for caption format, codec and duration. Keep editable originals and a clean master for recropping.

**Practice storyboard.** For both bakery videos use the same framing of three cake sizes. From 0–2 seconds overlay only the opening from the plan. At 2–6 show the phone size guide, at 6–9 show the price and available collection date and at 9–12 show the boxed cake with the action. Use the same sequence, captions after the opening and offer for both. Require proof for serving sizes and show the five-day notice in a safe area. No invented customer quote.

## 4. Hand over

One block per ad, for whoever makes it:

```text
Ad name:        Objection_WhatSize_Video_v1
Goal:           test the opening; everything after second 2 is the same as Trigger_NextWeek_Video_v1
Opening:        three cake sizes side by side; text "What size cake feeds 14 people?"
Then:           hand picks size, flavour, message on a phone; finished cake; shop front
Text / headline / button: as in the plan
Proof shown:    size guide on the order page
Deliver:        9:16 and 4:5, 12 seconds, captions burned in, no logo in the first two seconds
Keep clear:     top, lower part and right side of the vertical version
Files:          MP4, internal cap 20 MB each. Verify the current placement caps and codec before delivery
Rights:         who appears, what music, who confirmed it
Accept when:    readable without sound on a phone; price matches the page; nothing cut off in preview
```

## 5. Replace before it wears out

Keep one new opening ready. Save the raw measurements, format, date, audience and learning from each version. When the review says an ad is **tiring**, change the opening first and keep the offer, so that you learn whether the message or only the picture was worn. Bring back an old winner after a pause before inventing a new campaign.
