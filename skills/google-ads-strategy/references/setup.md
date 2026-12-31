# Build and verify a Search campaign

Read this for a first account, a rebuild, an unreliable conversion signal or a final check before launch. The owner works in the advertising interface. Setting names and availability are unverified working notes from 2026-12-30. Always check the current platform documentation for account, conversion and campaign settings.

## Set ownership and boundaries first

1. Locate the existing business account and billing profile before creating anything. Check ownership, business verification, account status and policy notices. Give named staff the access they need, keep a recovery administrator and require two-step sign-in. The business retains control if an agency leaves.
2. Confirm legal entity, invoice country, currency and time zone with finance before saving. These can be difficult to change. Agree on the media cap, taxes, payment coverage, a backup contact and who can stop delivery. Never put billing details in the plan.
3. Use a draft or paused campaign while building. Decline automatic publication or extra campaign types in a guided flow. Inventory existing shared budgets, exclusions, account assets, conversion defaults, auto-applied recommendations and tracking templates. Record what should carry over.

## Follow one outcome from click to books

Write a measurement record for each event. Include source, trigger, count rule, value basis, currency, deduplication key, use in bidding, expected lag and person responsible.

| Business | Bid signal | Observe separately | Reconcile against |
|---|---|---|---|
| Store | Confirmed payment with actual order revenue and currency. Count distinct paid orders | Product view, basket, checkout | Order ledger net of tests, cancellations and refunds |
| Software | First paid activation, or a qualified trial with a measured paid conversion rate | Sign-up, first use, upgrades | New paid customers by trial cohort |
| Services | Successful enquiry or qualified call, generally one lead per interaction | Button taps and short calls | Valid bookings and later closed sales |

1. In conversion settings choose one source for the main outcome. Use the website event or an imported analytics event. Importing both as primary can double credit. Mark earlier events secondary for observation. Inspect the actual campaign's included goals, especially inherited or custom goals. In the plan record `primary_conversion` and `observe_only`.
2. Have the site owner install the base tag on applicable pages under the approved consent settings. Fire the conversion event only on confirmed success, with the correct action identifier. Prevent repeat firing on reload, retry or back navigation. Use a stable transaction ID per paid order. Send dynamic numeric value and currency. Confirm refund adjustments and exclude test activity before using revenue bidding.
3. Enable supported click tagging. Preserve the click identifier through redirects and hosted checkout. For an independent trail use stable, nonpersonal codes such as `utm_source=google&utm_medium=cpc&utm_campaign=gb_cakes&utm_content=birthday_a`. Confirm the final destination in preview and the analytics record. Avoid putting raw search terms in URLs.
4. For offline leads, retain a permitted click reference with the enquiry in the business's own system. Return the qualification or sale with its true time, currency, value and stable identifier via the owner's supported import. Reconcile accepted, rejected and duplicate records. Keep raw leads secondary when qualification becomes primary. For calls, distinguish a tap from a connected qualified conversation and verify staffed hours.
5. For enhanced matching, document lawful use, disclosure, consent and retention first. Use the platform's supported first-party matching flow. Hashing alone does not grant permission. Never ask for customer data. Note any measurement change on the timeline.

**Acceptance test.** On mobile and desktop, test consent granted and refused, valid and failed checkout or form, a refresh and a second distinct sale. Use preview and tag diagnostics. Check event destination, value, currency and single counting against test receipts. Test a cross-domain path if applicable. Verify denied-consent behavior against the approved policy. A test event proves firing only. After real delivery, reconcile mature primary conversions by order date, attribution window, time zone and refunds. If counts diverge suddenly, inspect releases, consent and duplication before changing bids.

## Build sheet in interface order

| Level | Owner sets | Verify in the saved draft |
|---|---|---|
| Campaign | Search, relevant goal, bidding strategy, start and end dates, daily budget, network scope | Avoid silently expanding to display. Isolate search partners for a measurable test if offered |
| Serving | Service area and exclusions, location presence setting, actual customer languages, local schedule | People outside the area should be excluded where required. Check location reports later. Staff call assets during opening hours |
| Audience | Observation for learning unless a restricted audience is the point | Targeting can remove eligible searchers. Verify inherited restrictions and special categories |
| Ad group | One message, exact or phrase keywords, destination and scoped negatives | Check real buying examples survive. Use separate campaigns for hard budget boundaries |
| Ad | Final URL, display paths, headlines and descriptions | Preview short combinations, required disclosures and tracking across devices |
| Assets | Useful extra pages, callouts, snippets and eligible local or phone assets | Inspect account-level inheritance. Disable unwanted generated text, URL expansion and automatic edits where available |
| Approval | Review changes against the plan, remaining cap and test evidence | Clear disapprovals through correction or official review. Owner signs off and starts only when someone can supervise |

**First checks.** On the first staffed day confirm approval, actual destinations, charges, geography and initial query relevance. No impressions calls for checking eligibility, dates, billing, location, volume and bids in that order. Do not buy reach by removing service boundaries. Save a dated copy of the settings and use [pacing](pacing.md) and [the recurring review](review-guide.md).
