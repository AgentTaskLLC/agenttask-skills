# Setting up: account, events, link tags, catalogue

Read this before the first campaign, when payment or access changes, or when measurement is missing. These setup notes are from general knowledge on 2026-12-30. The owner does every step; you explain, and never ask for passwords, card details or codes. Menus and names change: check the current platform documentation while doing it.

## 1. The account, in this order

1. **Business ownership.** Check for an existing business portfolio and outstanding restrictions before creating one. The owner uses an authentic individual login to manage business assets. Give a trusted backup administrator recovery access, assign other people only what they need and require two-step login. Never share credentials or create a workaround for a restriction.
2. **Public identity.** Connect the correct Page and Instagram profile where applicable. Complete contact routes, real business information, profile images and a working destination. Verify that whoever builds ads has permission to use both the identity and the ad account. Preview which name will appear to customers.
3. **Ad account** inside the business account. Decide these before the first ad, because they are hard or impossible to change later, and a change can mean starting a new account without its history:

| Choice | Choose |
|---|---|
| Currency | The one the business keeps its books in |
| Time zone | The one the shop works in: "a day" in every report follows it |
| Legal name, address, tax number | Exactly as on invoices |
| Who owns it | The business. Give an agency access, never ownership |

4. **Payment method** and a backup, entered by the owner. Agree a spending limit for the account, if the platform offers one.
5. **Domain** confirmed as belonging to the business, if the platform asks for it.
6. **Event tracking** installed and tested, see below. Then one small campaign to find problems cheaply.

Write down who did what and when. Record the account's currency, time zone and attribution setting in the brief's `tracking` section.

**Install the data source.** In the business's events area find the existing website dataset and pixel before creating a new one. Assign the correct ad account and owner. Have the site administrator install the base pixel through one approved integration or the site template under consent controls. Inspect the source identifier and verify one base event on each intended page, including single-page navigation. Connect a server event source only if the business can maintain its consent handling, matching and deduplication. Check the domain, diagnostics, recent timestamps and event permissions from the campaign's account.

## 2. Which events to record

Record the steps on the way to money, in order. Only the one marked **main** is what the campaign optimises for. Use the platform's standard event for each step where one exists, because its own names feed the reports.

| Step | Shop | Enquiry form | Subscription or trial |
|---|---|---|---|
| Interested | `ViewContent` on product | `ViewContent` on service | `ViewContent` on pricing |
| Started | `AddToCart` after addition | Form start, custom if needed | `CompleteRegistration` at completed registration |
| Nearly done | `InitiateCheckout` | Optional appointment selection | `StartTrial` on active trial |
| Main outcome | **`Purchase`** on paid order | **`Lead`** after successful submission | **`Subscribe`** on first paid activation, or **`Purchase`** if measuring the first invoice |
| Quality, later | Refund or cancellation | Enquiry became a customer | Still paying after the second period |

- Send value and currency with the order or payment. For an enquiry, send a value only if the business can defend it (share that buys × what a sale leaves).
- Send numeric `value` and a three-letter `currency` on each purchase or paid activation. Match the same gross or net basis as the brief. Store the order reference for internal reconciliation. On a browser and server pair, use matching event names and the same unique event ID for that one occurrence on both sources. Preserve it for retries and give the next order a new ID. An order number in the receipt alone does not deduplicate events. Check the current platform documentation for supported fields and deduplication.
- If the main event is rare, optimising for the step before gives more signal and weaker buyers. Say so, and set a date to go back.
- The quality row often happens outside the site. Compare it by hand every week if it cannot be sent back.
- Keep names, emails, health information, payment credentials and private details out of tags, URLs and event parameters. Do not send sensitive events. The owner reviews what is legally permitted.

**Pass or hold.** Have the owner use the platform's test events view and a test checkout on mobile and desktop. Record time, source, expected event, actual count, currency, value and outcome. Test consent accepted and declined against the approved policy. Cancel payment, submit an invalid form and refresh a receipt. None should generate another success. Complete two distinct test orders. Inspect the paired browser and server events and confirm each order counts once. Check errors, redirects to external checkout and whether the campaign can select the intended event. Remove test data from business reporting. Pause setup if purchase counts, currency, permissions or domain are wrong.

For hosted forms, test a submission, delivery to the business, response time and consent record. Verify that a valid lead reaches the person responsible. For app outcomes, verify the app event source and post-install action. Website tracking alone cannot confirm either path.

## 3. Link tags

Tags on every ad link let the shop's own analytics name the ad, independently of the platform.

| Tag | Put in | Example |
|---|---|---|
| `utm_source` | The platform | `meta` |
| `utm_medium` | The kind of traffic | `paid_social` |
| `utm_campaign` | Campaign name | `sales_cakes_jan` |
| `utm_term` | Ad set name | `bristol_broad` |
| `utm_content` | Ad name | `objection_whatsize_video_v1` |

Rules: lower case, no spaces, one spelling, the same names as in the plan. Names change and IDs do not, so add the campaign, ad set and ad IDs if the platform can fill them in by itself. Never put anything about a person in a tag. Click each finished ad's preview and check that the page opens, the tags survive any redirect, and the visit appears in the analytics.

For example, append `?utm_source=meta&utm_medium=paid_social&utm_campaign=sales_cakes_jan&utm_term=bristol_broad&utm_content=objection_whatsize_video_v1`. Use `&` if a query string already exists. Confirm the destination and recorded tags with the site owner.

Compare paid orders by `utm_content` with results by ad over the same mature dates. Match currency, time zone and result definition. View credit, attribution windows, consent and cross-device visits can explain gaps. Inspect a sudden change in the gap before attributing the difference to creative.

## 4. Catalogue and automated shopping campaigns

They show products from a product list to people the system picks, and leave few choices to you.

| Consider it when | Wait when |
|---|---|
| Many products, with stock and prices kept up to date automatically | A handful of products, or made to order: ordinary ads explain them better |
| Purchase events are tested and carry the product number from the list | Product numbers on the site and in the list differ |
| There is a steady record of orders | There is no record yet: you could not tell why it works or fails |

For a catalogue test, connect the current feed to the business, advertising account and event source. Match `content_ids` in view, cart and purchase events to the exact item or variant IDs. Review rejected items and exclude unavailable products. Choose a product set by margin or use case, preview a multi-item ad and confirm each deep link opens the right variant. Assign an owner and refresh schedule for feed errors.

Before starting, check a small sample of products by hand for title, price, stock, picture and link; leave out items with thin margins or poor stock; set a limit or a separate report for existing customers, or the campaign may mostly find people who would have bought anyway. Compare it with the ordinary campaign over the same weeks on orders from *new* customers and on margin, not only on return. It cannot tell you which message worked, so keep one ordinary campaign for learning.
