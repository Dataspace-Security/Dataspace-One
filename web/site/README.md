# Dataspace One website

The public marketing site for Dataspace One (Dataspace DLP and Patch Management).
Static HTML, CSS and one small script. No build step, no framework, no third-party
requests: fonts, icons and illustrations are in this folder.

## Pages

| URL | File |
| --- | --- |
| `/` | `index.html` |
| `/dlp/` | `dlp/index.html` |
| `/patch-management/` | `patch-management/index.html` |
| `/platform/` | `platform/index.html` |
| `/pricing/` | `pricing/index.html` |
| `/security/` | `security/index.html` |
| `/about/` | `about/index.html` |
| `/contact/` | `contact/index.html` |
| `/docs/` | `docs/index.html` and the articles under `docs/` (user guide, every feature file, every deploy guide, every support runbook). Shared chrome is `site-assets/docs.css` and `site-assets/docs.js`. Regenerate with `python3 web/site/build_docs.py`. |
| not found | `404.html` |

`site-assets/home.css` styles the home page, `site-assets/pages.css` the inner pages. Both carry the
"Ink & Signal" tokens the console uses (`web/console/src/styles.css`). `site-assets/site.js`
handles the light/dark switch (saved per browser), scroll reveals and number counters; the
site reads fully without it.

## How it is served

The site and the console share one address. `deploy/production/Caddyfile` serves this
folder for the marketing pages and for `/` when the visitor is not signed in; everything
else, and `/` for a signed-in visitor, goes to the console. "Log in" and "Start free
trial" link to the console's own `/login` and `/signup`.

Site files live under `/site-assets/` so they never collide with the console's
`/assets/`. A new console route must not reuse a site path (`/dlp`, `/patch-management`,
`/platform`, `/pricing`, `/security`, `/about`, `/contact`, `/docs`).

## Preview

    cd web/site && python3 -m http.server 4321

Paths are root-relative (`/site-assets/...`), so serve this folder as the site root.
"Log in" and "Start free trial" only work behind the real deployment.

## Before going live

1. **Domain.** Canonical URLs, the sitemap and the share tags use
   `https://one.dataspacesecurity.com`, which is an assumption. Set the real one with:

       ./set-domains.sh https://your-domain

2. **Contact form.** It opens the visitor's mail app addressed to
   info@dataspacesecurity.com, with the address also shown under the button. Swap the
   form `action` in `contact/index.html` for a form endpoint when one exists.
3. **Footer legal links** go to the privacy, terms and cookie pages on
   dataspacesecurity.com.
4. **Patch add-on prices** read "On request".
5. The home page shows "Blocked" as a verdict; the product is monitor-only today.

## SEO

Each page has its own title, description, canonical URL, Open Graph and X card tags and
JSON-LD (Organization, WebPage, BreadcrumbList, SoftwareApplication with the hosted plan
prices, and FAQPage where the page has questions). `sitemap.xml`, `robots.txt` and
`llms.txt` sit at the root. One `h1` per page, headings in order, alt text on every image.
