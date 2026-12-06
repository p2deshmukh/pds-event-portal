# PDs' Event Invitation and Registration Portal

Live web portal hosted on **GitHub Pages**:
**https://p2deshmukh.github.io/pds-event-portal/**

## Key Features
- **Welcome Home & Animated Walkthrough**: Includes a 24-second interactive 4-step **Watch How to Use** guide accessible directly from the header beside **Dark Mode**, plus a dedicated **About** page detailing the portal's mission and community empowerment commitment.
- **User Account Portal**: Sign In, Sign Up, and Forgot Password with salted SHA-256 authentication.
- **My Events Workspace & Event Data Manager**: Create events, configure custom registration forms, choose **Option 1 (Event Card & Participant Pass Theme)** or **Option 2 (Custom Background Photo)** (mandatory), and select from 7 **Participant Pass Animation Styles** (`Classic` + `P1`–`P6`) with live mini-pass preview.
- **Collectible Digital Pass & Duplicate Protection**: Generates scannable QR entry passes with `"Gender"` normalization, `720 × 1060` high-resolution PNG pass download, returning participant QR Pass lookup, and strict duplicate mobile/email registration prevention per event.
- **Event QR Code & Role Selection (`?event=EVT-xxx`)**: Scanning an event's QR code opens **"Are you? 1. Participant | 2. Organizer"** locked strictly to that event, keeping the portal header static on all management views while showcasing full event branding on the Participant Registration view.
- **Dedicated Organizer Check-In Desk**: PIN-authenticated camera QR scanner (`BarcodeDetector` + `jsQR` + photo upload) and Acknowledgement Number check-in confirmation desk scoped strictly to the selected event.
- **Auto-Freeze & Exports**: Concluded events automatically become read-only while preserving summary views, PDF exports, and CSV downloads.
- **Light & Dark Mode + Mobile-First UX**: Responsive across Desktop, Tablet, and Mobile (`Home | User | Admin | About` bottom bar).

## Deployment Files
- `index.html` — Complete, self-contained production bundle for GitHub Pages (zero private Google Sheet IDs exposed).
- `portal-engine.js` — Standalone JSON-RPC transport & offline demo engine (also inlined into `index.html`).
- `.nojekyll` — Disables Jekyll processing on GitHub Pages.
- Backend script: `Code.gs` (deploy as a Google Apps Script Web App with **Execute as: Me** and **Who has access: Anyone**).

## Updating Live Deployments
1. **GitHub Pages**: Push `index.html`, `portal-engine.js`, `.nojekyll`, and `README.md` to the `main` branch of `p2deshmukh/pds-event-portal`.
2. **Google Apps Script Backend**: Paste the latest `Code.gs` into your Apps Script project, save, and click **Deploy → Manage deployments → Edit (pencil) → Version: New version → Deploy**.

---
*All the Rights are reserved with Mr. Prashant Deshmukh, and part of the income from this portal will be used in community empowerment through Tapi Yuva Krida Evm Samajik Vikas Samiti.*
