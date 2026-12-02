# MEMO INTEL 4.0

A responsive public-source research and defensive-analysis web application.

## Run locally

- Windows: double-click `start_windows.bat`
- macOS/Linux: run `./start_linux_mac.sh`
- Or run `python3 server.py`
- Open `http://127.0.0.1:8765`

Python 3.9+; backend uses the Python standard library. The UI loads ExifReader and libphonenumber-js from jsDelivr, and Google Fonts. An internet connection is required for those libraries and for external lookups.

## Included features

- Username and social-platform public search links (not account verification)
- Phone-number format, country and numbering-plan lookup only (no subscriber identity or live location)
- Public IP geolocation for the requesting browser/server
- DNS, RDAP, certificate-transparency, TLS, HTTP-header, redirect and Wayback lookups
- Discord Snowflake timestamp decoding
- Local file hashes, signature detection, PDF metadata, image metadata and log review
- Static suspicious-file triage for suspected XWorm samples; the sample is never executed
- Local text utilities: Base64, URL encoding, JSON, regex, SHA-256 and timestamps
- Arabic, English, Russian, Chinese, Japanese, Spanish, French and German UI
- Midnight, Cyber and Light appearance settings
- Responsive layout and card-based results with localized empty states

## Public deployment

This package is deployment-ready, but it is not publicly hosted yet. To make it available to everyone, deploy it to a Python web host (Render configuration is included) or run the Dockerfile on a host with a public HTTPS domain. Configure the service to use the provided `PORT` environment variable. After deployment, test `/health`, HTTPS, mobile layout and each external API from the deployed host.

## Important limitations

- Username search opens public search pages. It does not claim that a profile exists unless a source independently confirms it; usernames are not proof of identity.
- Phone lookup does not identify a subscriber, reveal their address, or track their location.
- IP geolocation is approximate and cannot identify a home or street.
- XWorm functionality is limited to static inspection of a user-selected file (metadata, hashes and simple string indicators). It does not execute malware, provide RAT functions, or control devices.
- Remote-control features are not included. Any legitimate remote-support system should require explicit consent, authentication and encrypted sessions.
- No software can be guaranteed defect-free. Test integrations and rate limits on the final hosting provider before public release.
