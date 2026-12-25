# WolfGate Local Report Viewer

Read-only browser UI for WolfGate JSON and SARIF 2.1.0 reports. All parsing and history stay in your browser with no network calls (`connect-src 'none'`).

## Usage

1. Generate a report with WolfGate:
   ```bash
   wolfgate scan . --format json --output report.json
   # or
   wolfgate scan . --format sarif --output report.sarif
   ```
2. Compile `viewer.ts` to `viewer.js` using TypeScript:
   ```bash
   tsc viewer/viewer.ts --target es2020 --module es2020 --strict
   ```
3. Serve `viewer/` locally (for example, `python3 -m http.server -d viewer 8080`) and open the URL in a browser.
4. Drag and drop `report.json` or `report.sarif` onto the page, or click **Open report**.

## Security Notes

- The page enforces a strict Content Security Policy that blocks external scripts, styles, and network requests.
- All report strings are inserted with `textContent` instead of `innerHTML`.
- Scan history stores up to 10 reports in `localStorage` and can be cleared from the sidebar.
