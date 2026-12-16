# GCP API Key Tester

A security assessment tool for testing leaked GCP API keys (AIza...).

## Overview

This tool tests GCP API keys against 32 different Google APIs organized into 8 logical categories to determine potential security impact and cost exposure. It's designed for authorized security testing, penetration testing engagements, and demonstrating the severity of leaked API keys.

## Features

- Tests **32 Google APIs** across **8 logical categories**
- Portable across **macOS** and **Linux** (no GNU-only `grep -P` or `bc` dependency)
- Generates security impact reports
- Calculates potential cost impact per API (approximate costs at the time of script completion)
- Identifies API restrictions
- Non-invasive, read-only testing methodology
- Color-coded category headers for clear output
- Detailed remediation recommendations

## Usage

```bash
./gcp-api-key-tester.sh AIzaSy...your_api_key_here
# Optional: include Firebase project ID to also test Firebase Realtime Database
./gcp-api-key-tester.sh AIzaSy...your_api_key_here my-gcp-project
```

---

## APIs Tested

### Category 1: Google Maps Platform (10 APIs)
Geocoding, Reverse Geocoding, Routes API, Directions (Legacy), Places (New), Places (Legacy), Static Maps, Distance Matrix (Legacy), Time Zone, Roads

### Category 2: Google Cloud AI/ML & Gemini (8 APIs)
Translation, Vision, Natural Language, Speech-to-Text, Text-to-Speech, Video Intelligence, Gemini (List Models), Gemini (Generate Content - `gemini-2.5-flash`)

### Category 3: Workspace - LIMITED RISK (Public Resources Only) (3 APIs)
**⚠️ Note:** These APIs only access PUBLIC resources with API keys. However, they still pose risk if organizations have accidentally public sensitive files and an attacker discovers the file/sheet/calendar IDs through other means (URLs in repos, leaked links, Google dorking, etc.).

- **Google Drive API v3** - Can access public files only, but useful for discovering accidentally exposed documents
- **Google Sheets API v4** - Can access public sheets only, but could expose sensitive data left public by mistake
- **Google Calendar API v3** - Can access public calendars only, but could reveal schedules/meetings

### Category 4: YouTube & Media (1 API)
YouTube Data API v3

### Category 5: Firebase & Identity (2 APIs)
Firebase Auth / Identity Toolkit, Firebase Realtime Database (when `FIREBASE_PROJECT_ID` is provided)

### Category 6: Google Cloud Infrastructure (1 API)
Cloud Storage

### Category 7: Search & Discovery (5 APIs)
Books, Custom Search, PageSpeed Insights, Fonts, Safe Browsing

### Category 8: Other Services (2 APIs)
Blogger, Civic Information

---

## Output Example

When you run the script, you'll see output as such:

```
════════════════════════════════════════════════════════════════
GCP API Key Impact Assessment Tool
════════════════════════════════════════════════════════════════

[i] Testing API Key: AIzaSyD...xyz12
[i] Report will be saved to: gcp_api_key_assessment_20251029_143022.txt

════════════════════════════════════════════════════════════════
CATEGORY 1: GOOGLE MAPS PLATFORM (8 APIs)
════════════════════════════════════════════════════════════════

[*] Testing: Google Maps Geocoding API
[✓] VULNERABLE: Google Maps Geocoding API is accessible!

[*] Testing: Google Maps Reverse Geocoding
[✗] Protected: Google Maps Reverse Geocoding not accessible
    → IP restriction in place

...

════════════════════════════════════════════════════════════════
CATEGORY 2: GOOGLE CLOUD AI/ML (7 APIs)
════════════════════════════════════════════════════════════════

[*] Testing: Cloud Translation API
...
```

---

## Report Generated

The script creates a detailed report file: `gcp_api_key_assessment_TIMESTAMP.txt`

**Report includes:**
1. **Executive Summary** - Overall assessment
2. **API Access Results** - Detailed test results per API
3. **Cost Calculations** - Potential daily costs (1M requests)
4. **Impact Assessment** - Security implications
5. **Recommendations** - Immediate actions and long-term measures
6. **Technical Details** - Test methodology and source IP

---

## Understanding Test Results

### ✅ Accessible (Green)
```
[✓] VULNERABLE: Google Maps Geocoding API is accessible!
```
**Meaning:** API key can access this service
**Action:** High priority - revoke and rotate key immediately

### ❌ Protected (Yellow)
```
[✗] Protected: Gmail API not accessible
    → API key invalid for this service
```
**Meaning:** API key cannot access this service (good!)
**Possible Reasons:**
- API not enabled for this key
- IP/referrer restrictions in place
- Service requires OAuth instead of API key

---

## Best Practices

### Before Testing
1. ✅ **Get Authorization** - Only test keys you're authorized to test
2. ✅ **Document Everything** - Keep records of your assessment
3. ✅ **Inform Stakeholders** - Alert relevant parties before testing

---

## Notes & Limitations

### Important Notes
- This tool performs **read-only, non-invasive** testing
- No data is modified or deleted during testing
- Script includes 1-second delays to respect rate limits
- Some tests may trigger quota warnings

### Limitations
- **OAuth APIs:** Some APIs (Gmail, Drive, etc.) typically require OAuth tokens, not just API keys
- **Project IDs:** Firebase tests need project ID to be truly effective
- **Disabled APIs:** Tests will show "not accessible" if API is disabled in the project
- **Rate Limits:** Aggressive testing may hit quota limits

### False Positives
An API showing as "accessible" doesn't always mean data breach:
- Some APIs are read-only by design
- Authorization may still be required for sensitive operations
- API keys have different permission levels

---

## License & Disclaimer

**License:** This tool is for authorized security testing only.

**Disclaimer:**
- Only test API keys you own or have explicit permission to test
- Unauthorized testing may violate terms of service
- Use for defensive security, penetration testing, or research only
- Authors not responsible for misuse

**Use Responsibly.** 🔐

---
