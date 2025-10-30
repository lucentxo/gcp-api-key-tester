#!/bin/bash

# GCP API Key Impact Assessment Tool
# Tests a leaked GCP API key (AIza...) to demonstrate security impact
# Author: Security Assessment
# Usage: ./gcp-api-key-tester.sh <API_KEY>

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Check if API key is provided
if [ -z "$1" ]; then
    echo -e "${RED}[!] Usage: $0 <GCP_API_KEY>${NC}"
    echo -e "${YELLOW}[i] Example: $0 AIzaSyD...${NC}"
    exit 1
fi

API_KEY="$1"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
REPORT_FILE="gcp_api_key_assessment_${TIMESTAMP}.txt"

# Validate API key format
if [[ ! $API_KEY =~ ^AIza[0-9A-Za-z_-]{35}$ ]]; then
    echo -e "${YELLOW}[!] Warning: API key doesn't match expected pattern (AIza... ~39 chars)${NC}"
    echo -e "${YELLOW}[i] Continuing anyway...${NC}"
fi

echo -e "${BLUE}╔════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║        GCP API Key Impact Assessment Tool                     ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}[i] Testing API Key: ${API_KEY:0:10}...${API_KEY: -5}${NC}"
echo -e "${YELLOW}[i] Report will be saved to: $REPORT_FILE${NC}"
echo ""

# Initialize report
cat > "$REPORT_FILE" << EOF
═══════════════════════════════════════════════════════════════
    GCP API KEY SECURITY IMPACT ASSESSMENT REPORT
═══════════════════════════════════════════════════════════════

Assessment Date: $(date)
API Key (partial): ${API_KEY:0:10}...${API_KEY: -5}

═══════════════════════════════════════════════════════════════
EXECUTIVE SUMMARY
═══════════════════════════════════════════════════════════════

This assessment tested a leaked GCP API key against multiple Google
Cloud Platform and Google APIs to determine potential security impact.

═══════════════════════════════════════════════════════════════
API ACCESS TESTING RESULTS
═══════════════════════════════════════════════════════════════

EOF

# Counters
TOTAL_TESTS=0
SUCCESSFUL_ACCESS=0

# Function to test API and log results
test_api() {
    local api_name="$1"
    local curl_cmd="$2"
    local success_pattern="$3"
    local cost_per_request="$4"
    local description="$5"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    echo -e "${BLUE}[*] Testing: $api_name${NC}"

    # Execute curl command with timeout
    response=$(eval "$curl_cmd" 2>&1 || echo "ERROR")
    http_code=$(echo "$response" | tail -n 1)

    # Check for success
    if echo "$response" | grep -q "$success_pattern"; then
        echo -e "${GREEN}[✓] VULNERABLE: $api_name is accessible!${NC}"
        SUCCESSFUL_ACCESS=$((SUCCESSFUL_ACCESS + 1))

        cat >> "$REPORT_FILE" << EOF
[✓] $api_name - ACCESSIBLE
    Description: $description
    Cost per request: \$$cost_per_request
    Potential daily cost (1M requests): \$$(echo "$cost_per_request * 1000000" | bc)

    Sample Response:
$(echo "$response" | head -n 10 | sed 's/^/    /')

EOF
    else
        echo -e "${YELLOW}[✗] Protected: $api_name not accessible${NC}"

        # Check if it's an error due to restrictions or invalid key
        if echo "$response" | grep -qi "API key not valid"; then
            echo -e "${YELLOW}    → API key invalid for this service${NC}"
        elif echo "$response" | grep -qi "quota\|limit"; then
            echo -e "${YELLOW}    → Quota or rate limit hit${NC}"
        elif echo "$response" | grep -qi "disabled"; then
            echo -e "${YELLOW}    → API not enabled for this key${NC}"
        elif echo "$response" | grep -qi "IP address"; then
            echo -e "${YELLOW}    → IP restriction in place${NC}"
        elif echo "$response" | grep -qi "referer\|referrer"; then
            echo -e "${YELLOW}    → Referrer restriction in place${NC}"
        fi

        # Extract error message from JSON response (multiple formats supported)

        # Flatten JSON to single line for easier parsing
        response_flat=$(echo "$response" | tr -d '\n' | tr -s ' ')

        # Try 1: Standard "message" field
        error_message=$(echo "$response_flat" | grep -oP '"message"\s*:\s*"\K[^"]+' | head -n 1)

        # Try 2: Maps API "error_message" field
        if [ -z "$error_message" ]; then
            error_message=$(echo "$response_flat" | grep -oP '"error_message"\s*:\s*"\K[^"]+' | head -n 1)
        fi

        # Try 3: Maps API "errorMessage" field (Time Zone API uses this)
        if [ -z "$error_message" ]; then
            error_message=$(echo "$response_flat" | grep -oP '"errorMessage"\s*:\s*"\K[^"]+' | head -n 1)
        fi

        # Try 4: Nested error object - flatten makes this work (Firestore/Analytics)
        if [ -z "$error_message" ]; then
            error_message=$(echo "$response_flat" | grep -oP '"error"\s*:\s*\{[^}]*"message"\s*:\s*"\K[^"]+' | head -n 1)
        fi

        # Try 5: Maps API "status" field for simple errors
        if [ -z "$error_message" ]; then
            status=$(echo "$response_flat" | grep -oP '"status"\s*:\s*"\K[^"]+' | head -n 1)
            if [ -n "$status" ] && [ "$status" != "OK" ]; then
                error_message="API returned status: $status"
            fi
        fi

        # Try 6: Fallback to sed for compatibility (on flattened response)
        if [ -z "$error_message" ]; then
            error_message=$(echo "$response_flat" | sed -n 's/.*"message"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
        fi

        # Try 7: HTTP status parsing (for APIs that return only HTTP headers like Static Maps)
        if [ -z "$error_message" ] && echo "$response" | grep -q "^HTTP/"; then
            http_status=$(echo "$response" | grep -oP 'HTTP/[0-9.]+ \K[0-9]+ .*' | head -n 1)
            if [ -n "$http_status" ]; then
                error_message="HTTP Error: $http_status"
            fi
        fi

        # Try 8: Final fallback
        if [ -z "$error_message" ]; then
            error_message="Unknown error - API not accessible"
        fi

        cat >> "$REPORT_FILE" << EOF
[✗] $api_name - NOT ACCESSIBLE
    Reason: $error_message

EOF
    fi
    echo ""
}

echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}Starting API Tests...${NC}"
echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
echo ""

# ════════════════════════════════════════════════════════════════
# API TESTS SECTION
# ════════════════════════════════════════════════════════════════
# Tests are organized into 8 logical categories for better readability
# and easier maintenance. Each category is clearly marked below.
# ════════════════════════════════════════════════════════════════

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 1: GOOGLE MAPS PLATFORM (8 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 1: Google Maps Geocoding API
test_api \
    "Google Maps Geocoding API" \
    "curl -s 'https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre+Parkway,+Mountain+View,+CA&key=$API_KEY'" \
    '"status" : "OK"' \
    "0.005" \
    "Converts addresses to geographic coordinates. Can be used to exhaust quota and rack up costs."

# Test 2: Geocoding API (reverse)
test_api \
    "Google Maps Reverse Geocoding" \
    "curl -s 'https://maps.googleapis.com/maps/api/geocode/json?latlng=40.714224,-73.961452&key=$API_KEY'" \
    '"status" : "OK"' \
    "0.005" \
    "Converts coordinates to addresses."

# Test 3: Google Maps Directions API
test_api \
    "Google Maps Directions API" \
    "curl -s 'https://maps.googleapis.com/maps/api/directions/json?origin=San+Francisco,CA&destination=Los+Angeles,CA&key=$API_KEY'" \
    '"status" : "OK"' \
    "0.005" \
    "Provides routing information. Premium feature that can incur significant costs."

# Test 4: Google Maps Places API
test_api \
    "Google Maps Places API" \
    "curl -s 'https://maps.googleapis.com/maps/api/place/nearbysearch/json?location=37.4224764,-122.0842499&radius=1000&key=$API_KEY'" \
    '"status" : "OK"' \
    "0.032" \
    "Searches for places. Higher cost per request."

# Test 5: Google Static Maps API
test_api \
    "Google Static Maps API" \
    "curl -s -I 'https://maps.googleapis.com/maps/api/staticmap?center=Brooklyn+Bridge,New+York,NY&zoom=13&size=600x300&key=$API_KEY' | grep 'HTTP/'" \
    "200 OK" \
    "0.002" \
    "Generates static map images. Can rack up bandwidth costs."

# Test 6: Distance Matrix API
test_api \
    "Distance Matrix API" \
    "curl -s 'https://maps.googleapis.com/maps/api/distancematrix/json?origins=Seattle,WA&destinations=San+Francisco,CA&key=$API_KEY'" \
    '"status" : "OK"' \
    "0.005" \
    "Calculates travel distance and time between locations."

# Test 7: Time Zone API
test_api \
    "Time Zone API" \
    "curl -s 'https://maps.googleapis.com/maps/api/timezone/json?location=39.6034810,-119.6822510&timestamp=1331161200&key=$API_KEY'" \
    '"status": "OK"' \
    "0.005" \
    "Provides time zone information for coordinates."

# Test 8: Roads API
test_api \
    "Roads API" \
    "curl -s 'https://roads.googleapis.com/v1/nearestRoads?points=60.170880,24.942795|60.170879,24.942796&key=$API_KEY'" \
    '"snappedPoints"' \
    "0.01" \
    "Snaps GPS coordinates to roads. Higher cost per request."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 2: GOOGLE CLOUD AI/ML (7 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 9: Cloud Translation API
test_api \
    "Cloud Translation API" \
    "curl -s -X POST 'https://translation.googleapis.com/language/translate/v2?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"q\": \"Hello World\", \"target\": \"es\"}'" \
    '"translatedText"' \
    "0.00002" \
    "Text translation service. Cost per character translated."

# Test 10: Cloud Vision API
test_api \
    "Cloud Vision API" \
    "curl -s -X POST 'https://vision.googleapis.com/v1/images:annotate?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"requests\":[{\"image\":{\"source\":{\"imageUri\":\"https://cloud.google.com/vision/docs/images/bicycle_example.jpg\"}},\"features\":[{\"type\":\"LABEL_DETECTION\"}]}]}'" \
    '"labelAnnotations"' \
    "0.0015" \
    "Image analysis and OCR. Can be used for expensive image processing."

# Test 11: Cloud Natural Language API
test_api \
    "Cloud Natural Language API" \
    "curl -s -X POST 'https://language.googleapis.com/v1/documents:analyzeSentiment?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"document\":{\"type\":\"PLAIN_TEXT\",\"content\":\"Google Cloud Platform is great\"}}'" \
    '"documentSentiment"' \
    "0.001" \
    "Text analysis and sentiment detection."

# Test 12: Cloud Speech-to-Text API
test_api \
    "Cloud Speech-to-Text API" \
    "curl -s -X POST 'https://speech.googleapis.com/v1/speech:recognize?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"config\":{\"encoding\":\"LINEAR16\",\"sampleRateHertz\":16000,\"languageCode\":\"en-US\"},\"audio\":{\"uri\":\"gs://cloud-samples-tests/speech/brooklyn.flac\"}}'" \
    '"results"' \
    "0.006" \
    "Converts audio to text. Expensive per minute of audio."

# Test 13: Cloud Text-to-Speech API
test_api \
    "Cloud Text-to-Speech API" \
    "curl -s -X POST 'https://texttospeech.googleapis.com/v1/text:synthesize?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"input\":{\"text\":\"Hello\"},\"voice\":{\"languageCode\":\"en-US\"},\"audioConfig\":{\"audioEncoding\":\"MP3\"}}'" \
    '"audioContent"' \
    "0.000004" \
    "Converts text to speech audio. Cost per character."

# Test 14: Cloud Video Intelligence API
test_api \
    "Cloud Video Intelligence API" \
    "curl -s -X POST 'https://videointelligence.googleapis.com/v1/videos:annotate?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"inputUri\":\"gs://cloud-samples-data/video/cat.mp4\",\"features\":[\"LABEL_DETECTION\"]}'" \
    '"name": "projects/' \
    "0.10" \
    "Video analysis and annotation. Very expensive per minute of video."

# Test 15: Gemini API (Vertex AI)
test_api \
    "Gemini API (Vertex AI)" \
    "curl -s -X POST 'https://generativelanguage.googleapis.com/v1beta/models/gemini-pro:generateContent?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"contents\":[{\"parts\":[{\"text\":\"Hello\"}]}]}'" \
    '"candidates"\|"content"' \
    "0.00025" \
    "Access to Gemini AI model. Can be used to generate content and rack up AI inference costs. Expensive for large-scale abuse."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 3: WORKSPACE - LIMITED RISK (PUBLIC RESOURCES ONLY) (3 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "${YELLOW}[!] Note: These APIs only access PUBLIC resources with API keys.${NC}"
echo -e "${YELLOW}[!] Risk: Can access accidentally public files if IDs are discovered.${NC}"
echo ""

# Test 16: Google Drive API v3 (Public Files Only)
test_api \
    "Google Drive API v3 (Public Files Only)" \
    "curl -s 'https://www.googleapis.com/drive/v3/files?key=$API_KEY&pageSize=1&fields=files(id,name)'" \
    '"files":' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC files. Risk: accidentally public sensitive files."

# Test 17: Google Sheets API v4 (Public Sheets Only)
test_api \
    "Google Sheets API v4 (Public Sheets Only)" \
    "curl -s 'https://sheets.googleapis.com/v4/spreadsheets/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms?key=$API_KEY'" \
    '"spreadsheetId":' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC sheets. Risk: accidentally public sensitive data."

# Test 18: Google Calendar API v3 (Public Calendars Only)
test_api \
    "Google Calendar API v3 (Public Calendars Only)" \
    "curl -s 'https://www.googleapis.com/calendar/v3/calendars/en.usa%23holiday%40group.v.calendar.google.com/events?key=$API_KEY&maxResults=1'" \
    '"kind": "calendar#events"' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC calendars. Risk: accidentally public schedules."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 4: YOUTUBE & MEDIA (1 API)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 19: YouTube Data API v3
test_api \
    "YouTube Data API v3" \
    "curl -s 'https://www.googleapis.com/youtube/v3/search?part=snippet&q=test&maxResults=1&key=$API_KEY'" \
    '"kind": "youtube#searchListResponse"' \
    "0.00001" \
    "Access to YouTube data. Can expose channel information and analytics."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 5: FIREBASE & DATABASES (2 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 20: Firebase Realtime Database
test_api \
    "Firebase Realtime Database" \
    "curl -s 'https://PROJECT-ID.firebaseio.com/.json?auth=$API_KEY'" \
    '"error"' \
    "0.0" \
    "Firebase database access. Requires project ID but can expose entire database."

# Test 21: Firebase Installations API
test_api \
    "Firebase Installations API" \
    "curl -s -X POST 'https://firebaseinstallations.googleapis.com/v1/projects/test-project/installations?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"appId\":\"1:123456789:android:abcdef\"}'" \
    '"name"\|"fid"' \
    "0.0" \
    "Firebase Installations management. Can create/manage app installations and potentially track devices."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 6: GOOGLE CLOUD INFRASTRUCTURE (1 API)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 22: Cloud Storage JSON API
test_api \
    "Cloud Storage JSON API" \
    "curl -s 'https://storage.googleapis.com/storage/v1/b?project=test&key=$API_KEY'" \
    '"kind": "storage#buckets"' \
    "0.0" \
    "List storage buckets. Can expose stored files and data."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 7: SEARCH & DISCOVERY (5 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 23: Google Books API
test_api \
    "Google Books API" \
    "curl -s 'https://www.googleapis.com/books/v1/volumes?q=security&key=$API_KEY'" \
    '"kind": "books#volumes"' \
    "0.0" \
    "Search and access book information. Usually free but can expose project info."

# Test 24: Google Custom Search API
test_api \
    "Custom Search API" \
    "curl -s 'https://www.googleapis.com/customsearch/v1?q=test&cx=017576662512468239146:omuauf_lfve&key=$API_KEY'" \
    '"kind": "customsearch#search"' \
    "0.005" \
    "Custom search engine queries. Paid per query."

# Test 25: PageSpeed Insights API
test_api \
    "PageSpeed Insights API" \
    "curl -s 'https://www.googleapis.com/pagespeedonline/v5/runPagespeed?url=https://example.com&key=$API_KEY'" \
    '"lighthouseResult"' \
    "0.0" \
    "Website performance analysis. Free but can be abused for quota exhaustion."

# Test 26: Google Fonts API
test_api \
    "Google Fonts API" \
    "curl -s 'https://www.googleapis.com/webfonts/v1/webfonts?key=$API_KEY'" \
    '"kind": "webfonts#webfontList"' \
    "0.0" \
    "List available fonts. Free but confirms key validity."

# Test 27: Google Safe Browsing API
test_api \
    "Safe Browsing API v4" \
    "curl -s -X POST 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"client\":{\"clientId\":\"test\",\"clientVersion\":\"1.0\"},\"threatInfo\":{\"threatTypes\":[\"MALWARE\"],\"platformTypes\":[\"ANY_PLATFORM\"],\"threatEntryTypes\":[\"URL\"],\"threatEntries\":[{\"url\":\"http://malware.testing.google.test/testing/malware/\"}]}}'" \
    '"matches"' \
    "0.0000001" \
    "Check URLs against Google's malware database."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 8: OTHER SERVICES (2 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 28: Blogger API v3
test_api \
    "Blogger API v3" \
    "curl -s 'https://www.googleapis.com/blogger/v3/users/self?key=$API_KEY'" \
    '"kind": "blogger#user"' \
    "0.0" \
    "Access to blogger posts and profile."

# Test 29: Civic Information API
test_api \
    "Civic Information API" \
    "curl -s 'https://www.googleapis.com/civicinfo/v2/representatives?address=1600%20Amphitheatre%20Parkway&key=$API_KEY'" \
    '"offices"' \
    "0.0" \
    "Political representative information. Free but confirms key validity."

echo -e "${BLUE}Generating Impact Report...${NC}"
echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Generate summary
cat >> "$REPORT_FILE" << EOF

═══════════════════════════════════════════════════════════════
IMPACT ASSESSMENT SUMMARY
═══════════════════════════════════════════════════════════════

Total APIs Tested: $TOTAL_TESTS
Accessible APIs: $SUCCESSFUL_ACCESS

═══════════════════════════════════════════════════════════════
POTENTIAL IMPACT
═══════════════════════════════════════════════════════════════

If $SUCCESSFUL_ACCESS API(s) are accessible, an attacker could:

1. COST IMPACT
   - Exhaust API quotas causing service disruption
   - Rack up significant charges through API abuse
   - Potential cost per day: Varies by API usage patterns

2. DATA EXPOSURE
   - Access data associated with the project
   - Extract sensitive information from API responses
   - Potentially access Firebase/Firestore data

3. REPUTATION DAMAGE
   - Use APIs for malicious purposes under your account
   - Abuse quota to disrupt legitimate services

4. COMPLIANCE RISK
   - Unauthorized access to customer data
   - Potential GDPR/privacy violations

═══════════════════════════════════════════════════════════════
RECOMMENDATIONS
═══════════════════════════════════════════════════════════════

IMMEDIATE ACTIONS:
1. ✓ Revoke the compromised API key immediately
2. ✓ Generate a new API key with proper restrictions
3. ✓ Review audit logs for unauthorized usage
4. ✓ Implement API key restrictions

LONG-TERM SECURITY MEASURES:
1. ✓ Never commit API keys to source control
2. ✓ Use environment variables for sensitive credentials
3. ✓ Implement key rotation policies
4. ✓ Monitor API usage for anomalies
5. ✓ Use Cloud Secret Manager for production keys
6. ✓ Set up billing alerts and quotas
7. ✓ Enable Cloud Audit Logs

═══════════════════════════════════════════════════════════════
TECHNICAL DETAILS
═══════════════════════════════════════════════════════════════

Assessment Tool: GCP API Key Tester 1.0
Testing Source IP: $(curl -s ifconfig.me 2>/dev/null || echo "Unknown")
Assessment Duration: Automated scan
Methodology: Non-invasive API endpoint testing

═══════════════════════════════════════════════════════════════
END OF REPORT
═══════════════════════════════════════════════════════════════
EOF

# Display summary
echo -e "${BLUE}╔════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                    ASSESSMENT COMPLETE                         ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Total APIs Tested: ${BLUE}$TOTAL_TESTS${NC}"
if [ $SUCCESSFUL_ACCESS -gt 0 ]; then
    echo -e "Accessible APIs: ${RED}$SUCCESSFUL_ACCESS${NC}"
else
    echo -e "Accessible APIs: ${GREEN}$SUCCESSFUL_ACCESS${NC}"
fi
echo ""
echo -e "${GREEN}[✓] Full report saved to: $REPORT_FILE${NC}"
echo ""

if [ $SUCCESSFUL_ACCESS -gt 0 ]; then
    echo -e "${RED}[!] WARNING: This API key provides access to $SUCCESSFUL_ACCESS Google API(s)!${NC}"
    echo -e "${RED}[!] Immediate action required: Revoke this key and rotate credentials${NC}"
    echo ""
    echo -e "${YELLOW}[i] Next steps:${NC}"
    echo -e "${YELLOW}    1. Go to: https://console.cloud.google.com/apis/credentials${NC}"
    echo -e "${YELLOW}    2. Delete the compromised key${NC}"
    echo -e "${YELLOW}    3. Review audit logs for unauthorized usage${NC}"
    echo -e "${YELLOW}    4. Generate new key with proper restrictions${NC}"
else
    echo -e "${GREEN}[✓] Good news: This API key appears to be restricted or invalid${NC}"
    echo -e "${YELLOW}[i] However, still recommend rotating as a precaution${NC}"
fi

echo ""
echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
