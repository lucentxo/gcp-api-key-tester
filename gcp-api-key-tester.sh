#!/bin/bash

# GCP API Key Impact Assessment Tool
# Tests a leaked GCP API key (AIza...) to demonstrate security impact
# Author: Security Assessment
# Usage: ./gcp-api-key-tester.sh <API_KEY> [FIREBASE_PROJECT_ID]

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
    echo -e "${RED}[!] Usage: $0 <GCP_API_KEY> [FIREBASE_PROJECT_ID]${NC}"
    echo -e "${YELLOW}[i] Example: $0 AIzaSyD...${NC}"
    echo -e "${YELLOW}[i] Example with Firebase Project ID: $0 AIzaSyD... my-gcp-project${NC}"
    exit 1
fi

API_KEY="$1"
PROJECT_ID="${2:-}"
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
if [ -n "$PROJECT_ID" ]; then
    echo -e "${YELLOW}[i] Firebase Project ID: $PROJECT_ID${NC}"
fi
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

# Portable JSON string field extractor (works on macOS BSD and Linux GNU)
extract_json_field() {
    local json="$1"
    local field="$2"
    echo "$json" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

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
    local response
    response=$(eval "$curl_cmd" 2>&1 || echo "ERROR")

    # Check for success using POSIX ERE (portable across macOS and Linux)
    if echo "$response" | grep -Eq "$success_pattern"; then
        echo -e "${GREEN}[✓] VULNERABLE: $api_name is accessible!${NC}"
        SUCCESSFUL_ACCESS=$((SUCCESSFUL_ACCESS + 1))

        local daily_cost
        daily_cost=$(awk -v c="$cost_per_request" 'BEGIN {printf "%.2f", c * 1000000}')

        cat >> "$REPORT_FILE" << EOF
[✓] $api_name - ACCESSIBLE
    Description: $description
    Cost per request: \$$cost_per_request
    Potential daily cost (1M requests): \$$daily_cost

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
        elif echo "$response" | grep -qi "disabled\|has not been used in project"; then
            echo -e "${YELLOW}    → API not enabled for this key${NC}"
        elif echo "$response" | grep -qi "IP address"; then
            echo -e "${YELLOW}    → IP restriction in place${NC}"
        elif echo "$response" | grep -qi "referer\|referrer"; then
            echo -e "${YELLOW}    → Referrer restriction in place${NC}"
        fi

        # Flatten JSON to single line for portable parsing
        local response_flat
        response_flat=$(echo "$response" | tr '\n' ' ' | tr -s ' ')

        local error_message=""

        # Try 1: Standard "message" field
        error_message=$(extract_json_field "$response_flat" "message")

        # Try 2: Maps API "error_message" field
        if [ -z "$error_message" ]; then
            error_message=$(extract_json_field "$response_flat" "error_message")
        fi

        # Try 3: Maps API "errorMessage" field (Time Zone API)
        if [ -z "$error_message" ]; then
            error_message=$(extract_json_field "$response_flat" "errorMessage")
        fi

        # Try 4: Maps API "status" field for simple errors
        if [ -z "$error_message" ]; then
            local status
            status=$(extract_json_field "$response_flat" "status")
            if [ -n "$status" ] && [ "$status" != "OK" ]; then
                error_message="API returned status: $status"
            fi
        fi

        # Try 5: HTTP status parsing (for header-only responses like Static Maps)
        if [ -z "$error_message" ] && echo "$response" | grep -q "^HTTP/"; then
            local http_status
            http_status=$(echo "$response" | grep -E '^HTTP/[0-9.]+ [0-9]+' | head -n 1 | tr -d '\r')
            if [ -n "$http_status" ]; then
                error_message="HTTP Error: $http_status"
            fi
        fi

        # Try 6: Final fallback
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

CURL_OPTS="-s --connect-timeout 10 --max-time 20"

echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}Starting API Tests...${NC}"
echo -e "${BLUE}════════════════════════════════════════════════════════════════${NC}"
echo ""

# ════════════════════════════════════════════════════════════════
# API TESTS SECTION
# ════════════════════════════════════════════════════════════════

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 1: GOOGLE MAPS PLATFORM (10 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 1: Google Maps Geocoding API
test_api \
    "Google Maps Geocoding API" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/geocode/json?address=1600+Amphitheatre+Parkway,+Mountain+View,+CA&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.005" \
    "Converts addresses to geographic coordinates. Can be used to exhaust quota and rack up costs."

# Test 2: Geocoding API (reverse)
test_api \
    "Google Maps Reverse Geocoding" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/geocode/json?latlng=40.714224,-73.961452&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.005" \
    "Converts coordinates to addresses."

# Test 3: Google Maps Routes API (Modern replacement for Directions & Distance Matrix)
test_api \
    "Google Maps Routes API" \
    "curl $CURL_OPTS -X POST 'https://routes.googleapis.com/directions/v2:computeRoutes' -H 'Content-Type: application/json' -H 'X-Goog-Api-Key: $API_KEY' -H 'X-Goog-FieldMask: routes.duration,routes.distanceMeters' -d '{\"origin\":{\"address\":\"San Francisco, CA\"},\"destination\":{\"address\":\"Los Angeles, CA\"}}'" \
    '"distanceMeters"|"duration"' \
    "0.005" \
    "Provides routing and distance matrix calculations. Can incur significant costs."

# Test 4: Google Maps Directions API (Legacy)
test_api \
    "Google Maps Directions API (Legacy)" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/directions/json?origin=San+Francisco,CA&destination=Los+Angeles,CA&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.005" \
    "Legacy routing API. Still active on older GCP projects."

# Test 5: Google Maps Places API (New)
test_api \
    "Google Maps Places API (New)" \
    "curl $CURL_OPTS -X POST 'https://places.googleapis.com/v1/places:searchNearby' -H 'Content-Type: application/json' -H 'X-Goog-Api-Key: $API_KEY' -H 'X-Goog-FieldMask: places.displayName' -d '{\"includedTypes\":[\"restaurant\"],\"maxResultCount\":1,\"locationRestriction\":{\"circle\":{\"center\":{\"latitude\":37.4224764,\"longitude\":-122.0842499},\"radius\":1000.0}}}'" \
    '"places"' \
    "0.032" \
    "Searches for places (New Places API). Higher cost per request."

# Test 6: Google Maps Places API (Legacy)
test_api \
    "Google Maps Places API (Legacy)" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/place/nearbysearch/json?location=37.4224764,-122.0842499&radius=1000&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.032" \
    "Legacy Places API nearby search. Higher cost per request."

# Test 7: Google Static Maps API
test_api \
    "Google Static Maps API" \
    "curl $CURL_OPTS -D - -o /dev/null 'https://maps.googleapis.com/maps/api/staticmap?center=Brooklyn+Bridge,New+York,NY&zoom=13&size=600x300&key=$API_KEY'" \
    'HTTP/[0-9.]+ 200' \
    "0.002" \
    "Generates static map images. Can rack up bandwidth costs."

# Test 8: Distance Matrix API (Legacy)
test_api \
    "Distance Matrix API (Legacy)" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/distancematrix/json?origins=Seattle,WA&destinations=San+Francisco,CA&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.005" \
    "Legacy Distance Matrix API. Calculates travel distance and time between locations."

# Test 9: Time Zone API
test_api \
    "Time Zone API" \
    "curl $CURL_OPTS 'https://maps.googleapis.com/maps/api/timezone/json?location=39.6034810,-119.6822510&timestamp=1331161200&key=$API_KEY'" \
    '"status"[[:space:]]*:[[:space:]]*"OK"' \
    "0.005" \
    "Provides time zone information for coordinates."

# Test 10: Roads API
test_api \
    "Roads API" \
    "curl $CURL_OPTS 'https://roads.googleapis.com/v1/nearestRoads?points=60.170880,24.942795|60.170879,24.942796&key=$API_KEY'" \
    '"snappedPoints"' \
    "0.01" \
    "Snaps GPS coordinates to roads. Higher cost per request."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 2: GOOGLE CLOUD AI/ML & GEMINI (8 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 11: Cloud Translation API
test_api \
    "Cloud Translation API" \
    "curl $CURL_OPTS -X POST 'https://translation.googleapis.com/language/translate/v2?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"q\": \"Hello World\", \"target\": \"es\"}'" \
    '"translatedText"' \
    "0.00002" \
    "Text translation service. Cost per character translated."

# Test 12: Cloud Vision API
test_api \
    "Cloud Vision API" \
    "curl $CURL_OPTS -X POST 'https://vision.googleapis.com/v1/images:annotate?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"requests\":[{\"image\":{\"source\":{\"imageUri\":\"https://cloud.google.com/vision/docs/images/bicycle_example.jpg\"}},\"features\":[{\"type\":\"LABEL_DETECTION\"}]}]}'" \
    '"labelAnnotations"' \
    "0.0015" \
    "Image analysis and OCR. Can be used for expensive image processing."

# Test 13: Cloud Natural Language API
test_api \
    "Cloud Natural Language API" \
    "curl $CURL_OPTS -X POST 'https://language.googleapis.com/v1/documents:analyzeSentiment?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"document\":{\"type\":\"PLAIN_TEXT\",\"content\":\"Google Cloud Platform is great\"}}'" \
    '"documentSentiment"' \
    "0.001" \
    "Text analysis and sentiment detection."

# Test 14: Cloud Speech-to-Text API
test_api \
    "Cloud Speech-to-Text API" \
    "curl $CURL_OPTS -X POST 'https://speech.googleapis.com/v1/speech:recognize?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"config\":{\"encoding\":\"LINEAR16\",\"sampleRateHertz\":16000,\"languageCode\":\"en-US\"},\"audio\":{\"uri\":\"gs://cloud-samples-tests/speech/brooklyn.flac\"}}'" \
    '"results"' \
    "0.006" \
    "Converts audio to text. Expensive per minute of audio."

# Test 15: Cloud Text-to-Speech API
test_api \
    "Cloud Text-to-Speech API" \
    "curl $CURL_OPTS -X POST 'https://texttospeech.googleapis.com/v1/text:synthesize?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"input\":{\"text\":\"Hello\"},\"voice\":{\"languageCode\":\"en-US\"},\"audioConfig\":{\"audioEncoding\":\"MP3\"}}'" \
    '"audioContent"' \
    "0.000004" \
    "Converts text to speech audio. Cost per character."

# Test 16: Cloud Video Intelligence API
test_api \
    "Cloud Video Intelligence API" \
    "curl $CURL_OPTS -X POST 'https://videointelligence.googleapis.com/v1/videos:annotate?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"inputUri\":\"gs://cloud-samples-data/video/cat.mp4\",\"features\":[\"LABEL_DETECTION\"]}'" \
    '"name"[[:space:]]*:[[:space:]]*"projects/' \
    "0.10" \
    "Video analysis and annotation. Very expensive per minute of video."

# Test 17: Gemini API - List Models (Read-only, zero inference cost)
test_api \
    "Gemini API (List Models)" \
    "curl $CURL_OPTS 'https://generativelanguage.googleapis.com/v1beta/models?key=$API_KEY'" \
    '"models"[[:space:]]*:' \
    "0.0" \
    "Lists available Gemini models via Generative Language API. Confirms Gemini API key access with zero inference cost."

# Test 18: Gemini API - Generate Content (gemini-2.5-flash)
test_api \
    "Gemini API (Generate Content - gemini-2.5-flash)" \
    "curl $CURL_OPTS -X POST 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent' -H 'Content-Type: application/json' -H 'x-goog-api-key: $API_KEY' -d '{\"contents\":[{\"parts\":[{\"text\":\"Reply with OK\"}]}],\"generationConfig\":{\"maxOutputTokens\":10}}'" \
    '"candidates"' \
    "0.00025" \
    "Access to Gemini AI inference (gemini-2.5-flash). Can be used to generate content and rack up AI inference costs."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 3: WORKSPACE - LIMITED RISK (PUBLIC RESOURCES ONLY) (3 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "${YELLOW}[!] Note: These APIs only access PUBLIC resources with API keys.${NC}"
echo -e "${YELLOW}[!] Risk: Can access accidentally public files if IDs are discovered.${NC}"
echo ""

# Test 19: Google Drive API v3 (Public Files Only)
test_api \
    "Google Drive API v3 (Public Files Only)" \
    "curl $CURL_OPTS 'https://www.googleapis.com/drive/v3/files?key=$API_KEY&pageSize=1&fields=files(id,name)'" \
    '"files"[[:space:]]*:' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC files. Risk: accidentally public sensitive files."

# Test 20: Google Sheets API v4 (Public Sheets Only)
test_api \
    "Google Sheets API v4 (Public Sheets Only)" \
    "curl $CURL_OPTS 'https://sheets.googleapis.com/v4/spreadsheets/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms?key=$API_KEY'" \
    '"spreadsheetId"[[:space:]]*:' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC sheets. Risk: accidentally public sensitive data."

# Test 21: Google Calendar API v3 (Public Calendars Only)
test_api \
    "Google Calendar API v3 (Public Calendars Only)" \
    "curl $CURL_OPTS 'https://www.googleapis.com/calendar/v3/calendars/en.usa%23holiday%40group.v.calendar.google.com/events?key=$API_KEY&maxResults=1'" \
    '"calendar#events"' \
    "0.01" \
    "⚠️  LIMITED ACCESS: Can only access PUBLIC calendars. Risk: accidentally public schedules."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 4: YOUTUBE & MEDIA (1 API)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 22: YouTube Data API v3
test_api \
    "YouTube Data API v3" \
    "curl $CURL_OPTS 'https://www.googleapis.com/youtube/v3/search?part=snippet&q=test&maxResults=1&key=$API_KEY'" \
    '"youtube#searchListResponse"' \
    "0.00001" \
    "Access to YouTube data. Can expose channel information and analytics."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 5: FIREBASE & IDENTITY (2 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 23: Firebase Auth / Identity Toolkit API
test_api \
    "Firebase Auth / Identity Toolkit API" \
    "curl $CURL_OPTS -X POST 'https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"identifier\":\"test@example.com\",\"continueUri\":\"http://localhost\"}'" \
    '"identitytoolkit#CreateAuthUriResponse"' \
    "0.0" \
    "Firebase Authentication API. Can enumerate auth providers or abuse sign-up/password-reset flows."

# Test 24: Firebase Realtime Database (only when PROJECT_ID is supplied)
if [ -n "$PROJECT_ID" ]; then
    test_api \
        "Firebase Realtime Database ($PROJECT_ID)" \
        "curl $CURL_OPTS 'https://${PROJECT_ID}.firebaseio.com/.json?auth=$API_KEY'" \
        '^(\{|\[|null)' \
        "0.0" \
        "Firebase database access for $PROJECT_ID. Can expose entire database if rules are permissive."
else
    echo -e "${YELLOW}[i] Skipping Firebase Realtime Database test (pass FIREBASE_PROJECT_ID as 2nd arg to test)${NC}"
    echo ""
fi

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 6: GOOGLE CLOUD INFRASTRUCTURE (1 API)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 25: Cloud Storage JSON API
test_api \
    "Cloud Storage JSON API" \
    "curl $CURL_OPTS 'https://storage.googleapis.com/storage/v1/b/gcp-public-data-landsat?key=$API_KEY'" \
    '"kind"[[:space:]]*:[[:space:]]*"storage#bucket"' \
    "0.0" \
    "Access to Cloud Storage JSON API. Can read public buckets/objects and confirms Storage API key access."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 7: SEARCH & DISCOVERY (5 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 26: Google Books API
test_api \
    "Google Books API" \
    "curl $CURL_OPTS 'https://www.googleapis.com/books/v1/volumes?q=security&key=$API_KEY'" \
    '"books#volumes"' \
    "0.0" \
    "Search and access book information. Usually free but can expose project info."

# Test 27: Google Custom Search API
test_api \
    "Custom Search API" \
    "curl $CURL_OPTS 'https://www.googleapis.com/customsearch/v1?q=test&cx=017576662512468239146:omuauf_lfve&key=$API_KEY'" \
    '"customsearch#search"' \
    "0.005" \
    "Custom search engine queries. Paid per query."

# Test 28: PageSpeed Insights API
test_api \
    "PageSpeed Insights API" \
    "curl $CURL_OPTS 'https://www.googleapis.com/pagespeedonline/v5/runPagespeed?url=https://example.com&key=$API_KEY'" \
    '"lighthouseResult"' \
    "0.0" \
    "Website performance analysis. Free but can be abused for quota exhaustion."

# Test 29: Google Fonts API
test_api \
    "Google Fonts API" \
    "curl $CURL_OPTS 'https://www.googleapis.com/webfonts/v1/webfonts?key=$API_KEY'" \
    '"webfonts#webfontList"' \
    "0.0" \
    "List available fonts. Free but confirms key validity."

# Test 30: Google Safe Browsing API
test_api \
    "Safe Browsing API v4" \
    "curl $CURL_OPTS -X POST 'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=$API_KEY' -H 'Content-Type: application/json' -d '{\"client\":{\"clientId\":\"test\",\"clientVersion\":\"1.0\"},\"threatInfo\":{\"threatTypes\":[\"MALWARE\"],\"platformTypes\":[\"ANY_PLATFORM\"],\"threatEntryTypes\":[\"URL\"],\"threatEntries\":[{\"url\":\"http://malware.testing.google.test/testing/malware/\"}]}}'" \
    '"matches"' \
    "0.0000001" \
    "Check URLs against Google's malware database."

echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}CATEGORY 8: OTHER SERVICES (2 APIs)${NC}"
echo -e "${CYAN}════════════════════════════════════════════════════════════════${NC}"
echo ""

# Test 31: Blogger API v3 (Public blog lookup - works with API key)
test_api \
    "Blogger API v3" \
    "curl $CURL_OPTS 'https://www.googleapis.com/blogger/v3/blogs/byurl?url=https://blog.google/&key=$API_KEY'" \
    '"blogger#blog"' \
    "0.0" \
    "Access to public Blogger blog metadata and posts."

# Test 32: Civic Information API (Elections endpoint; representatives was retired April 2025)
test_api \
    "Civic Information API" \
    "curl $CURL_OPTS 'https://www.googleapis.com/civicinfo/v2/elections?key=$API_KEY'" \
    '"civicinfo#electionsQueryResponse"' \
    "0.0" \
    "Election information lookup. Free but confirms key validity."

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

Assessment Tool: GCP API Key Tester 1.1
Testing Source IP: $(curl -s --connect-timeout 5 --max-time 10 ifconfig.me 2>/dev/null || echo "Unknown")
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
if [ "$SUCCESSFUL_ACCESS" -gt 0 ]; then
    echo -e "Accessible APIs: ${RED}$SUCCESSFUL_ACCESS${NC}"
else
    echo -e "Accessible APIs: ${GREEN}$SUCCESSFUL_ACCESS${NC}"
fi
echo ""
echo -e "${GREEN}[✓] Full report saved to: $REPORT_FILE${NC}"
echo ""

if [ "$SUCCESSFUL_ACCESS" -gt 0 ]; then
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
