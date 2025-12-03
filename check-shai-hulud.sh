#!/bin/bash

set -euo pipefail

# Script to check nuernbergmesse GitHub repositories for shai-hulud worm compromised packages
# Usage: ./check-shai-hulud.sh [options]

# Default values
CSV_FILE="shai-hulud-2.0.csv"
ORG="nuernbergmesse"
REPORT_FILE="shai-hulud-report.txt"
VERBOSE=0

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

# Help message
show_help() {
    cat << EOF
Usage: ${0##*/} [OPTIONS]

Scan GitHub repositories for shai-hulud worm compromised packages.

OPTIONS:
    -h, --help              Show this help message
    -v, --verbose           Enable verbose output
    -c, --csv FILE          Path to CSV file with compromised packages (default: shai-hulud-2.0.csv)
    -o, --org ORG           GitHub organization name (default: nuernbergmesse)
    -r, --report FILE       Output report file (default: shai-hulud-report.txt)

EXAMPLES:
    ${0##*/}
    ${0##*/} --verbose
    ${0##*/} --csv custom-list.csv --org myorg

EOF
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -h|--help)
            show_help
            exit 0
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -c|--csv)
            CSV_FILE="$2"
            shift 2
            ;;
        -o|--org)
            ORG="$2"
            shift 2
            ;;
        -r|--report)
            REPORT_FILE="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1"
            show_help
            exit 1
            ;;
    esac
done

# Verbose logging function
log_verbose() {
    if [[ $VERBOSE -eq 1 ]]; then
        echo "[INFO] $*" >&2
    fi
}

# Check required tools
check_dependencies() {
    local missing=0
    for cmd in gh jq curl base64; do
        if ! command -v "$cmd" &> /dev/null; then
            echo "Error: Required command '$cmd' not found" >&2
            missing=1
        fi
    done
    if [[ $missing -eq 1 ]]; then
        exit 1
    fi
}

# Check if CSV file exists
if [[ ! -f "$CSV_FILE" ]]; then
    echo "Error: CSV file '$CSV_FILE' not found" >&2
    exit 1
fi

check_dependencies

# Temporary files for tracking data (bash 3.2 compatible)
COMPROMISED_PKG_FILE=$(mktemp)
COMPROMISED_REPOS_FILE=$(mktemp)
ATRISK_REPOS_FILE=$(mktemp)
CLEAN_REPOS_FILE=$(mktemp)

# Cleanup on exit
trap 'rm -f "$COMPROMISED_PKG_FILE" "$COMPROMISED_REPOS_FILE" "$ATRISK_REPOS_FILE" "$CLEAN_REPOS_FILE"' EXIT

# Load compromised packages from CSV
log_verbose "Loading compromised packages from $CSV_FILE..."
PACKAGE_COUNT=0
while IFS=',' read -r package version; do
    # Skip header
    if [[ "$package" == "package_name" ]]; then
        continue
    fi
    
    # Store as package@version per line
    echo "${package}@${version}" >> "$COMPROMISED_PKG_FILE"
    
    ((PACKAGE_COUNT++))
done < "$CSV_FILE"

log_verbose "Loaded $PACKAGE_COUNT compromised packages"

# Check if a package@version is compromised
is_compromised() {
    local package="$1"
    local version="$2"
    grep -qxF "${package}@${version}" "$COMPROMISED_PKG_FILE"
}

# Check if a package name has any compromised versions
has_compromised_versions() {
    local package="$1"
    grep -qF "${package}@" "$COMPROMISED_PKG_FILE"
}

# Get compromised versions for a package
get_compromised_versions() {
    local package="$1"
    grep "^${package}@" "$COMPROMISED_PKG_FILE" | cut -d'@' -f2 | tr '\n' ',' | sed 's/,$//'
}

# Add compromised package finding to repo
add_compromised_finding() {
    local repo="$1"
    local package="$2"
    local version="$3"
    local source="$4"  # "direct" or "transitive"
    
    echo "${repo}:::${package}@${version} (${source})" >> "$COMPROMISED_REPOS_FILE"
}

# Add at-risk package finding to repo
add_atrisk_finding() {
    local repo="$1"
    local package="$2"
    local version="$3"
    local compromised_versions="$4"
    
    echo "${repo}:::${package}@${version} (compromised: ${compromised_versions})" >> "$ATRISK_REPOS_FILE"
}

# Extract package name from node_modules path
extract_package_name() {
    local path="$1"
    # Remove "node_modules/" prefix
    path="${path#node_modules/}"
    # Handle scoped packages (@scope/name)
    if [[ "$path" =~ ^@[^/]+/[^/]+ ]]; then
        echo "${BASH_REMATCH[0]}"
    else
        # Handle regular packages (name)
        echo "${path%%/*}"
    fi
}

# Check packages in a repository
check_repo() {
    local repo="$1"
    
    log_verbose "Checking repository: $repo"
    
    # Check if package.json exists
    local package_json_response
    if ! package_json_response=$(gh api "repos/${ORG}/${repo}/contents/package.json" 2>/dev/null); then
        log_verbose "  No package.json found, skipping"
        return
    fi
    
    local repo_has_compromised=0
    local repo_has_atrisk=0
    
    # Check package.json (direct dependencies)
    log_verbose "  Checking package.json..."
    local package_json_content
    package_json_content=$(echo "$package_json_response" | jq -r '.content' | base64 -d)
    
    # Extract dependencies and devDependencies
    local all_deps
    all_deps=$(echo "$package_json_content" | jq -r '(.dependencies // {}) + (.devDependencies // {}) | to_entries | .[] | "\(.key)@\(.value)"')
    
    while IFS='@' read -r package version_spec; do
        # Clean up version spec (remove ^, ~, etc.)
        local clean_version="${version_spec#[~^>=<]}"
        clean_version="${clean_version%%[<>=]*}"
        
        if is_compromised "$package" "$clean_version"; then
            add_compromised_finding "$repo" "$package" "$clean_version" "direct"
            repo_has_compromised=1
            log_verbose "    COMPROMISED: ${package}@${clean_version} (direct)"
        fi
    done <<< "$all_deps"
    
    # Check package-lock.json (all dependencies including transitive)
    log_verbose "  Checking package-lock.json..."
    local lock_file_response
    if lock_file_response=$(gh api "repos/${ORG}/${repo}/contents/package-lock.json" 2>/dev/null); then
        local download_url
        download_url=$(echo "$lock_file_response" | jq -r '.download_url')
        
        if [[ -n "$download_url" && "$download_url" != "null" ]]; then
            local lock_content
            lock_content=$(curl -s "$download_url")
            
            # Extract all packages from node_modules
            local packages
            packages=$(echo "$lock_content" | jq -r '.packages // {} | to_entries | .[] | select(.key | startswith("node_modules/")) | "\(.key)@\(.value.version // "")"')
            
            while IFS='@' read -r path version; do
                if [[ -z "$version" ]]; then
                    continue
                fi
                
                local package
                package=$(extract_package_name "$path")
                
                if is_compromised "$package" "$version"; then
                    add_compromised_finding "$repo" "$package" "$version" "transitive"
                    repo_has_compromised=1
                    log_verbose "    COMPROMISED: ${package}@${version} (transitive)"
                fi
            done <<< "$packages"
        fi
    else
        log_verbose "  No package-lock.json found"
    fi
    
    # Categorize repo
    if [[ $repo_has_compromised -eq 0 && $repo_has_atrisk -eq 0 ]]; then
        echo "$repo" >> "$CLEAN_REPOS_FILE"
        log_verbose "  Result: CLEAN"
    elif [[ $repo_has_compromised -eq 1 ]]; then
        log_verbose "  Result: COMPROMISED"
    else
        log_verbose "  Result: AT-RISK"
    fi
}

# Main execution
echo "Scanning repositories in ${ORG} organization..."

# Fetch all repositories
log_verbose "Fetching repository list..."
REPOS=$(gh repo list "$ORG" --limit 1000 --json name --jq '.[].name')

TOTAL_REPOS=0
SCANNED_REPOS=0

while IFS= read -r repo; do
    ((TOTAL_REPOS++))
    check_repo "$repo"
    ((SCANNED_REPOS++))
done <<< "$REPOS"

# Generate report
log_verbose "Generating report..."

# Count unique repos in each category
COMPROMISED_COUNT=$(cut -d':' -f1 "$COMPROMISED_REPOS_FILE" 2>/dev/null | sort -u | wc -l | tr -d ' ')
ATRISK_COUNT=$(cut -d':' -f1 "$ATRISK_REPOS_FILE" 2>/dev/null | sort -u | wc -l | tr -d ' ')
CLEAN_COUNT=$(wc -l < "$CLEAN_REPOS_FILE" 2>/dev/null | tr -d ' ')

{
    echo "========================================================================"
    echo "SHAI-HULUD WORM VULNERABILITY SCAN REPORT"
    echo "========================================================================"
    echo "Organization: ${ORG}"
    echo "Scan Date: $(date)"
    echo "Compromised Packages Database: ${CSV_FILE} (${PACKAGE_COUNT} packages)"
    echo "Repositories Scanned: ${SCANNED_REPOS}"
    echo ""
    echo "========================================================================"
    echo "SUMMARY"
    echo "========================================================================"
    echo "Compromised Repositories: ${COMPROMISED_COUNT}"
    echo "At-Risk Repositories: ${ATRISK_COUNT}"
    echo "Clean Repositories: ${CLEAN_COUNT}"
    echo ""
    
    if [[ $COMPROMISED_COUNT -gt 0 ]]; then
        echo "========================================================================"
        echo "COMPROMISED REPOSITORIES"
        echo "========================================================================"
        echo ""
        for repo in $(cut -d':' -f1 "$COMPROMISED_REPOS_FILE" | sort -u); do
            echo "Repository: ${repo}"
            echo "URL: https://github.com/${ORG}/${repo}"
            echo "Compromised Packages:"
            grep "^${repo}:::" "$COMPROMISED_REPOS_FILE" | cut -d':' -f4- | while read -r finding; do
                echo "  - $finding"
            done
            echo ""
        done
    fi
    
    if [[ $ATRISK_COUNT -gt 0 ]]; then
        echo "========================================================================"
        echo "AT-RISK REPOSITORIES"
        echo "========================================================================"
        echo "These repositories use packages that have compromised versions,"
        echo "but are currently using different (potentially safe) versions."
        echo ""
        
        # Get repos that are compromised (to exclude from at-risk)
        compromised_repos=$(cut -d':' -f1 "$COMPROMISED_REPOS_FILE" 2>/dev/null | sort -u)
        
        for repo in $(cut -d':' -f1 "$ATRISK_REPOS_FILE" | sort -u); do
            # Skip repos that are already compromised
            if echo "$compromised_repos" | grep -qxF "$repo"; then
                continue
            fi
            
            echo "Repository: ${repo}"
            echo "URL: https://github.com/${ORG}/${repo}"
            echo "At-Risk Packages:"
            grep "^${repo}:::" "$ATRISK_REPOS_FILE" | cut -d':' -f4- | while read -r finding; do
                echo "  - $finding"
            done
            echo ""
        done
    fi
    
    if [[ $CLEAN_COUNT -gt 0 ]]; then
        echo "========================================================================"
        echo "CLEAN REPOSITORIES"
        echo "========================================================================"
        echo ""
        while read -r repo; do
            echo "  - ${repo}"
        done < "$CLEAN_REPOS_FILE"
        echo ""
    fi
    
    echo "========================================================================"
    echo "END OF REPORT"
    echo "========================================================================"
} > "$REPORT_FILE"

# Print summary to stdout
echo ""
echo "Scan complete!"
echo "----------------------------------------"
echo -e "Compromised Repositories: ${RED}${COMPROMISED_COUNT}${NC}"
echo -e "At-Risk Repositories: ${YELLOW}${ATRISK_COUNT}${NC}"
echo -e "Clean Repositories: ${GREEN}${CLEAN_COUNT}${NC}"
echo "----------------------------------------"
echo "Detailed report saved to: $REPORT_FILE"

# Exit with error code if compromised repos found
if [[ $COMPROMISED_COUNT -gt 0 ]]; then
    exit 1
fi

exit 0
