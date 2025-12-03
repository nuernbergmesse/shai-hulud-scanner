# Shai-Hulud Worm Scanner

Scripts to scan GitHub repositories for npm packages compromised by the shai-hulud worm.

## Overview

These scripts check all repositories in a GitHub organization against a list of known compromised npm packages. They scan both direct dependencies (from `package.json`) and transitive dependencies (from `package-lock.json`) to detect exact version matches.

## Prerequisites

### Required Tools
- `gh` - GitHub CLI (authenticated)
- `jq` - JSON processor
- `curl` - HTTP client
- `base64` - Base64 encoder/decoder

### Authentication
Ensure you're authenticated with the GitHub CLI:
```bash
gh auth login
```

## Scripts

Two implementations are provided:

### `check-shai-hulud.sh` (Bash)
- Compatible with bash 3.2+ (macOS default)
- Uses temporary files for data storage
- Best for maximum compatibility

### `check-shai-hulud.zsh` (Zsh)
- Requires zsh (macOS default shell)
- Uses native associative arrays
- Better performance and cleaner implementation

## Usage

### Basic Usage

```bash
# Using bash version
./check-shai-hulud.sh

# Using zsh version
./check-shai-hulud.zsh
```

### Verbose Mode

See detailed progress during scanning:

```bash
./check-shai-hulud.sh --verbose
./check-shai-hulud.zsh --verbose
```

### Custom Options

```bash
# Scan a different organization
./check-shai-hulud.sh --org myorg

# Use a custom CSV file
./check-shai-hulud.sh --csv my-malware-list.csv

# Custom report filename
./check-shai-hulud.sh --report my-report.txt

# Combine options
./check-shai-hulud.sh --verbose --org myorg --csv custom.csv --report output.txt
```

### Help

```bash
./check-shai-hulud.sh --help
./check-shai-hulud.zsh --help
```

## CSV Format

The compromised packages list must be in CSV format:

```csv
package_name,package_version
@asyncapi/avro-schema-parser,3.0.26
@asyncapi/bundler,0.6.6
express,4.17.1
```

- Header row: `package_name,package_version`
- Each subsequent row: `<package_name>,<version>`
- No spaces around commas
- Scoped packages include the `@` symbol

## Output

### Console Output

Summary is printed to stdout with color coding:
- **Red**: Compromised repositories (found exact matches)
- **Green**: Clean repositories (no compromised packages found)

Example:
```
Scan complete!
----------------------------------------
Compromised Repositories: 0
Clean Repositories: 17
----------------------------------------
Detailed report saved to: shai-hulud-report.txt
```

### Report File

Detailed report saved to `shai-hulud-report.txt` (configurable via `--report` option).

Report sections:
1. **Summary**: Scan metadata and counts
2. **Compromised Repositories**: Repos with exact matches to compromised packages
   - Repository name and URL
   - List of compromised packages with versions
   - Source: direct (package.json) or transitive (package-lock.json)
3. **Clean Repositories**: Node.js repositories with no compromised packages

### Exit Codes

- `0`: No compromised packages found (success)
- `1`: Compromised packages detected (failure)
- `1`: Error occurred (invalid arguments, missing dependencies, etc.)

## CI/CD Integration

Use the exit code for automated pipelines:

```bash
#!/bin/bash
if ./check-shai-hulud.sh --org myorg; then
    echo "✅ No compromised packages detected"
else
    echo "❌ ALERT: Compromised packages found!"
    exit 1
fi
```

## What Gets Scanned

### Included
- All repositories in the specified GitHub organization
- Repositories with `package.json` (Node.js projects)
- Direct dependencies (from `dependencies` and `devDependencies` in package.json)
- Transitive dependencies (from `package-lock.json`)

### Excluded
- Repositories without `package.json` (not Node.js projects)
- Other package managers (yarn.lock, pnpm-lock.yaml, etc.)

## Limitations

- **Exact version matching only**: Only detects exact `package@version` matches from the CSV
- **npm only**: Does not scan yarn.lock or pnpm-lock.yaml files
- **Version resolution**: Cleans common prefixes (^, ~, >, <) from package.json versions but may not handle complex version ranges
- **Control characters**: Some package.json files may contain control characters that cause jq parse errors - these are non-fatal and the script continues

## Troubleshooting

### "gh: command not found"
Install GitHub CLI:
```bash
brew install gh
```

### "jq: command not found"
Install jq:
```bash
brew install jq
```

### "Not Found (HTTP 404)" errors
- Ensure you're authenticated: `gh auth status`
- Verify you have access to the organization's repositories
- Check that the repository names are correct

### Parse errors from jq
These are usually harmless warnings about control characters in package.json files. The script continues and produces accurate results. To hide them:
```bash
./check-shai-hulud.sh 2>/dev/null
```

## Performance

Scanning time depends on:
- Number of repositories in the organization
- Size of package-lock.json files (can be 500KB+)
- GitHub API rate limits
- Network speed

Typical scan time for ~40 repositories: 2-5 minutes

## Examples

### Scan Default Organization (nuernbergmesse)
```bash
./check-shai-hulud.sh
```

### Verbose Scan with Custom CSV
```bash
./check-shai-hulud.zsh --verbose --csv updated-malware-list.csv
```

### Automated Daily Scan (cron)
```bash
# Add to crontab (scan daily at 3 AM)
0 3 * * * cd /path/to/scanner && ./check-shai-hulud.sh --org myorg >> scan.log 2>&1
```

## License

This tool is provided as-is for security scanning purposes.
