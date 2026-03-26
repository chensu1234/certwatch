#!/usr/bin/env bash
#
# CertWatch Installation Script
# Version: 0.1.0
#
# This script installs CertWatch binary to /usr/local/bin
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/certwatch/certwatch/main/scripts/install.sh | bash
#
# Options:
#   INSTALL_DIR=/path  - Custom installation directory (default: /usr/local/bin)
#   VERSION=x.x.x       - Specific version to install (default: latest)
#   SKIP_CONFIRM=1      - Skip installation confirmation

set -euo pipefail

# Configuration
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
VERSION="${VERSION:-latest}"
REPO="certwatch/certwatch"
TMP_DIR=$(mktemp -d)
ARCH=$(uname -m)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Detect architecture
case "$ARCH" in
    x86_64)
        ARCH="amd64"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        ;;
    *)
        error "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

# Detect OS
case "$OS" in
    linux)
        OS="linux"
        ;;
    darwin)
        OS="macos"
        ;;
    *)
        error "Unsupported operating system: $OS"
        exit 1
        ;;
esac

# Get latest version if not specified
get_latest_version() {
    if command -v curl >/dev/null 2>&1; then
        curl -sSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | \
            grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/' || echo "v0.1.0"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | \
            grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/' || echo "v0.1.0"
    else
        echo "v0.1.0"
    fi
}

# Download and install
download_and_install() {
    local version=$1
    local filename="certwatch-${version}-${OS}-${ARCH}.tar.gz"
    local download_url="https://github.com/${REPO}/releases/download/${version}/${filename}"

    info "Downloading CertWatch ${version} for ${OS}/${ARCH}..."
    info "URL: ${download_url}"

    cd "$TMP_DIR"

    # Download
    if command -v curl >/dev/null 2>&1; then
        if ! curl -fSL "$download_url" -o "$filename"; then
            error "Download failed"
            exit 1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget -q "$download_url" -O "$filename"; then
            error "Download failed"
            exit 1
        fi
    else
        error "Neither curl nor wget found. Please install one of them."
        exit 1
    fi

    # Extract
    info "Extracting..."
    tar xzf "$filename"

    # Install
    info "Installing to ${INSTALL_DIR}..."
    if [ -w "$INSTALL_DIR" ]; then
        mv certwatch "$INSTALL_DIR/certwatch"
        chmod +x "$INSTALL_DIR/certwatch"
    else
        warn "Directory ${INSTALL_DIR} is not writable."
        warn "You may need to enter your password for sudo."
        if command -v sudo >/dev/null 2>&1; then
            sudo mv certwatch "$INSTALL_DIR/certwatch"
            sudo chmod +x "$INSTALL_DIR/certwatch"
        else
            error "Cannot install without sudo. Please install manually."
            exit 1
        fi
    fi

    cd - >/dev/null

    # Cleanup
    rm -rf "$TMP_DIR"

    info "Installation complete!"
    info "Run 'certwatch --version' to verify."
}

# Create config directory
create_config_dir() {
    local config_dir="${HOME}/.config/certwatch"

    if [ ! -d "$config_dir" ]; then
        info "Creating config directory: $config_dir"
        mkdir -p "$config_dir"
    fi
}

# Main
main() {
    echo ""
    echo "╔════════════════════════════════════════════════════════════╗"
    echo "║                  CertWatch Installer                        ║"
    echo "║            TLS/SSL Certificate Monitor                      ║"
    echo "╚════════════════════════════════════════════════════════════╝"
    echo ""

    # Check for required tools
    if ! command -v tar >/dev/null 2>&1; then
        error "tar is required but not found"
        exit 1
    fi

    # Get version
    if [ "$VERSION" = "latest" ]; then
        info "Fetching latest version..."
        VERSION=$(get_latest_version)
    fi

    info "Installing CertWatch ${VERSION}"

    # Confirm installation
    if [ "${SKIP_CONFIRM:-}" != "1" ]; then
        echo ""
        echo "This will install CertWatch to: ${INSTALL_DIR}/certwatch"
        echo ""
        read -p "Continue? [y/N] " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            info "Installation cancelled"
            exit 0
        fi
    fi

    # Download and install
    download_and_install "$VERSION"

    # Create config directory
    create_config_dir

    # Print next steps
    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "Next steps:"
    echo ""
    echo "  1. Create config file:"
    echo "     cp ~/.config/certwatch/config.yaml.example ~/.config/certwatch/config.yaml"
    echo ""
    echo "  2. Edit the config and add your certificates to monitor"
    echo ""
    echo "  3. Run a quick check:"
    echo "     certwatch check example.com"
    echo ""
    echo "  4. Or start the dashboard:"
    echo "     certwatch dashboard"
    echo ""
    echo "════════════════════════════════════════════════════════════"
}

main "$@"
