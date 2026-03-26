# Contributing to CertWatch

Thank you for your interest in contributing to CertWatch!

## Getting Started

1. **Fork the repository** on GitHub
2. **Clone your fork** locally:
   ```bash
   git clone https://github.com/YOUR_USERNAME/certwatch.git
   cd certwatch
   ```
3. **Install dependencies**:
   ```bash
   go mod download
   ```
4. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

## Development

### Prerequisites

- Go 1.21 or later
- Git

### Building

```bash
# Build the binary
go build -o certwatch ./cmd/certwatch

# Run tests
go test ./...

# Run with verbose output
go test -v ./...
```

### Code Style

- Run `go fmt` before committing
- Follow standard Go conventions
- Add comments for exported functions
- Write unit tests for new features

## Project Structure

```
certwatch/
├── cmd/certwatch/      # Command entry points
├── internal/            # Internal packages
│   ├── checker/         # Certificate checking
│   ├── config/           # Configuration loading
│   ├── alerts/           # Alert delivery
│   ├── dashboard/        # Terminal UI
│   ├── store/            # Persistence
│   └── models/           # Data structures
├── config/              # Example configs
├── scripts/             # Install scripts
└── tests/               # Integration tests
```

## Making Changes

1. Make your changes
2. Add tests for new functionality
3. Ensure all tests pass
4. Commit with a clear message:
   ```
   git commit -m "Add support for XYZ alert channel"
   ```
5. Push to your fork:
   ```
   git push origin feature/your-feature-name
   ```
6. Open a Pull Request on GitHub

## Pull Request Guidelines

- **Reference issues**: Link related issues in your PR description
- **Describe changes**: Explain what the change does and why
- **Keep it focused**: One feature or fix per PR
- **Include tests**: Add or update tests as needed
- **Update docs**: Update README and docs if needed

## Reporting Issues

When reporting issues, please include:

- CertWatch version (`certwatch --version`)
- Operating system and version
- Configuration (sanitized, no secrets)
- Steps to reproduce
- Expected vs actual behavior
- Error messages or logs

## Code of Conduct

Please be respectful and constructive in all interactions.
We follow the [Go Community Code of Conduct](https://golang.org/conduct).

## License

By contributing, you agree that your contributions will be licensed
under the MIT License.
